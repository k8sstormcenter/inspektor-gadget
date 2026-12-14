// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

// Package nestedcontainers tracks which mount namespace each mount namespace
// was created from. A container started inside a container (Docker-in-Docker,
// an image build step) gets a mount namespace that was created from the mount
// namespace of the outer container. Gadgets use this to keep the events of
// nested containers, and the container collection to attribute them to the
// outer container.
//
// See docs/features/nested-containers.md.
package nestedcontainers

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	log "github.com/sirupsen/logrus"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/btfgen"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target $TARGET -cc clang -cflags ${CFLAGS} nestedmntns ./bpf/nested-mntns.bpf.c -- -I./bpf/

// MaxDepth is how many ancestors of a mount namespace are remembered. Keep in
// sync with GADGET_NESTED_MAX_DEPTH in include/gadget/mntns_filter.h.
const MaxDepth = 4

// Entry is what the tracker knows about a mount namespace: the value of its
// map. The layout is the one of struct nested_entry in the eBPF program.
//
// Only a namespace that was created inside another namespace than the one of
// the host, and a namespace such a namespace was created from, have an entry.
type Entry struct {
	// Gen tells the mount namespaces that had the same id apart: ids are
	// reused, and every entry of an id gets another generation.
	Gen uint64
	// Ancestors are the mount namespaces this one was created from, the
	// nearest first, 0 after the last.
	Ancestors [MaxDepth]uint64
	// AncestorGens[i] is the generation Ancestors[i] had when this
	// namespace was created. The ancestor counts only while its entry
	// still has that generation.
	AncestorGens [MaxDepth]uint64
}

// MapSpec is the spec of the map of the tracker: mount namespace id -> Entry.
// It must stay compatible with gadget_nested_mntns_map in
// include/gadget/mntns_filter.h, or the eBPF operator does not replace the
// map of a gadget with the one of the tracker.
var MapSpec = ebpf.MapSpec{
	Type:       ebpf.LRUHash,
	KeySize:    8,
	ValueSize:  8 + 2*8*MaxDepth,
	MaxEntries: 16384,
}

// scanGenBase is the first generation given by the scan. The eBPF programs
// take theirs from the clock, which does not get that far.
const scanGenBase = uint64(1) << 63

type tracker struct {
	coll   *ebpf.Collection
	nested *ebpf.Map
	links  []link.Link
	hostNs uint64
	// hostNetns is the network namespace of the host, for SetFilterVars.
	hostNetns uint32

	// users counts the calls of Start that were not followed by Stop yet.
	users int

	// gone is used by the cleanup only.
	gone map[uint64]goneEntry
	done chan struct{}
	wg   sync.WaitGroup
}

func (t *tracker) close() {
	if t.done != nil {
		close(t.done)
		t.wg.Wait()
	}
	for _, l := range t.links {
		gadgets.CloseLink(l)
	}
	if t.coll != nil {
		t.coll.Close()
	}
}

func (t *tracker) lookup(mntns uint64) (Entry, bool) {
	var e Entry
	if err := t.nested.Lookup(mntns, &e); err != nil {
		return Entry{}, false
	}
	return e, true
}

var (
	mu      sync.RWMutex
	current *tracker
)

func hostMntns() (uint64, error) {
	return hostNamespace("mnt")
}

// hostNamespace returns the id of a namespace of the host, read from
// process 1. Tests replace it.
var hostNamespace = readHostNamespace

func readHostNamespace(kind string) (uint64, error) {
	var st syscall.Stat_t
	path := filepath.Join(host.HostProcFs, "1", "ns", kind)
	if err := syscall.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("reading the %s namespace of the host from %s: %w", kind, path, err)
	}
	return st.Ino, nil
}

// load loads the programs and attaches them. Only tracepoints are used: they
// are part of the stable interface of the kernel, while a kernel function can
// be inlined in one kernel version and then cannot be probed.
func load(hostNs uint64) (*tracker, error) {
	spec, err := loadNestedmntns()
	if err != nil {
		return nil, fmt.Errorf("loading the eBPF spec: %w", err)
	}
	if err := spec.Variables["host_mntns"].Set(hostNs); err != nil {
		return nil, fmt.Errorf("setting the host mount namespace: %w", err)
	}

	opts := ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: btfgen.GetBTFSpec()},
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		return nil, fmt.Errorf("loading the eBPF programs: %w", err)
	}
	t := &tracker{
		coll:   coll,
		nested: coll.Maps[gadgets.NestedMntNsMapName],
		hostNs: hostNs,
		gone:   make(map[uint64]goneEntry),
	}

	attach := func(l link.Link, err error) error {
		if err != nil {
			return err
		}
		t.links = append(t.links, l)
		return nil
	}
	err = errors.Join(
		attach(link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    "sched_process_fork",
			Program: coll.Programs["ig_mntns_fork"],
		})),
		attach(link.Tracepoint("syscalls", "sys_enter_unshare", coll.Programs["ig_mntns_unshare_e"], nil)),
		attach(link.Tracepoint("syscalls", "sys_exit_unshare", coll.Programs["ig_mntns_unshare_x"], nil)),
	)
	if err != nil {
		t.close()
		return nil, fmt.Errorf("attaching to the kernel: %w", err)
	}
	return t, nil
}

// Start loads the tracker, once for the process. Every call that returns nil
// must be followed by a call of Stop: the tracker runs until the last one. It
// needs the host PID namespace: the mount namespace of the host is read from
// process 1, and the processes of the host tell which namespaces are in use.
//
// When it returns an error nothing is loaded, and gadgets filter by the mount
// namespaces of the known containers only. A network namespace of the host
// that cannot be read is not an error: see hostNetns.
func Start() error {
	mu.Lock()
	defer mu.Unlock()

	if current != nil {
		current.users++
		return nil
	}

	hostNs, err := hostMntns()
	if err != nil {
		return err
	}
	// Only the network gadgets need the network namespace of the host. Without
	// it they drop the packets that have no socket record, and the tracker
	// still serves the other gadgets.
	netns, err := hostNamespace("net")
	if err != nil {
		log.Warnf("nested containers: no network events for nested containers that have a network namespace of their own: %v", err)
		netns = 0
	}
	t, err := load(hostNs)
	if err != nil {
		return err
	}
	t.hostNetns = uint32(netns)

	t.scan(readProcs(host.HostProcFs))

	t.users = 1
	t.done = make(chan struct{})
	t.wg.Add(1)
	go t.cleanupLoop(cleanupInterval, cleanupGrace)

	current = t
	return nil
}

// scan adds the namespaces that exist already. The programs are attached
// first, and what they record is not overwritten: it is exact, the scan is a
// guess.
func (t *tracker) scan(procs map[int]procInfo) {
	order, ancestors := ancestorsFromEdges(edgesFromProcs(procs, t.hostNs))
	gen := scanGenBase
	for _, mntns := range order {
		gen++
		e := Entry{Gen: gen}
		complete := true
		for i, ancestor := range ancestors[mntns] {
			// Its entry was written before, by this loop or by a program.
			a, ok := t.lookup(ancestor)
			if !ok {
				complete = false
				break
			}
			e.Ancestors[i] = ancestor
			e.AncestorGens[i] = a.Gen
		}
		if complete {
			t.nested.Update(mntns, e, ebpf.UpdateNoExist)
		}
	}
}

// Stop ends one use of the tracker (see Start), and unloads it with the last
// one. Gadgets that got its map keep it, with the entries it has, until they
// end. A call without a matching Start does nothing.
func Stop() {
	mu.Lock()
	defer mu.Unlock()

	if current == nil {
		return
	}
	current.users--
	if current.users > 0 {
		return
	}
	current.close()
	current = nil
}

// Map returns the map of the tracker (see MapSpec), or nil when the tracker
// does not run. The map is owned by the tracker.
func Map() *ebpf.Map {
	mu.RLock()
	defer mu.RUnlock()

	if current == nil {
		return nil
	}
	return current.nested
}

// Lookup returns the entry of a mount namespace, if it has one (see Entry).
// No namespace has one when the tracker does not run.
func Lookup(mntns uint64) (Entry, bool) {
	mu.RLock()
	defer mu.RUnlock()

	if current == nil {
		return Entry{}, false
	}
	return current.lookup(mntns)
}

func resolve(mntns uint64, lookup func(uint64) (Entry, bool), known func(uint64) bool) (uint64, bool) {
	e, ok := lookup(mntns)
	if !ok {
		return 0, false
	}
	for i, ancestor := range e.Ancestors {
		if ancestor == 0 {
			break
		}
		if !known(ancestor) {
			continue
		}
		// The id can belong to another mount namespace by now.
		if a, ok := lookup(ancestor); ok && a.Gen == e.AncestorGens[i] {
			return ancestor, true
		}
	}
	return 0, false
}

// start is Start. Tests replace it.
var start = Start

// StartOrWarn starts the tracker for an operator whose option asks for nested
// containers. A tracker that cannot start must not stop the gadgets: it logs
// one warning and returns false, and the gadgets filter as without the
// option. The caller calls Stop when it returns true.
func StartOrWarn() bool {
	if err := start(); err != nil {
		log.Warnf("nested containers: the option is off, events of nested containers are not shown: %v", err)
		return false
	}
	return true
}

// VarSetter is the part of a gadget context that SetFilterVars needs.
type VarSetter interface {
	SetVar(name string, value any)
}

// SetFilterVars gives the map of the tracker to a gadget and turns on its
// filter for nested mount namespaces. It does nothing when the tracker does
// not run, so the gadget then filters as if the option did not exist. To call
// where the mount namespace filter of the gadget is set.
func SetFilterVars(vars VarSetter) {
	m := Map()
	if m == nil {
		return
	}
	vars.SetVar(gadgets.NestedMntNsMapName, m)
	vars.SetVar(gadgets.FilterNestedName, true)
	vars.SetVar(gadgets.HostNetnsName, hostNetns())
}

// hostNetns returns the network namespace of the host, or 0 when the tracker
// does not run or could not read it.
func hostNetns() uint32 {
	mu.RLock()
	defer mu.RUnlock()
	if current == nil {
		return 0
	}
	return current.hostNetns
}

// Resolve returns the nearest ancestor of the mount namespace mntns for which
// known returns true: the namespace it was created from, directly or through
// other namespaces. mntns itself is not tried. An ancestor whose id was given
// to another mount namespace since is not returned.
func Resolve(mntns uint64, known func(uint64) bool) (uint64, bool) {
	mu.RLock()
	defer mu.RUnlock()

	// Most events that reach this are of the host.
	if current == nil || mntns == current.hostNs {
		return 0, false
	}
	return resolve(mntns, current.lookup, known)
}

// The time between two runs of the cleanup, and how long the entry of a
// namespace without process is kept. Variables for the tests.
var (
	cleanupInterval = time.Minute
	cleanupGrace    = time.Minute
)
