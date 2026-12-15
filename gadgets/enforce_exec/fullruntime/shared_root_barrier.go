// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"fmt"
	"maps"
	"runtime"
	"slices"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/common/rootbarrier"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// The root barrier of the product object (gadgets/common/root_barrier.h,
// kubescape/inspektor-gadget#26): seven rb_* programs in the pinned attach
// set (sharedCandidateAttachSet) and the task_alloc body inline in the
// product's task_alloc source program. README, "Root barrier".
const (
	// sharedRootBarrierTaskAlloc carries the barrier's task_alloc body. Its
	// kernel name (15 characters) is not unique, so the attestation matches
	// it by program ID (rootbarrier.WithProgramID).
	sharedRootBarrierTaskAlloc = "opaque_real_owner_child_source_candidate"
)

// sharedRootBarrierPrograms are the barrier's own programs in the attach set:
// every rootbarrier.Hooks program except the task_alloc one (inline in the
// source program). Their hooks (chroot, pivot_root, userns_create, capable,
// sb_mount, move_mount, sb_umount) need not fire during a fork, exec and
// exit, so the attach canary does not wait for them (runSharedAttachCanary):
// the barrier self-test (verifySharedRootBarrier, before the canary on a
// product node) proves that each of them ran, by its denial of a real
// operation.
var sharedRootBarrierPrograms = func() map[string]bool {
	out := map[string]bool{}
	for _, h := range rootbarrier.Hooks {
		if h.LSM != "task_alloc" {
			out[h.Program] = true
		}
	}
	return out
}()

// sharedRootBarrierHooks is rootbarrier.Hooks with the task_alloc hook
// matched by the kernel ID of the source program that carries it.
func sharedRootBarrierHooks(receipts map[string]*operators.NativeAttachment) ([]rootbarrier.Hook, error) {
	receipt := receipts[sharedRootBarrierTaskAlloc]
	if receipt == nil || receipt.ProgramID == 0 {
		return nil, fmt.Errorf("root barrier: no attach receipt for %s", sharedRootBarrierTaskAlloc)
	}
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(receipt.ProgramID))
	if err != nil {
		return nil, fmt.Errorf("root barrier: program %s (ID %d): %w", sharedRootBarrierTaskAlloc, receipt.ProgramID, err)
	}
	defer prog.Close()
	return rootbarrier.WithProgramID(rootbarrier.Hooks, "task_alloc", prog)
}

// verifySharedRootBarrier is the barrier's start check of a product node.
// It runs in startLiveCandidate after the kernel gate admitted the kernel
// (admitSharedProductImage) and after every attach receipt passed its
// presence check (nativeattach.CheckPresent): rootbarrier.Verify attests
// that BPF LSM is active, ftrace is enabled, each hook signature matches and
// each barrier program has a live LSM link, then runs the self-test, which
// sees real operations denied. Any failure is node NotReady
// (ErrSharedNodeNotReady): the node never starts. After start, the link of
// each rb_* program is a pinned attach receipt, checked on every Ready like
// the others (sharedLiveHealth.checks). It then proves the K3 setns target
// stash runs (proveSharedMntnsStash).
func verifySharedRootBarrier(gc operators.GadgetContext, receipts map[string]*operators.NativeAttachment) error {
	hooks, err := sharedRootBarrierHooks(receipts)
	if err == nil {
		err = rootbarrier.Verify(gc, hooks)
	}
	if err == nil {
		err = proveSharedMntnsStash(receipts)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSharedNodeNotReady, err)
	}
	return nil
}

// sharedRootBarrierFaultRead reads the barrier's predicate faults: both
// cells of root_barrier_faults (Strict faults denied, Audit faults
// allowed), summed over CPUs and cells.
type sharedRootBarrierFaultRead func() (uint64, error)

// borrowSharedRootBarrierFaults reads root_barrier_faults through the map
// handle the eBPF operator published; the operator owns it.
func borrowSharedRootBarrierFaults(gc operators.GadgetContext) (sharedRootBarrierFaultRead, error) {
	value, _ := gc.GetVar(operators.MapPrefix + rootbarrier.FaultsMap)
	m, _ := value.(*ebpf.Map)
	if m == nil {
		return nil, fmt.Errorf("shared candidate map %s was not published", rootbarrier.FaultsMap)
	}
	return func() (uint64, error) {
		faults, err := rootbarrier.Faults(m)
		if err != nil {
			return 0, err
		}
		var total uint64
		for _, n := range faults {
			if total+n < total {
				return 0, fmt.Errorf("%s overflows", rootbarrier.FaultsMap)
			}
			total += n
		}
		return total, nil
	}, nil
}

// sharedMntnsPrograms are the K3 setns target stash: the fentry and fexit of
// mntns_install, which the root barrier's capable hook reads (README, "Root
// barrier"). mntns_install runs only on a mount namespace setns, never
// during a fork, exec and exit, so the attach canary does not wait for them
// (runSharedAttachCanary): proveSharedMntnsStash does, at the barrier's
// start check.
var sharedMntnsPrograms = map[string]bool{
	"real_owner_mntns_enter": true,
	"real_owner_mntns_exit":  true,
}

// sharedCgroupLeaveProgram is the K3 fentry of css_set_move_task: a task
// that leaves an Audit route's cgroup is sticky. It runs at every fork, so
// the attach canary proves it.
const sharedCgroupLeaveProgram = "real_owner_cgroup_leave"

// sharedK3TracingPrograms are the TRACING programs K3 relies on.
func sharedK3TracingPrograms() []string {
	return append(slices.Sorted(maps.Keys(sharedMntnsPrograms)), sharedCgroupLeaveProgram)
}

// sharedK3RecursionMisses sums the kernel recursion misses
// (bpf_prog_info.recursion_misses) of sharedK3TracingPrograms. A fentry or
// fexit is a TRACING program: the trampoline skips it, with no fault, when
// it is re-entered on the same CPU (a task preempted inside it under
// preempt=full or voluntary). A skipped mntns_install fexit can leave a
// stash that a later setns with a skipped fentry reads, and a skipped
// cgroup leave records nothing, so the census counts any miss as unknown
// history (ErrSharedClassChangeUnstamped). Misses only grow for the
// programs' lifetime: the refusal lasts until the node restarts.
func sharedK3RecursionMisses(programs []ebpf.ProgramID) func() (uint64, error) {
	return func() (uint64, error) {
		if want := len(sharedK3TracingPrograms()); len(programs) != want {
			return 0, fmt.Errorf("K3 tracing programs: %d of %d attach receipts", len(programs), want)
		}
		var total uint64
		for _, id := range programs {
			p, err := ebpf.NewProgramFromID(id)
			if err != nil {
				return 0, fmt.Errorf("K3 tracing program %d: %w", id, err)
			}
			st, err := p.Stats()
			p.Close()
			if err != nil {
				return 0, fmt.Errorf("K3 tracing programs: recursion misses: %w", err)
			}
			total += st.RecursionMisses
		}
		return total, nil
	}
}

// sharedMntnsProbe makes one setns into this process's own mount namespace
// on a thread of its own that exits after it (locked, never unlocked). The
// thread shares its fs with the other threads, so the kernel refuses the
// setns inside mntns_install (EINVAL): both stash programs run and nothing
// changes. The agent's cgroup has no route, so the barrier allows it.
// A variable for tests.
var sharedMntnsProbe = func() error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		fd, err := unix.Open("/proc/self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			_ = unix.Setns(fd, unix.CLONE_NEWNS)
			_ = unix.Close(fd)
		}
		done <- err
	}()
	return <-done
}

// proveSharedMntnsStash requires that both stash programs' run counts
// increase across sharedMntnsProbe (BPF run statistics enabled for its own
// duration). A program that never ran is node NotReady, like a silent hook
// of the attach canary.
func proveSharedMntnsStash(receipts map[string]*operators.NativeAttachment) error {
	stats, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	if err != nil {
		return fmt.Errorf("setns target stash: BPF run statistics: %w", err)
	}
	defer stats.Close()
	runs := func() (map[string]uint64, error) {
		out := map[string]uint64{}
		for name := range sharedMntnsPrograms {
			r := receipts[name]
			if r == nil {
				return nil, fmt.Errorf("setns target stash: no attach receipt for %s", name)
			}
			p, err := ebpf.NewProgramFromID(ebpf.ProgramID(r.ProgramID))
			if err != nil {
				return nil, fmt.Errorf("setns target stash: program %s: %w", name, err)
			}
			st, err := p.Stats()
			p.Close()
			if err != nil {
				return nil, fmt.Errorf("setns target stash: program %s: %w", name, err)
			}
			out[name] = st.RunCount
		}
		return out, nil
	}
	before, err := runs()
	if err != nil {
		return err
	}
	if err := sharedMntnsProbe(); err != nil {
		return fmt.Errorf("setns target stash: probe: %w", err)
	}
	after, err := runs()
	if err != nil {
		return err
	}
	for name := range sharedMntnsPrograms {
		if after[name] <= before[name] {
			return fmt.Errorf("setns target stash: %s (mntns_install) attached but never ran during a setns", name)
		}
	}
	return nil
}
