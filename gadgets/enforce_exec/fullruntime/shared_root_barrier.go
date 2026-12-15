// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"errors"
	"fmt"
	"runtime"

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
// stash runs (proveSharedSetnsStash).
func verifySharedRootBarrier(gc operators.GadgetContext, receipts map[string]*operators.NativeAttachment) error {
	hooks, err := sharedRootBarrierHooks(receipts)
	if err == nil {
		err = rootbarrier.Verify(gc, hooks)
	}
	if err == nil {
		err = proveSharedSetnsStash(gc, receipts)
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

// sharedSetnsStashProgram is the K3 setns target stash: the fexit of
// proc_ns_file, which the root barrier's capable hook reads (README, "Root
// barrier"). proc_ns_file does not run during a fork, exec and exit, so the
// attach canary does not wait for it (runSharedAttachCanary):
// proveSharedSetnsStash does, at the barrier's start check.
const sharedSetnsStashProgram = "real_owner_ns_file"

// sharedSetnsStashMisses reads the kernel recursion misses
// (bpf_prog_info.recursion_misses) of the stash program. A fexit is a
// TRACING program: the trampoline skips it, with no fault in the stash, when
// it is re-entered on the same CPU (a task preempted inside it under
// preempt=full or voluntary). A setns whose runs were both skipped reads the
// stash of an earlier one, so the census counts any miss as unknown history
// (ErrSharedClassChangeUnstamped). Misses only grow for the program's
// lifetime: the refusal lasts until the node restarts. program 0: no attach
// receipt, an error.
func sharedSetnsStashMisses(program ebpf.ProgramID) func() (uint64, error) {
	return func() (uint64, error) {
		if program == 0 {
			return 0, fmt.Errorf("setns target stash: no attach receipt for %s", sharedSetnsStashProgram)
		}
		st, err := sharedProgramStats(program)
		if err != nil {
			return 0, fmt.Errorf("setns target stash: recursion misses: %w", err)
		}
		return st.RecursionMisses, nil
	}
}

func sharedProgramStats(id ebpf.ProgramID) (*ebpf.ProgramStats, error) {
	p, err := ebpf.NewProgramFromID(id)
	if err != nil {
		return nil, fmt.Errorf("program %d: %w", id, err)
	}
	defer p.Close()
	return p.Stats()
}

// sharedSetnsStashMap holds the note of each task (struct se_k3_ns_stash).
const sharedSetnsStashMap = "real_owner_ns_stashes"

// sharedSetnsStash is struct se_k3_ns_stash of full/shared_k3.h.
type sharedSetnsStash struct {
	Kind, Inum uint32
	Faults     uint64
}

// sharedSetnsProbe makes one setns into this process's own mount namespace
// on a thread of its own that exits after it (locked, never unlocked), and
// requires that the stash program noted that namespace in the thread's own
// entry of stashes. The thread shares its fs with the other threads, so the
// kernel refuses the setns inside mntns_install (EINVAL): the stash program
// runs and nothing changes. Any other setns error is a failed probe (it may
// have stopped before the stash program): it is returned, not swallowed. The
// agent's cgroup has no route, so the barrier allows it. Before Linux 6.9 a
// pidfd cannot name a thread: the entry is not read there and only the
// caller's run count is left. setns is unix.Setns except in tests.
func sharedSetnsProbe(stashes *ebpf.Map, setns func(fd, nstype int) error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		done <- func() error {
			fd, err := unix.Open("/proc/self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				return err
			}
			self, err := unix.PidfdOpen(unix.Gettid(), unix.PIDFD_THREAD)
			named := !errors.Is(err, unix.EINVAL)
			if named {
				if err != nil {
					return fmt.Errorf("pidfd of the probe thread: %w", err)
				}
				defer unix.Close(self)
				// An earlier setns of this thread must not pass for this one.
				if err := stashes.Delete(int32(self)); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					return fmt.Errorf("clear %s: %w", sharedSetnsStashMap, err)
				}
			}
			// The setns is refused inside the hook (own fs, shared): EINVAL
			// is expected, anything else means it did not reach the hook.
			if err := setns(fd, unix.CLONE_NEWNS); err != nil && !errors.Is(err, unix.EINVAL) {
				return fmt.Errorf("probe setns: %w", err)
			}
			if !named {
				return nil
			}
			var have sharedSetnsStash
			if err := stashes.Lookup(int32(self), &have); err != nil {
				return fmt.Errorf("the setns left no entry in %s: %w", sharedSetnsStashMap, err)
			}
			if have.Kind != unix.CLONE_NEWNS || uint64(have.Inum) != st.Ino {
				return fmt.Errorf("the setns into mount namespace %d noted kind %#x inum %d", st.Ino, have.Kind, have.Inum)
			}
			return nil
		}()
	}()
	return <-done
}

// proveSharedSetnsStash requires that this kernel's setns reaches
// proc_ns_file (an LTO kernel could inline it): the probe's own setns left
// its namespace in the stash (sharedSetnsProbe). The program's run count
// must also increase across the probe (BPF run statistics enabled for its
// own duration); it counts every task of the node, so alone it is weaker
// (Linux before 6.9). A failure is node NotReady, like a silent hook of the
// attach canary.
func proveSharedSetnsStash(gc operators.GadgetContext, receipts map[string]*operators.NativeAttachment) error {
	value, _ := gc.GetVar(operators.MapPrefix + sharedSetnsStashMap)
	stashes, _ := value.(*ebpf.Map)
	if stashes == nil {
		return fmt.Errorf("setns target stash: map %s was not published", sharedSetnsStashMap)
	}
	return proveSharedSetnsStashWith(stashes, receipts, unix.Setns)
}

func proveSharedSetnsStashWith(stashes *ebpf.Map, receipts map[string]*operators.NativeAttachment, setns func(fd, nstype int) error) error {
	r := receipts[sharedSetnsStashProgram]
	if r == nil {
		return fmt.Errorf("setns target stash: no attach receipt for %s", sharedSetnsStashProgram)
	}
	stats, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	if err != nil {
		return fmt.Errorf("setns target stash: BPF run statistics: %w", err)
	}
	defer stats.Close()
	before, err := sharedProgramStats(ebpf.ProgramID(r.ProgramID))
	if err != nil {
		return fmt.Errorf("setns target stash: %w", err)
	}
	if err := sharedSetnsProbe(stashes, setns); err != nil {
		return fmt.Errorf("setns target stash: probe: %w", err)
	}
	after, err := sharedProgramStats(ebpf.ProgramID(r.ProgramID))
	if err != nil {
		return fmt.Errorf("setns target stash: %w", err)
	}
	if after.RunCount <= before.RunCount {
		return fmt.Errorf("setns target stash: %s (proc_ns_file) attached but never ran during a setns", sharedSetnsStashProgram)
	}
	return nil
}
