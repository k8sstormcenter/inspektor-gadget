// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// A runtime exec entry (kubectl exec, crictl exec) under Audit (README "Live
// mode switch: kernel contract", K3 exit table): runc starts its init with
// CLONE_INTO_CGROUP, so the entry and every task it forks have no TASK. Its
// unevaluated births and its setns into the container's mount namespace
// move the taint sequence, not sticky: the switch is refused while the
// entry lives and commits after it exits. Every other root barrier
// operation and every event of a tracked task stays sticky. Same
// environment as shared_node_class_change_live_attached_test.go; an
// object without the untracked rule fails (sticky).

// startSharedEntry starts /bin/sh -c script (with $CG the cgroup and $INIT
// the init's pid) as runc starts an exec entry:
// cloned into cgroup from outside (CLONE_INTO_CGROUP), in the host mount
// namespace, with no TASK. With private, it is started outside the cgroup
// in its own private mount namespace instead and the script moves itself
// in (echo $$ > "$CG/cgroup.procs"): an entry whose mount operations do
// not reach the host. Closing the returned writer ends a script that
// reads its stdin. The returned func reads its stdout so far.
func startSharedEntry(t *testing.T, cgroup string, init *sharedPipeInit, script string, private bool) (*exec.Cmd, io.WriteCloser, func() string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = append(os.Environ(), "CG="+cgroup, "INIT="+strconv.Itoa(init.cmd.Process.Pid))
	if private {
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	} else {
		dir, err := os.Open(cgroup)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	// A file, not a pipe: a child left alive cannot hold Wait.
	path := filepath.Join(t.TempDir(), "out")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cmd.Stdout = file
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the exec entry in %s: %v", cgroup, err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, in, func() string {
		raw, _ := os.ReadFile(path)
		return string(raw)
	}
}

// TestSharedNodeClassChangeEntryAttached: an Audit route's exec entry
// forks (an untracked parent: unevaluated births) and joins the
// container's mount namespace (setns CLONE_NEWNS into the init's, which the
// route stamped at its first publication), as runc's stages do, then keeps
// a child alive. While it lives the census counts it untracked, sticky stays 0 and
// the Audit -> Strict publish is refused (tainted, last-good kept). After
// it exits the route is eligible and the switch commits. On an object
// without the untracked rule sticky is nonzero at the first census.
func TestSharedNodeClassChangeEntryAttached(t *testing.T) {
	e := sharedClassChangeStart(t)
	cgroup := e.cgroup("entry")
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-entry-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("entry", fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)
	before, err := s.ClassChangeEligibility(e.ctx)
	if err != nil || !before.Eligible || before.Census.Untracked != 0 || before.Census.Sticky != 0 {
		t.Fatalf("eligibility before the entry: %+v %v", before, err)
	}

	entry, in, out := startSharedEntry(t, cgroup, init, `nsenter --target "$INIT" --mount /bin/sh -c '/bin/sleep 600 & echo up; read x; kill $!; wait'`, false)
	var eligibility SharedClassChangeEligibility
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		eligibility, err = s.ClassChangeEligibility(e.ctx)
		if err != nil {
			t.Fatalf("eligibility with the entry alive: %v", err)
		}
		if strings.Contains(out(), "up") && eligibility.Census.Untracked >= 2 || time.Now().After(deadline) {
			break
		}
	}
	// sh execs nsenter, which execs sh (ENTRY execs); that sh forks
	// sleep: 2 untracked tasks.
	if eligibility.Eligible || eligibility.Census.Untracked < 2 || eligibility.Census.Sticky != 0 {
		t.Fatalf("eligibility with the entry alive (want >= 2 untracked: sh, sleep; sticky 0): %+v", eligibility)
	}
	last := mustRoute(t, e.pub, slot)
	_, err = s.Publish(e.ctx, sharedClassChangePolicy("entry", fullpolicy.Enforce))
	var tainted *SharedClassChangeTaintedError
	if !errors.Is(err, ErrSharedClassChangeTainted) || !errors.As(err, &tainted) || tainted.Census.Untracked == 0 || tainted.Census.Sticky != 0 {
		t.Fatalf("Audit -> Strict with the entry alive: %v", err)
	}
	if have := mustRoute(t, e.pub, slot); have != last {
		t.Fatalf("route after the refusal %+v, last-good %+v", have, last)
	}

	// The entry exits.
	_ = in.Close()
	if err := entry.Wait(); err != nil {
		t.Fatalf("entry exit: %v (output %q)", err, out())
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		eligibility, err = s.ClassChangeEligibility(e.ctx)
		if err == nil && eligibility.Eligible {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("eligibility after the entry exited: %+v %v", eligibility, err)
		}
	}
	if eligibility.Census.Untracked != 0 || eligibility.Census.Sticky != 0 || eligibility.Census.TaintSequence == before.Census.TaintSequence {
		t.Fatalf("census after the entry exited (want the sequence moved, sticky 0): %+v before %+v", eligibility.Census, before.Census)
	}
	state, err := s.Publish(e.ctx, sharedClassChangePolicy("entry", fullpolicy.Enforce))
	if err != nil || state.Class != sharedClassStrict || state.Incarnation != last.Incarnation {
		t.Fatalf("Audit -> Strict after the entry exited: %+v %v", state, err)
	}
	if got := init.smoke(t, e.ctx); got != "r0=0 r1000=126" {
		t.Fatalf("Strict verdicts after the switch: %q", got)
	}
	t.Logf("ENTRY slot %d census before %+v after %+v", slot, before.Census, eligibility.Census)
}

// TestSharedNodeClassChangeEntryStickyAttached: what the untracked rule
// leaves sticky. Each case runs on its own Audit route; once the task that
// did it is gone, the census must still report sticky and the route stays
// ineligible:
//   - an exec entry's mount, unshare(CLONE_NEWNS) and chroot (root barrier
//     operations other than setns);
//   - an exec entry's setns into the host mount namespace (not the
//     container's: it could hand a host fd to a tracked task);
//   - a tracked task's setns into its own mount namespace;
//   - a tracked task's unevaluated birth (a fork past the route's TASK
//     quota: the target constructs no TASK).
func TestSharedNodeClassChangeEntryStickyAttached(t *testing.T) {
	var e *sharedM4Env
	entry := func(script string) func(t *testing.T, cgroup string, init *sharedPipeInit) {
		return func(t *testing.T, cgroup string, init *sharedPipeInit) {
			cmd, _, out := startSharedEntry(t, cgroup, init, `echo $$ > "$CG/cgroup.procs" && `+script, true)
			if err := cmd.Wait(); err != nil {
				t.Fatalf("entry %q: %v (output %q)", script, err, out())
			}
		}
	}
	tracked := func(line string) func(t *testing.T, cgroup string, init *sharedPipeInit) {
		return func(t *testing.T, _ string, init *sharedPipeInit) {
			if out, code, err := init.run(e.ctx, line); err != nil || code != 0 {
				t.Fatalf("tracked %q: %q %d %v", line, out, code, err)
			}
		}
	}
	for _, c := range []struct {
		name string
		do   func(t *testing.T, cgroup string, init *sharedPipeInit)
	}{
		{"entry-mount", entry(`mount -t tmpfs none /mnt`)},
		{"entry-unshare", entry(`unshare -m /bin/true`)},
		{"entry-chroot", entry(`chroot / /bin/true`)},
		{"entry-setns-host", entry(`nsenter --mount=/proc/1/ns/mnt /bin/true`)},
		{"tracked-setns", tracked(`nsenter --mount=/proc/self/ns/mnt /bin/true`)},
		// bash: dash exits on a refused fork. 1024 sleeps exceed the TASK
		// quota of every profile; the ones past it are unevaluated.
		{"tracked-birth", tracked(`pids=; for i in $(seq 1024); do /bin/sleep 600 & pids="$pids $!"; done; kill $pids; wait; true`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A node per case: the M4 profile has 2 bindings.
			e = sharedClassChangeStart(t)
			cgroup := e.cgroup("sticky-" + c.name)
			init := startSharedPipeInitShell(t, cgroup, "ig15-g019-m4-sticky-init", "/bin/bash")
			s := e.bind(init)
			if _, err := s.Publish(e.ctx, sharedClassChangePolicy("sticky-"+c.name, fullpolicy.Audit)); err != nil {
				t.Fatalf("publish Audit (adoption): %v", err)
			}
			slot := s.Inspect().RouteSlot
			sharedM4RequireAdopted(t, e.gc, slot)
			before, err := s.ClassChangeEligibility(e.ctx)
			if err != nil || !before.Eligible || before.Census.Sticky != 0 {
				t.Fatalf("eligibility before %s: %+v %v", c.name, before, err)
			}
			c.do(t, cgroup, init)
			// Only the init is left: nothing live blocks, sticky does.
			var eligibility SharedClassChangeEligibility
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				eligibility, err = s.ClassChangeEligibility(e.ctx)
				if err == nil && eligibility.Census.Untracked == 0 && eligibility.Census.Tainted == 0 || time.Now().After(deadline) {
					break
				}
			}
			if err != nil || eligibility.Eligible || eligibility.Census.Sticky == 0 || eligibility.Census.Untracked != 0 {
				t.Fatalf("eligibility after %s (want sticky, nothing live): %+v %v", c.name, eligibility, err)
			}
			if _, err := s.Publish(e.ctx, sharedClassChangePolicy("sticky-"+c.name, fullpolicy.Enforce)); !errors.Is(err, ErrSharedClassChangeTainted) {
				t.Fatalf("Audit -> Strict after %s: %v", c.name, err)
			}
			procs, _ := os.ReadFile(filepath.Join(cgroup, "cgroup.procs"))
			t.Logf("STICKY %s census %+v procs %q", c.name, eligibility.Census, strconv.Quote(strings.TrimSpace(string(procs))))
		})
	}
}
