// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// The live class change on the kernel (README "Live mode switch: kernel
// contract"), isolated exact-kernel VM only. They need an object with the
// K1-K3 kernel side (one carrying se_k3_routes and opaque_real_route_census,
// for example an amd64 g19pkg128 built from this branch) in the M4
// environment (IG_SHARED_M4_OBJECT, IG_SHARED_M4_CGROUP_ROOT,
// IG_SHARED_M4_HANDLER_SYMBOL). On a pinned (pre-K3) object they fail:
// the node does not advertise the class change.

func sharedClassChangeStart(t *testing.T) *sharedM4Env {
	t.Helper()
	e := sharedM4Start(t)
	if !e.node.SupportsClassChange() {
		t.Fatal("IG_SHARED_M4_OBJECT does not advertise the class change (no se_k3_routes / opaque_real_route_census)")
	}
	return e
}

func sharedClassChangePolicy(name string, mode fullpolicy.Mode) SharedBindingPolicy {
	return SharedBindingPolicy{Source: sharedM4Policy(name, "1", mode, fullpolicy.Deny), Container: name, AllowClassChange: true}
}

// TestSharedNodeClassChangeLiveAttached: a Strict route switches to Audit
// and back on the running container, without a new binding. The census of
// the real cgroup counts the adopted init (iterated, tracked, not tainted)
// and is eligible before the Audit -> Strict commit; the verdicts follow
// the committed class (Strict denies the euid 1000 exec, Audit runs it, and
// its short-lived process leaves no taint once reaped); slot, scope and
// incarnation are kept.
func TestSharedNodeClassChangeLiveAttached(t *testing.T) {
	e := sharedClassChangeStart(t)
	init := startSharedPipeInit(t, e.cgroup("live"), "ig15-g019-m4-live-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("live", fullpolicy.Enforce)); err != nil {
		t.Fatalf("publish Strict (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)
	strict := mustRoute(t, e.pub, slot)
	smoke := func(step, want string) {
		t.Helper()
		var verdict string
		sharedM4RequireCountedE(t, e.gc, step, e.cmd, func() error {
			var err error
			verdict, err = init.smokeE(e.ctx)
			return err
		})
		if verdict != want {
			t.Fatalf("%s verdicts %q, want %q", step, verdict, want)
		}
	}
	smoke("Strict", "r0=0 r1000=126")

	audit, err := s.Publish(e.ctx, sharedClassChangePolicy("live", fullpolicy.Audit))
	if err != nil {
		t.Fatalf("Strict -> Audit: %v", err)
	}
	if audit.Class != sharedClassAudit || audit.Scope != strict.Scope || audit.Incarnation != strict.Incarnation || audit.Generation != strict.Generation+1 {
		t.Fatalf("Strict -> Audit route %+v from %+v", audit, strict)
	}
	if st := s.Inspect(); st.Fault != nil || st.RouteSlot != slot {
		t.Fatalf("binding after Strict -> Audit: %+v", st)
	}

	// No exec under Audit yet: the census sees the adopted init, tracked
	// and clean.
	eligibility, err := s.ClassChangeEligibility(e.ctx)
	if err != nil || !eligibility.Eligible || eligibility.Census.Iterated == 0 || eligibility.Census.Untracked != 0 || eligibility.LastRefusal != nil {
		t.Fatalf("eligibility of the clean Audit route: %+v %v", eligibility, err)
	}
	// The verdicts follow the committed class: under Audit the euid 1000
	// exec runs. Its process exits at once, so the taint it left goes with
	// it (K3 counts live tasks only): the route is eligible again once the
	// smoke's children are reaped, bounded.
	smoke("Audit", "r0=0 r1000=0")
	deadline := time.Now().Add(10 * time.Second)
	for {
		eligibility, err = s.ClassChangeEligibility(e.ctx)
		if err == nil && eligibility.Eligible {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("eligibility after the Audit smoke: %+v %v", eligibility, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if eligibility.Census.Tainted != 0 || eligibility.Census.Sticky != 0 || eligibility.LastRefusal != nil {
		t.Fatalf("census after the Audit smoke: %+v", eligibility)
	}
	back, err := s.Publish(e.ctx, sharedClassChangePolicy("live", fullpolicy.Enforce))
	if err != nil {
		t.Fatalf("Audit -> Strict: %v", err)
	}
	if back.Class != sharedClassStrict || back.Incarnation != strict.Incarnation || back.Generation != audit.Generation+1 {
		t.Fatalf("Audit -> Strict route %+v", back)
	}
	smoke("Strict again", "r0=0 r1000=126")
}

// TestSharedNodeClassChangeTaintedAttached: under Audit a process of the
// cgroup runs an exec the policy would deny (euid 1000; the policy allows
// root only) and stays alive (sleep): its TASK is tainted. While it lives,
// the census counts it, ClassChangeEligibility is not eligible, and the
// Audit -> Strict publish is refused with ErrSharedClassChangeTainted (the
// counts in a *SharedClassChangeTaintedError), last-good Audit kept; the
// refusal is the eligibility's LastRefusal. Once the process is killed and
// reaped, the taint is gone (K3 counts live tasks only: SUB-10616, live
// sources clear when the process exits): the route is eligible again and
// the switch commits. A short-lived would-deny exec could not test this:
// it exits before the census.
func TestSharedNodeClassChangeTaintedAttached(t *testing.T) {
	e := sharedClassChangeStart(t)
	init := startSharedPipeInit(t, e.cgroup("taint"), "ig15-g019-m4-taint-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("taint", fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)
	before, err := s.ClassChangeEligibility(e.ctx)
	if err != nil || !before.Eligible || before.Census.Tainted != 0 {
		t.Fatalf("eligibility before any would-deny exec: %+v %v", before, err)
	}
	out, code, err := init.run(e.ctx, "setpriv --reuid=1000 --regid=1000 --clear-groups /bin/sleep 600 >/dev/null 2>&1 & echo $!")
	pid, perr := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || code != 0 || perr != nil {
		t.Fatalf("start the would-deny process: %q %d %v %v", out, code, err, perr)
	}
	killed := false
	defer func() {
		if !killed {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	}()
	// The census must see the tainted task: wait until its exec completed
	// (the terminal sets the word), bounded.
	var eligibility SharedClassChangeEligibility
	deadline := time.Now().Add(10 * time.Second)
	for {
		eligibility, err = s.ClassChangeEligibility(e.ctx)
		if err != nil {
			t.Fatalf("eligibility with the would-deny process alive: %v", err)
		}
		if eligibility.Census.Tainted > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if eligibility.Eligible || eligibility.Census.Tainted == 0 {
		t.Fatalf("eligibility with the would-deny process alive: %+v", eligibility)
	}
	last := mustRoute(t, e.pub, slot)
	_, err = s.Publish(e.ctx, sharedClassChangePolicy("taint", fullpolicy.Enforce))
	var tainted *SharedClassChangeTaintedError
	if !errors.Is(err, ErrSharedClassChangeTainted) || !errors.As(err, &tainted) || tainted.Census.Tainted == 0 {
		t.Fatalf("Audit -> Strict with the would-deny process alive: %v", err)
	}
	if have := mustRoute(t, e.pub, slot); have != last {
		t.Fatalf("route after the refusal %+v, last-good %+v", have, last)
	}
	if st := s.Inspect(); st.Fault != nil {
		t.Fatalf("binding after the refusal: %+v", st)
	}
	again, err := s.ClassChangeEligibility(e.ctx)
	if err != nil || again.Eligible || !errors.Is(again.LastRefusal, ErrSharedClassChangeTainted) {
		t.Fatalf("eligibility after the refusal: %+v %v", again, err)
	}

	// The process exits: kill it and let the init reap it.
	killed = true
	if _, code, err := init.run(e.ctx, "kill -9 "+strconv.Itoa(pid)+"; wait "+strconv.Itoa(pid)+"; true"); err != nil || code != 0 {
		t.Fatalf("kill and reap %d: %d %v", pid, code, err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		eligibility, err = s.ClassChangeEligibility(e.ctx)
		if err == nil && eligibility.Eligible {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("eligibility after the would-deny process exited: %+v %v", eligibility, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if eligibility.Census.Tainted != 0 || eligibility.Census.Sticky != 0 {
		t.Fatalf("census after the would-deny process exited: %+v", eligibility.Census)
	}
	state, err := s.Publish(e.ctx, sharedClassChangePolicy("taint", fullpolicy.Enforce))
	if err != nil || state.Class != sharedClassStrict {
		t.Fatalf("Audit -> Strict after the would-deny process exited: %+v %v", state, err)
	}
	if have := mustRoute(t, e.pub, slot); have.Incarnation != last.Incarnation || have.Scope != last.Scope || have.Class != sharedClassStrict {
		t.Fatalf("route after the switch %+v, before %+v", have, last)
	}
	if st := s.Inspect(); st.Fault != nil {
		t.Fatalf("binding after the switch: %+v", st)
	}
	if got := init.smoke(t, e.ctx); got != "r0=0 r1000=126" {
		t.Fatalf("Strict verdicts after the switch: %q", got)
	}
}

// TestSharedNodeClassChangeDrainAttached: a child of the adopted init is
// stopped inside its exec (PTRACE_O_TRACEEXEC), holding the route. The
// Strict -> Audit publish waits up to the drain timeout and is refused
// retryably (ErrSharedRevisionDraining), last-good Strict kept; after the
// tracee is detached the same publish commits.
func TestSharedNodeClassChangeDrainAttached(t *testing.T) {
	e := sharedM4StartWith(t, func(c *SharedNodeConfig) { c.RevisionDrainTimeout = 2 * time.Second })
	if !e.node.SupportsClassChange() {
		t.Fatal("IG_SHARED_M4_OBJECT does not advertise the class change")
	}
	init := startSharedPipeInit(t, e.cgroup("drain"), "ig15-g019-m4-ccdrain-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("ccdrain", fullpolicy.Enforce)); err != nil {
		t.Fatalf("publish Strict (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)

	fifo := filepath.Join(t.TempDir(), "tracee")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	out, code, err := init.run(e.ctx, "(read l < "+fifo+"; exec /bin/true) >/dev/null 2>&1 & echo $!")
	pid, perr := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || code != 0 || perr != nil {
		t.Fatalf("start tracee: %q %d %v %v", out, code, err, perr)
	}
	tracer := newSharedTracer()
	defer tracer.close()
	if err := tracer.run(func() error {
		_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_SEIZE, uintptr(pid), 0, unix.PTRACE_O_TRACEEXEC, 0, 0)
		if errno != 0 {
			return errno
		}
		return nil
	}); err != nil {
		t.Fatalf("PTRACE_SEIZE %d: %v", pid, err)
	}
	w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("go\n")
	_ = w.Close()
	if err := tracer.run(func() error {
		var status unix.WaitStatus
		if _, err := unix.Wait4(pid, &status, unix.WALL, nil); err != nil {
			return err
		}
		if !status.Stopped() || status.TrapCause() != unix.PTRACE_EVENT_EXEC {
			return errors.New("tracee did not stop at its exec event: " + strconv.Itoa(int(status)))
		}
		return nil
	}); err != nil {
		t.Fatalf("wait for the exec stop: %v", err)
	}

	last := mustRoute(t, e.pub, slot)
	_, err = s.Publish(e.ctx, sharedClassChangePolicy("ccdrain", fullpolicy.Audit))
	if !errors.Is(err, ErrSharedRevisionDraining) || !errors.Is(err, ErrSharedRetryableRefusal) {
		t.Fatalf("Strict -> Audit while an exec holds the route: %v", err)
	}
	if have := mustRoute(t, e.pub, slot); have != last {
		t.Fatalf("route after the drain refusal %+v, last-good %+v", have, last)
	}
	if err := tracer.run(func() error { return unix.PtraceDetach(pid) }); err != nil {
		t.Fatalf("PTRACE_DETACH: %v", err)
	}
	state, err := s.Publish(e.ctx, sharedClassChangePolicy("ccdrain", fullpolicy.Audit))
	if err != nil || state.Class != sharedClassAudit {
		t.Fatalf("Strict -> Audit after the exec completed: %+v %v", state, err)
	}
}

// TestSharedNodeRevisionContextEndedAttached (SUB-10701): a Strict -> Audit
// publish whose context ends while the slot lock or the stage lock is held is
// ErrSharedRevisionNotCommitted, proven by the real route: it is unchanged and
// still enforces Strict, and the same publish commits once the lock is free.
func TestSharedNodeRevisionContextEndedAttached(t *testing.T) {
	e := sharedClassChangeStart(t)
	init := startSharedPipeInit(t, e.cgroup("ended"), "ig15-g019-m4-ended-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("ended", fullpolicy.Enforce)); err != nil {
		t.Fatalf("publish Strict (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)
	strict := mustRoute(t, e.pub, slot)
	for _, l := range []struct {
		name string
		lock sharedCtxLock
	}{{"slot lock", e.cmd.slotLock(slot)}, {"stage lock", e.cmd.stageLock}} {
		if err := l.lock.lock(e.ctx); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(e.ctx, 200*time.Millisecond)
		_, err := s.Publish(ctx, sharedClassChangePolicy("ended", fullpolicy.Audit))
		cancel()
		l.lock.unlock()
		if !errors.Is(err, ErrSharedRevisionNotCommitted) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v, want ErrSharedRevisionNotCommitted", l.name, err)
		}
		if have := mustRoute(t, e.pub, slot); have != strict {
			t.Errorf("%s: route %+v, want %+v", l.name, have, strict)
		}
		if verdict, err := init.smokeE(e.ctx); err != nil || verdict != "r0=0 r1000=126" {
			t.Errorf("%s: verdicts %q %v, want Strict", l.name, verdict, err)
		}
	}
	if state, err := s.Publish(e.ctx, sharedClassChangePolicy("ended", fullpolicy.Audit)); err != nil || state.Class != sharedClassAudit {
		t.Fatalf("Strict -> Audit with the locks free: %+v %v", state, err)
	}
}

// TestSharedNodeClassChangeStashMissesAttached (#83 round 5): the live
// commander reads the real recursion misses of the setns target
// stash program (zero on this node), and a nonzero count (forced through the
// reader: a real trampoline recursion miss cannot be provoked on demand)
// makes the census history unknown: no eligibility, the Audit -> Strict
// publish refused with ErrSharedClassChangeUnstamped (never
// ErrSharedClassChangeTainted) the Audit route kept, and the node
// Degraded with the reason (round 9).
func TestSharedNodeClassChangeStashMissesAttached(t *testing.T) {
	e := sharedClassChangeStart(t)
	init := startSharedPipeInit(t, e.cgroup("miss"), "ig15-g019-m4-miss-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("miss", fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	slot := s.Inspect().RouteSlot
	sharedM4RequireAdopted(t, e.gc, slot)
	publisher, err := e.node.livePublisher(false)
	if err != nil {
		t.Fatal(err)
	}
	live, _ := publisher.(*sharedLiveProductPublisher)
	var cmd *productCommander
	if live != nil {
		cmd, _ = live.cmd.(*productCommander)
	}
	if cmd == nil || cmd.k3Misses == nil {
		t.Fatalf("live publisher %T has no setns stash recursion reader", publisher)
	}
	real := cmd.k3Misses
	if misses, err := real(); err != nil || misses != 0 {
		t.Fatalf("setns stash recursion misses %d %v, want 0 read from the live programs", misses, err)
	}
	if el, err := s.ClassChangeEligibility(e.ctx); err != nil || !el.Eligible {
		t.Fatalf("eligibility with no misses: %+v %v", el, err)
	}
	if err := e.node.k3MissesDegraded(); err != nil {
		t.Fatalf("node Degraded with no misses: %v", err)
	}
	cmd.k3Misses = func() (uint64, error) {
		misses, err := real()
		return misses + 1, err
	}
	defer func() { cmd.k3Misses = real }()
	_, err = s.ClassChangeEligibility(e.ctx)
	_, perr := s.Publish(e.ctx, sharedClassChangePolicy("miss", fullpolicy.Enforce))
	for _, err := range []error{err, perr} {
		if !errors.Is(err, ErrSharedClassChangeUnstamped) || errors.Is(err, ErrSharedClassChangeTainted) {
			t.Fatalf("with a stash recursion miss: %v, want ErrSharedClassChangeUnstamped only", err)
		}
	}
	if route := mustRoute(t, publisher, slot); route.Class != sharedClassAudit {
		t.Fatalf("route %+v after the refused switch, want Audit kept", route)
	}
	if err := e.node.Degraded(e.gc); err == nil || !strings.Contains(err.Error(), "skipped the K3 setns stash program 1 times") {
		t.Fatalf("node Degraded with a miss: %v, want the K3 reason", err)
	}
	t.Logf("STASH MISSES: live reader 0, forced miss refused as unknown history, Audit kept")
}
