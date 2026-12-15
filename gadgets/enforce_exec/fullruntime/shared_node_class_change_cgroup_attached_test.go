// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && enforce_exec_shared_qualification

package fullruntime

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestSharedNodeClassChangeCgroupLeaveLimitAttached pins a known limit, not
// a guarantee (README gap 5; #83 round 9): an exec entry's task that moved to
// a child cgroup under Audit is not counted by the census, so Audit -> Strict
// commits while it lives, and Strict does not enforce in that cgroup: the
// same denied exec of the adopted init gives 126 in the route's cgroup and
// runs in the child.
func TestSharedNodeClassChangeCgroupLeaveLimitAttached(t *testing.T) {
	e := sharedClassChangeStart(t)
	cgroup := e.cgroup("leave")
	child := filepath.Join(cgroup, "x")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // before the parent's own cleanup
		sharedM4KillCgroup(child)
		for i := 0; i < 250 && os.Remove(child) != nil; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	})
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-leave-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("leave", fullpolicy.Audit)); err != nil {
		t.Fatalf("publish Audit (adoption): %v", err)
	}
	sharedM4RequireAdopted(t, e.gc, s.Inspect().RouteSlot)
	cmd, _, out := startSharedEntry(t, cgroup, init, `/bin/sleep 600 >/dev/null 2>&1 & echo $! > `+child+`/cgroup.procs`, false)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("entry: %v (output %q)", err, out())
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		el, err := s.ClassChangeEligibility(e.ctx)
		if err == nil && el.Eligible && el.Census.Sticky == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("eligibility %+v %v, want the documented limit (the task in the child cgroup is not counted)", el, err)
		}
	}
	if left := sharedM4Procs(t, child); len(left) != 1 {
		t.Fatalf("premise: tasks %v in the child cgroup, want 1", left)
	}
	if _, err := s.Publish(e.ctx, sharedClassChangePolicy("leave", fullpolicy.Enforce)); err != nil {
		t.Fatalf("Audit -> Strict: %v", err)
	}
	const denied = `setpriv --reuid=1000 --regid=1000 --clear-groups /bin/true; echo $?`
	in, _, err := init.run(e.ctx, denied)
	if err != nil {
		t.Fatal(err)
	}
	moved, _, err := init.run(e.ctx, `echo $$ > `+child+`/cgroup.procs && `+denied)
	if err != nil {
		t.Fatal(err)
	}
	if in != "126" || moved != "0" {
		t.Fatalf("denied exec: rc %q in the cgroup, %q in the child; want 126 and 0", in, moved)
	}
	t.Logf("LIMIT: committed with a task in the child cgroup; Strict rc %s in the route's cgroup, %s in the child", in, moved)
}
