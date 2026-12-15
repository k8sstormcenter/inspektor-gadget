// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// sharedEscapeCgroup creates dir and, at cleanup, kills what is left in it
// and removes it.
func sharedEscapeCgroup(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// cgroup.kill is refused in a threaded cgroup: kill each task.
		raw, _ := os.ReadFile(filepath.Join(dir, "cgroup.threads"))
		for _, f := range strings.Fields(string(raw)) {
			if pid, err := strconv.Atoi(f); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		for i := 0; i < 250 && os.Remove(dir) != nil; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	})
	return dir
}

// TestSharedNodeClassChangeCgroupEscapeAttached (#83 round 9): the census
// walks the route's exact cgroup, so a task that leaves it, or is born
// outside it, is never counted. Each case leaves a live process outside the
// route's cgroup that ran or was born under Audit ("back": one that left,
// returned and exited); the route must stay ineligible and the switch
// refused, for the container's life (sticky).
func TestSharedNodeClassChangeCgroupEscapeAttached(t *testing.T) {
	escape := buildSharedHelper(t, "cgroup_escape")
	// The entry runs in $CG; $X is the target cgroup. A live survivor
	// stays in $X after the entry's shell exited.
	const survivor = `/bin/sleep 600 >/dev/null 2>&1 & `
	for _, c := range []struct {
		name, target, script string
		gone                 bool // no survivor
	}{
		{"child", "child", survivor + `echo $! > "$X/cgroup.procs"`, false},
		{"child-shell", "child", `echo $$ > "$X/cgroup.procs" && { ` + survivor + `}`, false},
		{"child-and-back", "child", `echo $$ > "$X/cgroup.procs" && echo $$ > "$CG/cgroup.procs"`, true},
		{"child-thread", "threaded", survivor + `echo $! > "$X/cgroup.threads"`, false},
		{"sibling", "sibling", survivor + `echo $! > "$X/cgroup.procs"`, false},
		{"parent", "parent", survivor + `echo $! > "$X/cgroup.procs"`, false},
		{"clone-into", "child", `"$ESCAPE" "$X"`, false},
		{"tracked-tainted", "child", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := sharedClassChangeStart(t)
			cgroup := e.cgroup("escape-" + c.name)
			target := filepath.Join(cgroup, "x")
			switch c.target {
			case "sibling":
				target = cgroup + "-sibling"
			case "parent": // the route's cgroup is the new child
				target, cgroup = cgroup, target
			}
			if c.target == "parent" {
				sharedEscapeCgroup(t, cgroup)
			} else {
				sharedEscapeCgroup(t, target)
			}
			init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-escape-init")
			s := e.bind(init)
			if _, err := s.Publish(e.ctx, sharedClassChangePolicy("escape", fullpolicy.Audit)); err != nil {
				t.Fatalf("publish Audit (adoption): %v", err)
			}
			slot := s.Inspect().RouteSlot
			sharedM4RequireAdopted(t, e.gc, slot)
			if c.target == "threaded" {
				if err := os.WriteFile(filepath.Join(target, "cgroup.type"), []byte("threaded"), 0); err != nil {
					t.Fatal(err)
				}
			}
			settle := func(step string, ok func(SharedClassChangeEligibility) bool) SharedClassChangeEligibility {
				t.Helper()
				for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
					el, err := s.ClassChangeEligibility(e.ctx)
					if err == nil && ok(el) {
						return el
					}
					if time.Now().After(deadline) {
						t.Fatalf("%s: eligibility %+v %v", step, el, err)
					}
				}
			}
			settle("before", func(el SharedClassChangeEligibility) bool { return el.Eligible })
			if c.script == "" {
				// A would-deny exec (euid 1000) of the init's: its TASK
				// is tainted, then it leaves.
				if out, code, err := init.run(e.ctx, `setpriv --reuid=1000 --regid=1000 --clear-groups /bin/sleep 600 >/dev/null 2>&1 & echo $!`); err != nil || code != 0 {
					t.Fatalf("tainted sleep: %q %d %v", out, code, err)
				} else {
					settle("tainted", func(el SharedClassChangeEligibility) bool { return el.Census.Tainted == 1 })
					if err := os.WriteFile(filepath.Join(target, "cgroup.procs"), []byte(out), 0); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				script := fmt.Sprintf("X=%s ESCAPE=%s; ", target, escape) + c.script
				cmd, _, out := startSharedEntry(t, cgroup, init, script, false)
				if err := cmd.Wait(); err != nil {
					t.Fatalf("entry: %v (output %q)", err, out())
				}
			}
			el := settle("after the escape", func(el SharedClassChangeEligibility) bool {
				return el.Census.Untracked == 0 && el.Census.Tainted == 0
			})
			left, _ := os.ReadFile(filepath.Join(target, "cgroup.threads"))
			if survivors := len(strings.Fields(string(left))); (survivors == 0) != c.gone {
				t.Fatalf("premise: %d tasks in the target cgroup, want none: %v", survivors, c.gone)
			}
			t.Logf("ESCAPE %s: eligible %v census %+v, target cgroup tasks %q", c.name, el.Eligible, el.Census, strings.Fields(string(left)))
			_, err := s.Publish(e.ctx, sharedClassChangePolicy("escape", fullpolicy.Enforce))
			if el.Eligible || el.Census.Sticky == 0 || !errors.Is(err, ErrSharedClassChangeTainted) {
				t.Fatalf("a task that left the route's cgroup under Audit: eligible %v, sticky %d, Audit -> Strict: %v; want sticky and refused", el.Eligible, el.Census.Sticky, err)
			}
		})
	}
}

// TestSharedNodeClassChangeCgroupEnterAttached: what is not a leave. An
// outside shell that writes itself into the route's cgroup (a runtime that
// joins by cgroup.procs), forks there and exits leaves sticky 0, so Audit
// -> Strict commits; and a task that left under Strict (out of the route's
// scope, with or without a switch) is no Audit history either.
func TestSharedNodeClassChangeCgroupEnterAttached(t *testing.T) {
	e := sharedClassChangeStart(t)
	cgroup := e.cgroup("enter")
	child := sharedEscapeCgroup(t, filepath.Join(cgroup, "x"))
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-enter-init")
	s := e.bind(init)
	publish := func(mode fullpolicy.Mode) {
		t.Helper()
		if _, err := s.Publish(e.ctx, sharedClassChangePolicy("enter", mode)); err != nil {
			t.Fatalf("publish %v: %v", mode, err)
		}
	}
	publish(fullpolicy.Enforce)
	if out, code, err := init.run(e.ctx, `/bin/sleep 600 >/dev/null 2>&1 & echo $! > `+child+`/cgroup.procs`); err != nil || code != 0 {
		t.Fatalf("leave under Strict: %q %d %v", out, code, err)
	}
	publish(fullpolicy.Audit)
	cmd, _, out := startSharedEntry(t, cgroup, init, `echo $$ > "$CG/cgroup.procs" && /bin/true && /bin/true`, true)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("enter: %v (output %q)", err, out())
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		el, err := s.ClassChangeEligibility(e.ctx)
		if err == nil && el.Eligible && el.Census.Sticky == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after an entry by cgroup.procs: %+v %v, want eligible, sticky 0", el, err)
		}
	}
	publish(fullpolicy.Enforce)
}

// TestSharedNodeStrictCgroupScopeAttached records the scope of a Strict
// route (README "Scope": per exact cgroup): the same would-deny exec of the
// same adopted init is denied in the route's cgroup and runs once its shell
// moved to a child cgroup. Not changed by the live mode switch.
func TestSharedNodeStrictCgroupScopeAttached(t *testing.T) {
	e := sharedM4Start(t)
	cgroup := e.cgroup("strict-scope")
	child := sharedEscapeCgroup(t, filepath.Join(cgroup, "x"))
	init := startSharedPipeInit(t, cgroup, "ig15-g019-m4-scope-init")
	s := e.bind(init)
	if _, err := s.Publish(e.ctx, SharedBindingPolicy{Source: sharedM4Policy("scope", "1", fullpolicy.Enforce, fullpolicy.Deny), Container: "scope"}); err != nil {
		t.Fatalf("publish Strict: %v", err)
	}
	const denied = `setpriv --reuid=1000 --regid=1000 --clear-groups /bin/true; echo $?`
	in, _, err := init.run(e.ctx, denied)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := init.run(e.ctx, `echo $$ > `+child+`/cgroup.procs && `+denied)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SCOPE Strict: denied exec in the route's cgroup rc=%s, in a child cgroup rc=%s", in, out)
	if in != "126" || out != "0" {
		t.Fatalf("rc in the cgroup %q, in the child %q; want 126 and 0 (README \"Scope\")", in, out)
	}
}
