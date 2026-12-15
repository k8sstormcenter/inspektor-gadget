// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// emptyMntnsOps are the calls of testdata/empty_mntns.c, with the kernel's own
// answer. newns: the call creates a mount namespace. A kernel before Linux 7.1
// refuses the new flags with EINVAL before any hook: the barrier then sees
// nothing. From 7.1 on every call must succeed.
func emptyMntnsOps(t *testing.T, helper string) (ops []struct {
	name, answer string
	newns        bool
}) {
	t.Helper()
	release, err := kernelRelease()
	if err != nil {
		t.Fatal(err)
	}
	major, minor, ok := releaseVersion(release)
	if !ok {
		t.Fatalf("kernel release %q", release)
	}
	hasFlags := major > 7 || major == 7 && minor >= 1
	for _, name := range []string{"unshare", "unshare-empty", "unshare-empty-uts", "clone3-empty", "clone-settid"} {
		out, err := exec.CommandContext(t.Context(), helper, name).CombinedOutput()
		answer := strings.TrimSpace(string(out))
		known := strings.HasPrefix(answer, "errno=0 ")
		if err != nil || !known && (hasFlags || !strings.Contains(name, "empty") || answer != "errno=22 mnt_changed=0") {
			t.Fatalf("%s without a binding on %s: %q %v", name, release, answer, err)
		}
		t.Logf("%s without a binding: %s", name, answer)
		ops = append(ops, struct {
			name, answer string
			newns        bool
		}{name, answer, known && name != "clone-settid"})
	}
	return ops
}

// TestSharedNodeStrictEmptyMntnsAttached: in the product object under Strict,
// every call that creates a mount namespace is denied, with the flags of
// Linux 7.1 too, and clone(CLONE_PARENT_SETTID) is not.
func TestSharedNodeStrictEmptyMntnsAttached(t *testing.T) {
	sharedM4Fixture(t) // emptyMntnsOps needs the VM
	h := buildSharedHelper(t, "empty_mntns")
	for _, op := range emptyMntnsOps(t, h) {
		t.Run(op.name, func(t *testing.T) {
			e := sharedM4Start(t)
			init := startSharedPipeInit(t, e.cgroup("emptymnt"), "ig15-g019-m4-emptymnt-init")
			s := e.bind(init)
			if _, err := s.Publish(e.ctx, SharedBindingPolicy{Source: sharedM4Policy("emptymnt", "1", fullpolicy.Enforce, fullpolicy.Deny), Container: "emptymnt"}); err != nil {
				t.Fatal(err)
			}
			want := op.answer
			if op.newns {
				want = "errno=1 mnt_changed=0"
			}
			out, code, err := init.run(e.ctx, h+" "+op.name)
			if err != nil || code != 0 || strings.TrimSpace(out) != want {
				t.Fatalf("%q code %d: %v, want %q", out, code, err, want)
			}
		})
	}
}

// TestSharedNodeClassChangeEmptyMntnsAttached: under Audit the same calls run.
// One that creates a mount namespace leaves sticky history and Audit to Strict
// is refused; one that does not leaves none and the switch commits. A tracked
// task and an untracked exec entry.
func TestSharedNodeClassChangeEmptyMntnsAttached(t *testing.T) {
	sharedM4Fixture(t) // emptyMntnsOps needs the VM
	h := buildSharedHelper(t, "empty_mntns")
	for _, op := range emptyMntnsOps(t, h) {
		for _, entry := range []string{"tracked", "untracked"} {
			t.Run(op.name+"/"+entry, func(t *testing.T) {
				e := sharedClassChangeStart(t)
				cg := e.cgroup("emptymnt")
				init := startSharedPipeInit(t, cg, "ig15-g019-m4-emptymnt-init")
				s := e.bind(init)
				if _, err := s.Publish(e.ctx, sharedClassChangePolicy("emptymnt", fullpolicy.Audit)); err != nil {
					t.Fatal(err)
				}
				sharedM4RequireAdopted(t, e.gc, s.Inspect().RouteSlot)
				var got string
				if entry == "tracked" {
					out, code, err := init.run(e.ctx, h+" "+op.name)
					if err != nil || code != 0 {
						t.Fatalf("%q code %d: %v", out, code, err)
					}
					got = out
				} else {
					cmd, in, out := startSharedEntry(t, cg, init, `echo $$ > "$CG/cgroup.procs" && exec `+h+" "+op.name, true)
					_ = in.Close()
					if err := cmd.Wait(); err != nil {
						t.Fatalf("entry: %v (%q)", err, out())
					}
					got = out()
				}
				if !strings.Contains(got, op.answer) {
					t.Fatalf("%q, want Audit to allow it: %q", got, op.answer)
				}
				var el SharedClassChangeEligibility
				var err error
				for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
					el, err = s.ClassChangeEligibility(e.ctx)
					if err == nil && el.Census.Untracked == 0 && el.Census.Tainted == 0 || time.Now().After(deadline) {
						break
					}
				}
				if err != nil || el.Eligible == op.newns || (el.Census.Sticky != 0) != op.newns {
					t.Errorf("census %+v eligible %v: %v, want sticky %v", el.Census, el.Eligible, err, op.newns)
				}
				_, err = s.Publish(e.ctx, sharedClassChangePolicy("emptymnt", fullpolicy.Enforce))
				if op.newns && !errors.Is(err, ErrSharedClassChangeTainted) || !op.newns && err != nil {
					t.Errorf("Audit to Strict: %v, want refused %v", err, op.newns)
				}
			})
		}
	}
}
