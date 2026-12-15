// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestSharedNodeStrictSyscallHighBitAttached: in the product object under
// Strict, a setns or unshare carrying bit 32 in the syscall number is denied
// the same as the plain call (the kernel runs it on the low 32 bits). The
// helper prints mnt_changed=0 when the barrier refused the join. Without the
// (int) truncation in root_barrier_syscall_nr the high-bit call is not judged
// and mnt_changed=1.
func TestSharedNodeStrictSyscallHighBitAttached(t *testing.T) {
	h := buildSharedHelper(t, "syscall_highbit")
	for _, op := range []string{"setns-host", "unshare"} {
		for _, hi := range []string{"0", "1"} {
			t.Run(op+"/hi"+hi, func(t *testing.T) {
				e := sharedM4Start(t)
				init := startSharedPipeInit(t, e.cgroup("highbit"), "ig15-g019-m4-highbit-init")
				s := e.bind(init)
				if _, err := s.Publish(e.ctx, SharedBindingPolicy{Source: sharedM4Policy("highbit", "1", fullpolicy.Enforce, fullpolicy.Deny), Container: "highbit"}); err != nil {
					t.Fatal(err)
				}
				out, code, err := init.run(e.ctx, h+" "+hi+" "+op+" -- /bin/true")
				if err != nil || code != 0 {
					t.Fatalf("%s hi=%s: %q code %d: %v", op, hi, out, code, err)
				}
				if !strings.Contains(out, "mnt_changed=0") {
					t.Fatalf("%s hi=%s: %q, want the barrier to deny it (mnt_changed=0)", op, hi, out)
				}
			})
		}
	}
}

// TestSharedNodeClassChangeHighBitSetnsAttached: under Audit, an untracked
// exec entry that joins the host mount namespace with a high-bit setns leaves
// sticky history and refuses Audit -> Strict, the same as the plain setns.
// Without the truncation the barrier misses the high-bit call, so sticky
// stays 0 and the switch commits.
func TestSharedNodeClassChangeHighBitSetnsAttached(t *testing.T) {
	h := buildSharedHelper(t, "syscall_highbit")
	for _, hi := range []string{"1", "0"} {
		t.Run("hi"+hi, func(t *testing.T) {
			e := sharedClassChangeStart(t)
			cg := e.cgroup("highbit")
			init := startSharedPipeInit(t, cg, "ig15-g019-m4-highbit-init")
			s := e.bind(init)
			if _, err := s.Publish(e.ctx, sharedClassChangePolicy("highbit", fullpolicy.Audit)); err != nil {
				t.Fatal(err)
			}
			slot := s.Inspect().RouteSlot
			sharedM4RequireAdopted(t, e.gc, slot)
			cmd, in, out := startSharedEntry(t, cg, init, `echo $$ > "$CG/cgroup.procs" && exec `+h+" "+hi+" setns-host -- /bin/true", true)
			_ = in.Close()
			if err := cmd.Wait(); err != nil {
				t.Fatalf("entry: %v (%q)", err, out())
			}
			var el SharedClassChangeEligibility
			var err error
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				el, err = s.ClassChangeEligibility(e.ctx)
				if err == nil && el.Census.Untracked == 0 && el.Census.Tainted == 0 || time.Now().After(deadline) {
					break
				}
			}
			if err != nil || el.Eligible || el.Census.Sticky == 0 {
				t.Fatalf("hi=%s: census after the entry %+v %v, want sticky and not eligible", hi, el.Census, err)
			}
			if _, err := s.Publish(e.ctx, sharedClassChangePolicy("highbit", fullpolicy.Enforce)); !errors.Is(err, ErrSharedClassChangeTainted) {
				t.Fatalf("hi=%s: Audit -> Strict: %v, want ErrSharedClassChangeTainted", hi, err)
			}
			t.Logf("HIGH-BIT hi=%s census %+v", hi, el.Census)
		})
	}
}
