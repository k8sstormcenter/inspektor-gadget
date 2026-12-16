// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"
)

// sharedEndedFixture is a published slot 0 whose revisions a test stops by
// ending their context.
type sharedEndedFixture struct {
	*sharedCommanderFixture
	policy SharedBindingPolicy
	ctx    context.Context
	end    context.CancelFunc
}

func newSharedEndedFixture(t *testing.T) (*sharedEndedFixture, *sharedHonestKernel) {
	t.Helper()
	f := &sharedEndedFixture{sharedCommanderFixture: newSharedCommanderFixture(t)}
	k := installSharedHonestKernel(f.sharedCommanderFixture)
	f.policy, _ = sharedCompiledTestPolicy(t)
	f.ctx, f.end = context.WithCancel(t.Context())
	t.Cleanup(f.end)
	if code, err := f.cmd.publishFirst(t.Context(), 0, 100, f.policy, SharedInitIdentity{TGID: 1, StartTicks: 1, MountNS: 1}); err != nil || code != sharedProductOK {
		t.Fatalf("publish: %d %v", code, err)
	}
	return f, k
}

// hold takes lock and ends the context once the revision waits for it.
func (f *sharedEndedFixture) hold(t *testing.T, lock sharedCtxLock) {
	t.Helper()
	if !lock.tryLock() {
		t.Fatal("the lock is held")
	}
	t.Cleanup(lock.unlock)
	time.AfterFunc(20*time.Millisecond, f.end)
}

// endDuring ends the context while the command runs (its call is joined, and
// the kernel did it). op 0: every call; else only that stage operation.
func (f *sharedEndedFixture) endDuring(command string, op uint32) {
	fake := f.fakes[command]
	answer := fake.respond
	fake.respond = func(r []byte) uint32 {
		if op == 0 || binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) == op {
			f.end()
		}
		return answer(r)
	}
}

func (f *sharedEndedFixture) editRoute(t *testing.T, edit func(raw []byte)) {
	t.Helper()
	raw, err := f.routes.LookupBytes(uint32(0))
	if err != nil {
		t.Error(err)
		return
	}
	raw = slices.Clone(raw)
	edit(raw)
	f.routes.set(0, raw)
}

func (f *sharedEndedFixture) publishes() int {
	return len(f.fakes["opaque_real_route_publish"].requests)
}

// TestProductCommanderReviseContextEndedNotCommitted (SUB-10701): a revision
// that the end of its context stopped, with no publish sent or with every
// publish refused, is ErrSharedRevisionNotCommitted, and the previous route
// stays in force.
func TestProductCommanderReviseContextEndedNotCommitted(t *testing.T) {
	stage := func(op uint32) func(*testing.T, *sharedEndedFixture, *sharedHonestKernel) {
		return func(_ *testing.T, f *sharedEndedFixture, _ *sharedHonestKernel) {
			f.endDuring("opaque_real_policy_stage", op)
		}
	}
	// retiring leaves slot 0 with a RETIRING record that has holders, so the
	// next publish is refused with RETRY.
	retiring := func(t *testing.T, f *sharedEndedFixture, k *sharedHonestKernel) *sharedDrainClock {
		clock := installSharedDrainClock(f.cmd)
		k.set(func(k *sharedHonestKernel) { k.holders[0] = 2 })
		if code, err := f.cmd.revise(t.Context(), 0, 100, f.policy); err != nil || code != sharedProductOK {
			t.Fatalf("revision 2: %d %v", code, err)
		}
		return clock
	}
	for _, c := range []struct {
		name      string
		setup     func(*testing.T, *sharedEndedFixture, *sharedHonestKernel)
		publishes int // sent by the revision, all refused
	}{
		{"slot lock", func(t *testing.T, f *sharedEndedFixture, _ *sharedHonestKernel) { f.hold(t, f.cmd.slotLock(0)) }, 0},
		{"stage lock", func(t *testing.T, f *sharedEndedFixture, _ *sharedHonestKernel) { f.hold(t, f.cmd.stageLock) }, 0},
		{"BEGIN", stage(sharedStageBegin), 0},
		{"WRITE", stage(sharedStageWrite), 0},
		{"FINALIZE", stage(sharedStageFinalize), 0},
		{"drain wait after RETRY", func(t *testing.T, f *sharedEndedFixture, k *sharedHonestKernel) {
			retiring(t, f, k).onSleep = func(time.Duration) { f.end() }
		}, 1},
		{"drop_retired after RETRY", func(t *testing.T, f *sharedEndedFixture, k *sharedHonestKernel) {
			retiring(t, f, k)
			// After the stage, which drops retired records too.
			k.set(func(k *sharedHonestKernel) {
				k.beforePublish = func() { f.endDuring("opaque_real_route_drop_retired", 0) }
			})
		}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, k := newSharedEndedFixture(t)
			c.setup(t, f, k)
			route, err := f.cmd.productRoute(0)
			if err != nil {
				t.Fatal(err)
			}
			object, sent := f.cmd.slots[0].object, f.publishes()
			_, err = f.cmd.revise(f.ctx, 0, 100, f.policy)
			if !errors.Is(err, ErrSharedRevisionNotCommitted) || !errors.Is(err, context.Canceled) || errors.Is(err, errSharedPublishUnknown) {
				t.Fatalf("revise: %v, want ErrSharedRevisionNotCommitted and the context's error", err)
			}
			if n := f.publishes() - sent; n != c.publishes {
				t.Errorf("%d publish commands, want %d", n, c.publishes)
			}
			if now, err := f.cmd.productRoute(0); err != nil || now.State != route.State {
				t.Errorf("route %+v %v, want the previous one %+v", now.State, err, route.State)
			}
			if r := f.cmd.slots[0]; r.object != object || r.pending != nil || len(f.cmd.staging) != 0 {
				t.Errorf("record %+v staging %v, want object %d and nothing pending", r, f.cmd.staging, object)
			}
		})
	}

	t.Run("wait after BUSY", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassStrict)
		ctx, end := context.WithCancel(t.Context())
		defer end()
		installSharedDrainClock(f.cmd).onSleep = func(time.Duration) { end() }
		k.codes = []uint32{sharedProductBusy}
		_, err := f.cmd.revise(ctx, 0, 100, sharedClassChangeTestPolicy(t, sharedClassAudit, 1, true))
		if !errors.Is(err, ErrSharedRevisionNotCommitted) || !errors.Is(err, context.Canceled) || len(k.codes) != 0 || k.class != sharedClassStrict {
			t.Fatalf("revise: %v (codes left %v, class %d), want ErrSharedRevisionNotCommitted, still Strict", err, k.codes, k.class)
		}
	})
}

// TestProductCommanderReviseContextEndedNotProven: the end of the context
// does not prove the previous route in force when the slot's earlier revision
// is undecided, when the route reads back as another one or cannot be read,
// or when the admin thread is closed. Another error is never marked.
func TestProductCommanderReviseContextEndedNotProven(t *testing.T) {
	retire := func(raw []byte) { binary.LittleEndian.PutUint32(raw[60:], sharedRouteActive+1) }
	for _, c := range []struct {
		name  string
		setup func(*testing.T, *sharedEndedFixture)
	}{
		{"slot lock, earlier revision undecided", func(t *testing.T, f *sharedEndedFixture) {
			f.cmd.slots[0].pending = &productPending{object: 1, generation: 1, expected: 1}
			f.hold(t, f.cmd.slotLock(0))
		}},
		{"slot lock, route no longer ACTIVE", func(t *testing.T, f *sharedEndedFixture) {
			f.hold(t, f.cmd.slotLock(0))
			f.editRoute(t, retire)
		}},
		{"slot lock, another cgroup's route", func(t *testing.T, f *sharedEndedFixture) {
			f.hold(t, f.cmd.slotLock(0))
			f.editRoute(t, func(raw []byte) { binary.LittleEndian.PutUint64(raw[8:], 999) })
		}},
		{"slot lock, another scope", func(t *testing.T, f *sharedEndedFixture) {
			f.hold(t, f.cmd.slotLock(0))
			f.editRoute(t, func(raw []byte) { binary.LittleEndian.PutUint64(raw[16:], ^uint64(0)) })
		}},
		{"slot lock, unreadable route", func(t *testing.T, f *sharedEndedFixture) {
			f.hold(t, f.cmd.slotLock(0))
			unreadable := errors.New("route map unreadable")
			f.cmd.routes = &sharedFailingMap{inner: f.routes, err: &unreadable}
		}},
		{"slot lock, closed admin thread", func(t *testing.T, f *sharedEndedFixture) {
			f.hold(t, f.cmd.slotLock(0))
			if err := f.cmd.control.close(); err != nil {
				t.Fatal(err)
			}
		}},
		{"stage, route generation moved", func(t *testing.T, f *sharedEndedFixture) {
			f.endDuring("opaque_real_policy_stage", sharedStageWrite)
			fake := f.fakes["opaque_real_policy_stage"]
			answer := fake.respond
			fake.respond = func(r []byte) uint32 {
				f.editRoute(t, func(raw []byte) {
					binary.LittleEndian.PutUint64(raw[24:], binary.LittleEndian.Uint64(raw[24:])+1)
				})
				return answer(r)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, _ := newSharedEndedFixture(t)
			c.setup(t, f)
			if _, err := f.cmd.revise(f.ctx, 0, 100, f.policy); !errors.Is(err, context.Canceled) || errors.Is(err, ErrSharedRevisionNotCommitted) {
				t.Fatalf("revise: %v, want the context's error without ErrSharedRevisionNotCommitted", err)
			}
		})
	}
	t.Run("stage refused, context alive", func(t *testing.T) {
		f, _ := newSharedEndedFixture(t)
		f.fakes["opaque_real_policy_stage"].respond = func([]byte) uint32 { return sharedProductRefused }
		if _, err := f.cmd.revise(f.ctx, 0, 100, f.policy); err == nil || errors.Is(err, ErrSharedRevisionNotCommitted) {
			t.Fatalf("revise: %v, want an error without ErrSharedRevisionNotCommitted", err)
		}
	})
	t.Run("drain timeout", func(t *testing.T) {
		f, k := newSharedEndedFixture(t)
		installSharedDrainClock(f.cmd)
		k.set(func(k *sharedHonestKernel) { k.holders[0] = 2 })
		if _, err := f.cmd.revise(f.ctx, 0, 100, f.policy); err != nil {
			t.Fatal(err)
		}
		if _, err := f.cmd.revise(f.ctx, 0, 100, f.policy); !errors.Is(err, ErrSharedRevisionDraining) || errors.Is(err, ErrSharedRevisionNotCommitted) {
			t.Fatalf("revise: %v, want ErrSharedRevisionDraining alone", err)
		}
	})
}

// TestProductCommanderFirstPublicationContextEnded: a first publication that
// ends on the slot or the stage lock is never ErrSharedRevisionNotCommitted:
// it has no previous route.
func TestProductCommanderFirstPublicationContextEnded(t *testing.T) {
	for _, name := range []string{"slot lock", "stage lock"} {
		t.Run(name, func(t *testing.T) {
			f, _ := newSharedEndedFixture(t)
			lock := f.cmd.stageLock
			if name == "slot lock" {
				lock = f.cmd.slotLock(1)
			}
			f.hold(t, lock)
			_, err := f.cmd.publishFirst(f.ctx, 1, 101, f.policy, SharedInitIdentity{TGID: 1, StartTicks: 1, MountNS: 1})
			if !errors.Is(err, context.Canceled) || errors.Is(err, ErrSharedRevisionNotCommitted) {
				t.Fatalf("publishFirst: %v, want the context's error without ErrSharedRevisionNotCommitted", err)
			}
		})
	}
}
