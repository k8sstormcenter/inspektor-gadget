// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// sharedReadbackFixture publishes slot 0 (cgroup 0xc0) over a fake whose
// route anchor and binding record the test writes; revisions answer with
// what commit() says, then runErr (a lost reply).
type sharedReadbackFixture struct {
	*sharedCommanderFixture
	bindings  *sharedFakeBytesMap
	readErr   error // the route map's next reads fail
	scope     uint64
	committed []uint32 // objects of the revisions the fake committed
	// commit: whether the next revision commits; afterCommit runs after it.
	commit      bool
	afterCommit func()
}

type sharedFailingMap struct {
	inner sharedBytesMap
	err   *error
}

func (m *sharedFailingMap) LookupBytes(key interface{}) ([]byte, error) {
	if *m.err != nil {
		return nil, *m.err
	}
	return m.inner.LookupBytes(key)
}

// setRoute writes slot 0's route anchor (ACTIVE) and its binding record:
// the ACTIVE record (generation parity) names object at objectGeneration.
func (f *sharedReadbackFixture) setRoute(generation uint64, object uint32, objectGeneration uint64) {
	le := binary.LittleEndian
	raw := make([]byte, sharedProductRouteAnchorBytes)
	le.PutUint64(raw[8:], 0xc0)
	le.PutUint64(raw[16:], f.scope)
	le.PutUint64(raw[24:], generation)
	record := uint32((generation - 1) % 2)
	le.PutUint32(raw[52:], record)
	le.PutUint32(raw[56:], sharedClassAudit)
	le.PutUint32(raw[60:], sharedRouteActive)
	f.routes.set(0, raw)
	b := make([]byte, sharedBindingRecordsOffset+2*sharedSnapshotBytes)
	o := sharedBindingRecordsOffset + int(record)*sharedSnapshotBytes + sharedSnapshotTicketsOffset
	le.PutUint64(b[o+16:], objectGeneration)
	le.PutUint32(b[o+28:], object)
	f.bindings.set(0, b)
}

func (f *sharedReadbackFixture) generation() uint64 {
	raw, _ := f.routes.LookupBytes(uint32(0))
	return binary.LittleEndian.Uint64(raw[24:])
}

func newSharedReadbackFixture(t *testing.T) *sharedReadbackFixture {
	t.Helper()
	f := &sharedReadbackFixture{sharedCommanderFixture: newSharedCommanderFixture(t), bindings: &sharedFakeBytesMap{}}
	f.cmd.routes = &sharedFailingMap{inner: f.routes, err: &f.readErr}
	f.cmd.bindings = f.bindings
	le := binary.LittleEndian
	f.fakes["opaque_real_route_publish"].respond = func(r []byte) uint32 {
		body := r[sharedProductHeaderBytes:]
		object, objectGeneration := le.Uint32(body[64:]), le.Uint64(body[24:])
		if le.Uint64(body[16:]) == 0 { // first publication
			f.scope = le.Uint64(body[8:])
			f.setRoute(1, object, objectGeneration)
			return sharedProductOK
		}
		if f.commit {
			f.setRoute(f.generation()+1, object, objectGeneration)
			f.committed = append(f.committed, object)
			if f.afterCommit != nil {
				f.afterCommit()
			}
		}
		return sharedProductOK
	}
	policy, _ := sharedCompiledTestPolicy(t)
	if code, err := f.cmd.publishFirst(t.Context(), 0, 0xc0, policy, SharedInitIdentity{TGID: 1, StartTicks: 1, MountNS: 1}); err != nil || code != sharedProductOK {
		t.Fatalf("publish: %d %v", code, err)
	}
	return f
}

func (f *sharedReadbackFixture) held(object uint32) bool {
	f.cmd.mu.Lock()
	defer f.cmd.mu.Unlock()
	return f.cmd.used[object]
}

func (f *sharedReadbackFixture) record() productSlot {
	f.cmd.mu.Lock()
	defer f.cmd.mu.Unlock()
	return *f.cmd.slots[0]
}

// TestProductCommanderRevisionReadback: a revision whose reply is lost, or
// whose context ends while the command runs, is decided by the route read
// back: committed (generation expected+1 with the staged object) is
// recorded as an OK revision; not committed (generation unchanged) releases
// the object and says so; undecidable keeps the object held.
func TestProductCommanderRevisionReadback(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	lost := errors.New("reply lost")

	t.Run("lost reply after commit", func(t *testing.T) {
		f := newSharedReadbackFixture(t)
		first := f.record().object
		f.commit = true
		f.fakes["opaque_real_route_publish"].runErr = lost
		code, err := f.cmd.revise(t.Context(), 0, 0xc0, policy)
		// Before the read-back the committed object was discarded (not
		// held) and the record stayed on the first object.
		r := f.record()
		if err != nil || code != sharedProductOK || len(f.committed) != 1 || r.object != f.committed[0] || r.object == first || !f.held(f.committed[0]) || r.pending != nil {
			t.Fatalf("committed revision with a lost reply: %d %v; record object %d (first %d), committed %v held %v",
				code, err, r.object, first, f.committed, len(f.committed) == 1 && f.held(f.committed[0]))
		}
	})
	t.Run("lost reply without commit", func(t *testing.T) {
		f := newSharedReadbackFixture(t)
		first := f.record().object
		f.fakes["opaque_real_route_publish"].runErr = lost
		_, err := f.cmd.revise(t.Context(), 0, 0xc0, policy)
		if !errors.Is(err, lost) || !errors.Is(err, ErrSharedRevisionNotCommitted) || errors.Is(err, errSharedPublishUnknown) {
			t.Fatalf("uncommitted revision: %v", err)
		}
		f.cmd.mu.Lock()
		used := len(f.cmd.used)
		f.cmd.mu.Unlock()
		if r := f.record(); r.object != first || r.pending != nil || used != 1 {
			t.Fatalf("record %+v, %d objects held (want only the first)", r, used)
		}
	})
	t.Run("read-back failure", func(t *testing.T) {
		f := newSharedReadbackFixture(t)
		f.commit = true
		f.fakes["opaque_real_route_publish"].runErr = lost
		f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
		_, err := f.cmd.revise(t.Context(), 0, 0xc0, policy)
		var unknown *ErrSharedPublishUnknown
		if !errors.As(err, &unknown) || unknown.Slot != 0 || unknown.Cgroup != 0xc0 || unknown.Scope != f.scope ||
			unknown.From != sharedClassAudit || unknown.To != policy.Class || !errors.Is(err, lost) {
			t.Fatalf("undecidable revision: %+v %v", unknown, err)
		}
		r := f.record()
		if r.pending == nil || r.pending.object != f.committed[0] || !f.held(f.committed[0]) || r.object == f.committed[0] {
			t.Fatalf("record %+v: the possibly live object must stay held, pending", r)
		}
	})
	t.Run("foreign object at the next generation", func(t *testing.T) {
		f := newSharedReadbackFixture(t)
		f.commit = true
		f.fakes["opaque_real_route_publish"].runErr = lost
		f.afterCommit = func() { f.setRoute(f.generation(), 99, 1) }
		if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
			t.Fatalf("expected+1 naming another object: %v", err)
		}
	})
	t.Run("context cancelled mid-command", func(t *testing.T) {
		f := newSharedReadbackFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		f.commit = true
		f.afterCommit = cancel
		code, err := f.cmd.revise(ctx, 0, 0xc0, policy)
		if err != nil || code != sharedProductOK {
			t.Fatalf("revision committed while its context ended: %d %v", code, err)
		}
		if r := f.record(); r.object != f.committed[0] {
			t.Fatalf("record %+v, committed %v", r, f.committed)
		}
	})
}

// TestProductCommanderRevisionPendingResolved: an undecidable revision's
// object is resolved by the slot's next revise or withdraw (recorded when
// the route committed it, released when not), and released by its recycle.
func TestProductCommanderRevisionPendingResolved(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	lost := errors.New("reply lost")
	// undecided leaves a pending object; committed says whether the
	// kernel committed it.
	undecided := func(t *testing.T, committed bool) (*sharedReadbackFixture, uint32) {
		f := newSharedReadbackFixture(t)
		start := f.generation()
		f.commit = true
		f.fakes["opaque_real_route_publish"].runErr = lost
		f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
		if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
			t.Fatalf("undecidable revision: %v", err)
		}
		object := f.committed[0]
		f.readErr, f.commit, f.afterCommit, f.committed = nil, false, nil, nil
		f.fakes["opaque_real_route_publish"].runErr = nil
		if !committed {
			f.setRoute(start, f.record().object, 1)
		}
		return f, object
	}
	for _, committed := range []bool{true, false} {
		t.Run(fmt.Sprintf("withdraw committed=%v", committed), func(t *testing.T) {
			f, object := undecided(t, committed)
			first := f.record().object
			if code, err := f.cmd.withdraw(t.Context(), 0, 0xc0); err != nil || code != sharedProductOK {
				t.Fatalf("withdraw: %d %v", code, err)
			}
			r := f.record()
			switch {
			case r.pending != nil:
				t.Fatalf("withdraw left %+v pending", r.pending)
			case committed && (r.object != object || !f.held(object)):
				t.Fatalf("committed pending object %d not recorded: %+v", object, r)
			case !committed && (r.object != first || f.held(object)):
				t.Fatalf("uncommitted pending object %d not released: %+v", object, r)
			}
		})
		t.Run(fmt.Sprintf("revise committed=%v", committed), func(t *testing.T) {
			f, object := undecided(t, committed)
			first := f.record().object
			// The record when the next revision publishes: the pending
			// object was resolved before anything was staged.
			var before productSlot
			f.commit = true
			f.afterCommit = func() { before = f.record() }
			if code, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); err != nil || code != sharedProductOK {
				t.Fatalf("next revise: %d %v", code, err)
			}
			want := first
			if committed {
				want = object
			}
			if r := f.record(); before.pending != nil || before.object != want || r.pending != nil || r.object != f.committed[0] {
				t.Fatalf("record at the next publish %+v (want object %d), after %+v", before, want, r)
			}
		})
	}
	t.Run("still undecidable", func(t *testing.T) {
		f, object := undecided(t, true)
		f.readErr = errors.New("route map unreadable")
		staged := len(f.fakes["opaque_real_policy_stage"].requests)
		if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
			t.Fatalf("revise over an undecidable pending object: %v", err)
		}
		if n := len(f.fakes["opaque_real_policy_stage"].requests); n != staged || !f.held(object) {
			t.Fatalf("staged %d, pending object held %v", n-staged, f.held(object))
		}
	})
	t.Run("recycle", func(t *testing.T) {
		f, object := undecided(t, true)
		f.routes.set(0, make([]byte, sharedProductRouteAnchorBytes)) // FREE
		if code, err := f.cmd.recycle(t.Context(), 0); err != nil || code != sharedProductOK {
			t.Fatalf("recycle: %d %v", code, err)
		}
		f.cmd.mu.Lock()
		used, orphans := len(f.cmd.used), len(f.cmd.orphans)
		f.cmd.mu.Unlock()
		if f.held(object) || used != 0 || orphans != 0 {
			t.Fatalf("recycle kept %d objects (%d orphans), pending %d held %v", used, orphans, object, f.held(object))
		}
	})
}

// TestSharedUndecidableRevisionLatches: an undecidable revision makes the
// binding terminal, as an unconfirmed first publication does: the next
// Publish is refused (ErrSharedBindingWithdrawn) without a revise.
func TestSharedUndecidableRevisionLatches(t *testing.T) {
	sharedEnableQualification(t)
	cmd := &sharedFakeCommander{routeState: SharedRouteState{Cgroup: 61, Scope: 7, Generation: 1, Class: 2, Phase: sharedRouteActive}}
	p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
	host := &sharedFakeNativeHost{manifest: sharedCandidateFakeManifest()}
	n, err := StartNode(WithSharedNodeQualification(t.Context(), host.qualification(
		func(operators.GadgetContext) (SharedRoutePublisher, error) { return p, nil })), sharedQualifiedConfig())
	if err != nil {
		t.Fatal(err)
	}
	installSharedPinTest(n)
	t.Cleanup(func() { _ = n.StopNode(context.Background()) })
	s, err := n.Bind(t.Context(), SharedBindingConfig{
		CgroupID: 61, InitHostPID: 1,
		Acquire: func(context.Context) (BindingLease, error) { return &sharedTestLease{}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}
	if _, err := s.Publish(t.Context(), policy); err != nil {
		t.Fatalf("first publish: %v", err)
	}
	cmd.reviseErr = &ErrSharedPublishUnknown{Slot: 0, Cgroup: 61, Scope: 7, From: 2, To: 2, Err: fmt.Errorf("lost: %w", errSharedPublishUnknown)}
	if _, err := s.Publish(t.Context(), policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("undecidable revise: %v", err)
	}
	revises := 0
	for _, c := range cmd.log() {
		if c == "revise" {
			revises++
		}
	}
	if _, err := s.Publish(t.Context(), policy); !errors.Is(err, ErrSharedBindingWithdrawn) {
		t.Fatalf("publish after an undecidable revise: %v, want ErrSharedBindingWithdrawn", err)
	}
	after := 0
	for _, c := range cmd.log() {
		if c == "revise" {
			after++
		}
	}
	if after != revises {
		t.Fatal("a latched binding issued another revise")
	}
}

// TestProductCommanderCancelledReplyStands: a publish whose context ends
// while the admin thread runs it still returns the program's reply, and
// that reply decides: OK is recorded even when the route cannot be read
// back, a refusal is a refusal (no read-back, not ErrSharedRevisionNotCommitted).
func TestProductCommanderCancelledReplyStands(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	unreadable := errors.New("route map unreadable")

	t.Run("revise OK, read-back fails", func(t *testing.T) {
		f := newSharedReadbackFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		f.commit = true
		f.afterCommit = func() { cancel(); f.readErr = unreadable }
		code, err := f.cmd.revise(ctx, 0, 0xc0, policy)
		f.readErr = nil
		if err != nil || code != sharedProductOK || f.record().object != f.committed[0] || f.record().pending != nil {
			t.Fatalf("OK reply with a cancelled context: %d %v; record %+v committed %v", code, err, f.record(), f.committed)
		}
	})
	t.Run("revise RETRY", func(t *testing.T) {
		f := newSharedReadbackFixture(t)
		first := f.record().object
		ctx, cancel := context.WithCancel(t.Context())
		var staged uint32
		f.fakes["opaque_real_route_publish"].respond = func(r []byte) uint32 {
			staged = binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+64:])
			cancel()
			return sharedProductRetry
		}
		code, err := f.cmd.revise(ctx, 0, 0xc0, policy)
		if err != nil || code != sharedProductRetry || f.record().object != first || f.held(staged) {
			t.Fatalf("RETRY reply with a cancelled context: %d %v (staged %d held %v)", code, err, staged, f.held(staged))
		}
	})
	t.Run("first publication OK, read-back fails", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		var readErr error
		f.cmd.routes = &sharedFailingMap{inner: f.routes, err: &readErr}
		ctx, cancel := context.WithCancel(t.Context())
		f.fakes["opaque_real_route_publish"].respond = func([]byte) uint32 {
			cancel()
			readErr = unreadable
			return sharedProductOK
		}
		code, err := f.cmd.publishFirst(ctx, 0, 0xc0, policy, SharedInitIdentity{TGID: 1, StartTicks: 1, MountNS: 1})
		if err != nil || code != sharedProductOK {
			t.Fatalf("first publication OK with a cancelled context: %d %v", code, err)
		}
		f.cmd.mu.Lock()
		recorded := f.cmd.slots[0] != nil
		f.cmd.mu.Unlock()
		if !recorded {
			t.Fatal("first publication not recorded")
		}
	})
}

// TestProductCommanderPendingObjectDrains: an undecidable revision's
// object may be the live route's of a latched binding, so it counts as
// freeable (a retryable stage refusal) only once its slot is withdrawn and
// its recycle is next; before that, another slot's stage finding no free
// object is refused terminally.
func TestProductCommanderPendingObjectDrains(t *testing.T) {
	policy, compiled := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	f.commit = true
	f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
	f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
	if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("undecidable revision: %v", err)
	}
	pending := f.committed[0]
	// Every other object is held by a live route: only the pending one can
	// be freed.
	admission, err := f.cmd.profile.Validate()
	if err != nil {
		t.Fatal(err)
	}
	f.cmd.mu.Lock()
	for i := uint32(0); i < uint32(admission.PolicyObjects); i++ {
		f.cmd.used[i] = true
	}
	f.cmd.mu.Unlock()
	if _, _, err := f.cmd.stage(t.Context(), compiled); err == nil || errors.Is(err, ErrSharedRetryableRefusal) {
		t.Fatalf("stage while object %d is pending on a live slot: %v, want terminal", pending, err)
	}
	// The withdraw cannot resolve it (the route stays unreadable) but
	// withdraws the route: the recycle frees the object next.
	if code, err := f.cmd.withdraw(t.Context(), 0, 0xc0); err != nil || code != sharedProductOK || f.record().pending == nil {
		t.Fatalf("withdraw: %d %v pending %+v", code, err, f.record().pending)
	}
	if _, _, err := f.cmd.stage(t.Context(), compiled); !errors.Is(err, ErrSharedRetryableRefusal) {
		t.Fatalf("stage while object %d is pending on a withdrawn slot: %v, want retryable", pending, err)
	}
}

// TestProductCommanderUnconfirmedRevisionReported: an undecidable revision
// is the slot's Degraded revision report (PublishUnconfirmed) until its
// pending object is resolved; the publisher counts it.
func TestProductCommanderUnconfirmedRevisionReported(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	f.commit = true
	f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
	f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
	if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("undecidable revision: %v", err)
	}
	if st, ok := f.cmd.revisionReport(0); !ok || st.Reason != PublishUnconfirmed {
		t.Fatalf("revision report %+v %v, want %s", st, ok, PublishUnconfirmed)
	}
	f.readErr = nil
	if code, err := f.cmd.withdraw(t.Context(), 0, 0xc0); err != nil || code != sharedProductOK {
		t.Fatalf("withdraw: %d %v", code, err)
	}
	if st, ok := f.cmd.revisionReport(0); ok {
		t.Fatalf("report %+v kept after the pending object was resolved", st)
	}

	cmd := &sharedFakeCommander{reviseErr: &ErrSharedPublishUnknown{Slot: 0, Cgroup: 61, Scope: 7, From: 2, To: 2, Err: fmt.Errorf("lost: %w", errSharedPublishUnknown)}}
	p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
	if _, err := p.Publish(t.Context(), 0, 61, SharedBindingPolicy{Class: 2}, false, SharedInitIdentity{}); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("revise: %v", err)
	}
	if _, counts := p.adoptionReport(); counts[PublishUnconfirmed] != 1 {
		t.Fatalf("counts %v, want %s 1", counts, PublishUnconfirmed)
	}
}

// sharedFlakyMap fails its next fails reads, then reads through.
type sharedFlakyMap struct {
	inner sharedBytesMap
	fails int
}

func (m *sharedFlakyMap) LookupBytes(key interface{}) ([]byte, error) {
	if m.fails > 0 {
		m.fails--
		return nil, errors.New("transient map read error")
	}
	return m.inner.LookupBytes(key)
}

// TestProductCommanderReadBackRetried: one failed map read during a lost
// reply's read-back does not make the revision undecidable.
func TestProductCommanderReadBackRetried(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	for _, name := range []string{"routes", "bindings"} {
		t.Run(name, func(t *testing.T) {
			f := newSharedReadbackFixture(t)
			f.commit = true
			f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
			f.afterCommit = func() {
				// The admin thread runs this while revise waits on it.
				if name == "routes" {
					f.cmd.routes = &sharedFlakyMap{inner: f.routes, fails: 1}
				} else {
					f.cmd.bindings = &sharedFlakyMap{inner: f.bindings, fails: 1}
				}
			}
			code, err := f.cmd.revise(t.Context(), 0, 0xc0, policy)
			if err != nil || code != sharedProductOK || f.record().object != f.committed[0] || f.record().pending != nil {
				t.Fatalf("revision with one failed read-back: %d %v; record %+v committed %v", code, err, f.record(), f.committed)
			}
		})
	}
}

// TestProductCommanderUnconfirmedReportOutlivesFailedWithdraw: a withdraw
// that resolves the pending revision but whose own command fails keeps the
// slot's PublishUnconfirmed report: the binding still records the route
// before the revision while the kernel may run the new one.
func TestProductCommanderUnconfirmedReportOutlivesFailedWithdraw(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	f.commit = true
	f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
	f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
	if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("undecidable revision: %v", err)
	}
	f.readErr = nil
	f.fakes["opaque_real_route_withdraw"].runErr = errors.New("withdraw reply lost")
	if _, err := f.cmd.withdraw(t.Context(), 0, 0xc0); err == nil {
		t.Fatal("withdraw: want its error")
	}
	if r := f.record(); r.pending != nil {
		t.Fatalf("pending %+v not resolved by the withdraw", r.pending)
	}
	if st, ok := f.cmd.revisionReport(0); !ok || st.Reason != PublishUnconfirmed {
		t.Fatalf("report %+v %v after a failed withdraw, want %s", st, ok, PublishUnconfirmed)
	}
}

// sharedHookMap runs after (once) after each successful read.
type sharedHookMap struct {
	inner sharedBytesMap
	after func()
}

func (m *sharedHookMap) LookupBytes(key interface{}) ([]byte, error) {
	raw, err := m.inner.LookupBytes(key)
	if err == nil && m.after != nil {
		m.after()
		m.after = nil
	}
	return raw, err
}

// TestProductPublisherVerifiedRevisionRoute: a lost reply the read-back
// proves committed is a successful Publish with the verified route, even
// when every later route read fails.
func TestProductPublisherVerifiedRevisionRoute(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	p := newProductRoutePublisher(f.cmd, func(uint32) ([]uint32, error) { return nil, nil })
	t.Cleanup(func() { _ = p.Close() })
	want := f.generation() + 1
	f.commit = true
	f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
	f.afterCommit = func() {
		// The read-back's last read (the ACTIVE ticket) succeeds; every
		// route read after it fails.
		f.cmd.bindings = &sharedHookMap{inner: f.bindings, after: func() { f.readErr = errors.New("route map unreadable") }}
	}
	route, err := p.Publish(t.Context(), 0, 0xc0, policy, false, SharedInitIdentity{})
	if err != nil || route.Generation != want || route.Scope != f.scope || route.Cgroup != 0xc0 {
		t.Fatalf("Publish of a verified revision: %+v %v, want generation %d", route, err, want)
	}
	if r := f.record(); r.object != f.committed[0] {
		t.Fatalf("record %+v, committed %v", r, f.committed)
	}
}

// sharedPausingMap blocks the first read of key until proceed is closed,
// after closing entered.
type sharedPausingMap struct {
	inner   sharedBytesMap
	key     uint32
	entered chan struct{}
	proceed chan struct{}
	once    sync.Once
	armed   atomic.Bool
}

func (m *sharedPausingMap) LookupBytes(key interface{}) ([]byte, error) {
	if k, ok := key.(uint32); ok && k == m.key && m.armed.Load() {
		m.once.Do(func() {
			close(m.entered)
			<-m.proceed
		})
	}
	return m.inner.LookupBytes(key)
}

// TestProductCommanderResolvedPendingDrains: while a withdraw releases the
// slot's pending (not committed) object, a concurrent stage that finds no
// free object is refused retryably: the object goes from pending to
// releasing in one step.
func TestProductCommanderResolvedPendingDrains(t *testing.T) {
	policy, compiled := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	start := f.generation()
	f.commit = true
	f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
	f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
	if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("undecidable revision: %v", err)
	}
	pending := f.committed[0]
	f.readErr = nil
	f.setRoute(start, f.record().object, 1) // not committed
	pause := &sharedPausingMap{inner: f.cmd.objects, key: pending, entered: make(chan struct{}), proceed: make(chan struct{})}
	f.cmd.objects = pause
	admission, err := f.cmd.profile.Validate()
	if err != nil {
		t.Fatal(err)
	}
	f.cmd.mu.Lock()
	for i := uint32(0); i < uint32(admission.PolicyObjects); i++ {
		f.cmd.used[i] = true // every other object is held by a live route
	}
	f.cmd.mu.Unlock()
	pause.armed.Store(true)
	done := make(chan error, 1)
	go func() {
		_, err := f.cmd.withdraw(context.Background(), 0, 0xc0)
		done <- err
	}()
	select {
	case <-pause.entered:
	case err := <-done:
		t.Fatalf("withdraw did not release the pending object: %v", err)
	}
	_, _, stageErr := f.cmd.stage(t.Context(), compiled)
	close(pause.proceed)
	if err := <-done; err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if !errors.Is(stageErr, ErrSharedRetryableRefusal) {
		t.Fatalf("stage while object %d is released: %v, want retryable", pending, stageErr)
	}
}

// TestProductCommanderPublishNotRun: a revision whose publish never
// reached the kernel (ctx ended before the admin thread ran it) is not
// committed, without a read-back: an unreadable route cannot make it
// undecidable and latch the binding.
func TestProductCommanderPublishNotRun(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	first := f.record().object
	ctx, cancel := context.WithCancel(t.Context())
	// The commander reads its clock right before the publish loop.
	f.cmd.now = func() time.Time {
		cancel()
		f.readErr = errors.New("route map unreadable")
		return time.Now()
	}
	published := len(f.fakes["opaque_real_route_publish"].requests)
	_, err := f.cmd.revise(ctx, 0, 0xc0, policy)
	f.readErr = nil
	if !errors.Is(err, ErrSharedRevisionNotCommitted) || !errors.Is(err, context.Canceled) || errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("revision whose publish never ran: %v", err)
	}
	if n := len(f.fakes["opaque_real_route_publish"].requests); n != published {
		t.Fatalf("%d publish requests reached the program", n-published)
	}
	if r := f.record(); r.pending != nil || r.object != first {
		t.Fatalf("record %+v, want object %d and nothing pending", r, first)
	}
	if _, ok := f.cmd.revisionReport(0); ok {
		t.Fatal("a revision that never ran is reported")
	}
}

// TestProductCommanderUnconfirmedOutlivesOtherReports: a slot's
// PublishUnconfirmed report is neither replaced nor cleared by its other
// revision reports (starvation, drain timeout) and their clearing.
func TestProductCommanderUnconfirmedOutlivesOtherReports(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	f.commit = true
	f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
	f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
	if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("undecidable revision: %v", err)
	}
	f.cmd.reportRevision(SharedRevisionStatus{Reason: RevisionObjectStarved, Slot: 0})
	f.cmd.clearRevision(0, false)
	f.cmd.reportRevision(SharedRevisionStatus{Reason: RevisionDrainTimeout, Slot: 0})
	f.cmd.clearRevision(0, true)
	if st, ok := f.cmd.revisionReport(0); !ok || st.Reason != PublishUnconfirmed {
		t.Fatalf("revision report %+v %v, want %s", st, ok, PublishUnconfirmed)
	}
	reports := f.cmd.revisionReports()
	if len(reports) != 1 || reports[0].Reason != PublishUnconfirmed {
		t.Fatalf("revision reports %+v, want only %s", reports, PublishUnconfirmed)
	}
}

// TestProductCommanderUnconfirmedEndsWithRecycle: a slot whose withdraw
// resolved the pending revision and then lost its reply keeps its
// PublishUnconfirmed report until its recycle, and the slot's next binding
// never inherits it.
func TestProductCommanderUnconfirmedEndsWithRecycle(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	f := newSharedReadbackFixture(t)
	f.commit = true
	f.fakes["opaque_real_route_publish"].runErr = errors.New("reply lost")
	f.afterCommit = func() { f.readErr = errors.New("route map unreadable") }
	if _, err := f.cmd.revise(t.Context(), 0, 0xc0, policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("undecidable revision: %v", err)
	}
	f.readErr, f.commit, f.afterCommit = nil, false, nil
	f.fakes["opaque_real_route_publish"].runErr = nil
	f.fakes["opaque_real_route_withdraw"].runErr = errors.New("withdraw reply lost")
	if _, err := f.cmd.withdraw(t.Context(), 0, 0xc0); err == nil || f.record().pending != nil {
		t.Fatalf("withdraw: %v, pending %+v", err, f.record().pending)
	}
	f.routes.set(0, make([]byte, sharedProductRouteAnchorBytes)) // FREE
	if code, err := f.cmd.recycle(t.Context(), 0); err != nil || code != sharedProductOK {
		t.Fatalf("recycle: %d %v", code, err)
	}
	if st, ok := f.cmd.revisionReport(0); ok {
		t.Fatalf("report %+v after the recycle", st)
	}
	// The slot's next binding (a new cgroup) has a clean report.
	if code, err := f.cmd.publishFirst(t.Context(), 0, 0xc1, policy, SharedInitIdentity{TGID: 2, StartTicks: 2, MountNS: 2}); err != nil || code != sharedProductOK {
		t.Fatalf("next binding's publish: %d %v", code, err)
	}
	if st, ok := f.cmd.revisionReport(0); ok {
		t.Fatalf("next binding inherited report %+v", st)
	}
}

// TestProductCommanderRecycledSlotReportsEnd: a revision drain timeout,
// then an unconfirmed revision whose pending object stays undecidable
// through the withdraw. After the recycle, the slot's next binding (another
// cgroup) inherits neither report (review: owner, slot reuse).
func TestProductCommanderRecycledSlotReportsEnd(t *testing.T) {
	ctx := t.Context()
	policy, _ := sharedCompiledTestPolicy(t)
	init := SharedInitIdentity{TGID: 1, StartTicks: 1, MountNS: 1}
	f := newSharedCommanderFixture(t)
	k := installSharedHonestKernel(f)
	installSharedDrainClock(f.cmd)
	check := func(code uint32, err error) {
		t.Helper()
		if err != nil || code != sharedProductOK {
			t.Fatalf("code %d: %v", code, err)
		}
	}
	check(f.cmd.publishFirst(ctx, 0, 100, policy, init))
	k.set(func(k *sharedHonestKernel) { k.holders[0] = 2 })
	check(f.cmd.revise(ctx, 0, 100, policy))
	if _, err := f.cmd.revise(ctx, 0, 100, policy); !errors.Is(err, ErrSharedRevisionDraining) {
		t.Fatalf("expected drain timeout, got %v", err)
	}
	k.set(func(k *sharedHonestKernel) { k.retiringHolders[0] = 0 })
	publish := f.fakes["opaque_real_route_publish"]
	publish.runErr = errors.New("lost reply")
	var readErr error
	f.cmd.routes = &sharedFailingMap{inner: f.routes, err: &readErr}
	k.set(func(k *sharedHonestKernel) { k.beforePublish = func() { readErr = errors.New("unavailable") } })
	if _, err := f.cmd.revise(ctx, 0, 100, policy); !errors.Is(err, errSharedPublishUnknown) {
		t.Fatalf("expected unconfirmed revision, got %v", err)
	}
	readErr = nil
	k.set(func(k *sharedHonestKernel) { k.beforePublish = nil })
	publish.runErr = nil
	// Keep resolution undecidable while allowing the publisher to read the route.
	f.cmd.bindings = &sharedFakeBytesMap{}
	check(f.cmd.withdraw(ctx, 0, 100))
	check(f.cmd.recycle(ctx, 0))
	check(f.cmd.publishFirst(ctx, 0, 101, policy, init))
	if st, ok := f.cmd.revisionReport(0); ok {
		t.Fatalf("new cgroup inherited %+v", st)
	}
	if reports := f.cmd.revisionReports(); len(reports) != 0 {
		t.Fatalf("node still reports %+v", reports)
	}
}

// TestProductCommanderRecycledSlotDrainReportEnds: a revision drain
// timeout alone (no lost reply) ends with the slot's recycle too; the
// slot's next binding never inherits it.
func TestProductCommanderRecycledSlotDrainReportEnds(t *testing.T) {
	ctx := t.Context()
	policy, _ := sharedCompiledTestPolicy(t)
	init := SharedInitIdentity{TGID: 1, StartTicks: 1, MountNS: 1}
	f := newSharedCommanderFixture(t)
	k := installSharedHonestKernel(f)
	installSharedDrainClock(f.cmd)
	check := func(code uint32, err error) {
		t.Helper()
		if err != nil || code != sharedProductOK {
			t.Fatalf("code %d: %v", code, err)
		}
	}
	check(f.cmd.publishFirst(ctx, 0, 100, policy, init))
	k.set(func(k *sharedHonestKernel) { k.holders[0] = 2 })
	check(f.cmd.revise(ctx, 0, 100, policy))
	if _, err := f.cmd.revise(ctx, 0, 100, policy); !errors.Is(err, ErrSharedRevisionDraining) {
		t.Fatalf("expected drain timeout, got %v", err)
	}
	k.set(func(k *sharedHonestKernel) { k.retiringHolders[0] = 0 })
	check(f.cmd.withdraw(ctx, 0, 100))
	check(f.cmd.recycle(ctx, 0))
	check(f.cmd.publishFirst(ctx, 0, 101, policy, init))
	if st, ok := f.cmd.revisionReport(0); ok {
		t.Fatalf("new cgroup inherited %+v", st)
	}
}

// TestProductCommanderEarlierPendingReleaseCancelled: the release of an
// earlier revision's object (not committed) ends with the context of the
// operation that resolves it: after a RETIRE during which it ends, no
// RECLAIM follows. The object is an orphan and the next stage frees it.
func TestProductCommanderEarlierPendingReleaseCancelled(t *testing.T) {
	f := newSharedReadbackFixture(t)
	installSharedArenaKernel(f.sharedCommanderFixture)
	policy, compiled := sharedCompiledTestPolicy(t)
	object, generation, err := f.cmd.stage(t.Context(), compiled)
	if err != nil {
		t.Fatal(err)
	}
	f.cmd.mu.Lock()
	f.cmd.slots[0].pending = &productPending{object: object, generation: generation, expected: f.generation()}
	f.cmd.mu.Unlock()
	f.cmd.settle(object)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stage := f.fakes["opaque_real_policy_stage"]
	respond := stage.respond
	stage.respond = func(r []byte) uint32 {
		if binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) == sharedStageRetire {
			defer cancel()
		}
		return respond(r)
	}
	before := len(stage.requests)
	if _, err := f.cmd.revise(ctx, 0, 0xc0, policy); !errors.Is(err, context.Canceled) {
		t.Errorf("revise: %v, want context.Canceled", err)
	}
	if ops := sharedStageOps(stage.requests[before:]); len(ops) != 1 || ops[0] != sharedStageRetire {
		t.Errorf("stage ops %v, want RETIRE only", ops)
	}
	if n := f.cmd.orphaned(); n != 1 {
		t.Errorf("%d orphans, want 1", n)
	}
	stage.respond = respond
	next, _, err := f.cmd.stage(t.Context(), compiled)
	if err != nil || f.cmd.orphaned() != 0 {
		t.Fatalf("next stage: object %d %v, %d orphans", next, err, f.cmd.orphaned())
	}
}
