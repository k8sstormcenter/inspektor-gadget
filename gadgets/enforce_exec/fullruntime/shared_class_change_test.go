// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/spf13/viper"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// TestSharedClassChangeCapability: the annotation is required exactly when
// the object carries the K3 map and the census command, and the image
// metadata derives it from the object (no annotation without them, so the
// pinned objects' metadata is unchanged).
func TestSharedClassChangeCapability(t *testing.T) {
	resources := func(m, p bool) *operators.NativeResources {
		r := &operators.NativeResources{Maps: map[string]operators.NativeMapResource{}, Programs: map[string]operators.NativeProgramResource{}}
		if m {
			r.Maps[sharedClassChangeTaintMap] = operators.NativeMapResource{}
		}
		if p {
			r.Programs[sharedClassChangeCensusCommand] = operators.NativeProgramResource{Type: uint32(ebpf.Syscall)}
		}
		return r
	}
	for _, c := range []struct {
		annotation string
		m, p       bool
		want       bool
		ok         bool
	}{
		{"", false, false, false, true},
		{"1", true, true, true, true},
		{"1", false, false, false, false},
		{"1", true, false, false, false},
		{"", true, true, false, false},
		{"", false, true, false, false},
		{"0", false, false, false, false},
		{"true", true, true, false, false},
	} {
		v := viper.New()
		if c.annotation != "" {
			v.Set("annotations."+SharedClassChangeAnnotation, c.annotation)
		}
		got, err := sharedClassChangeOf(v, resources(c.m, c.p))
		if got != c.want || (err == nil) != c.ok {
			t.Errorf("annotation %q map %v census %v: %v %v, want %v ok %v", c.annotation, c.m, c.p, got, err, c.want, c.ok)
		}
	}
	for _, c := range []struct {
		m, p bool
		want string
		ok   bool
	}{{false, false, "", true}, {true, true, "1", true}, {true, false, "", false}, {false, true, "", false}} {
		shape := sharedObjectShape{Maps: map[string]bool{sharedClassChangeTaintMap: c.m}, Programs: map[string]bool{sharedClassChangeCensusCommand: c.p}}
		got, err := sharedClassChangeShape(shape)
		if got != c.want || (err == nil) != c.ok {
			t.Errorf("shape map %v census %v: %q %v", c.m, c.p, got, err)
		}
	}
}

// TestSharedClassChangeProductManifest: the pinned product manifest carries
// the class-change map and census command (the union adds nothing), and the
// exact manifest is admitted; an object with only one of them, or neither,
// is refused.
func TestSharedClassChangeProductManifest(t *testing.T) {
	n := newSharedProductNode(t)
	if err := n.admitSharedResources(sharedProductExactManifest()); err != nil {
		t.Fatalf("pinned manifest: %v", err)
	}
	census := sharedProductExactManifest()
	delete(census.Maps, sharedClassChangeTaintMap)
	if err := validateSharedProductManifest(census); err == nil {
		t.Fatal("census without the K3 map admitted")
	}
	cell := sharedProductExactManifest()
	delete(cell.Programs, sharedClassChangeCensusCommand)
	if err := validateSharedProductManifest(cell); err == nil {
		t.Fatal("K3 map without the census admitted")
	}
	neither := sharedProductExactManifest()
	delete(neither.Maps, sharedClassChangeTaintMap)
	delete(neither.Programs, sharedClassChangeCensusCommand)
	if err := validateSharedProductManifest(neither); err == nil {
		t.Fatal("pre-rotation object (no class change) admitted against the rotated manifest")
	}
	if got := sharedSortedUnion([]string{"a", "c"}, []string{"b", "c"}); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("union %v", got)
	}
	// The command set: the census only with the product publisher.
	programs := map[string]operators.NativeProgramResource{sharedClassChangeCensusCommand: {Type: uint32(ebpf.Syscall)}}
	if _, err := sharedCandidateCommandsOf(programs); err == nil {
		t.Fatal("census without the product publisher admitted")
	}
	for _, name := range sharedProductCommands {
		programs[name] = operators.NativeProgramResource{Type: uint32(ebpf.Syscall)}
	}
	set, err := sharedCandidateCommandsOf(programs)
	if err != nil || set[sharedClassChangeCensusCommand] != ebpf.Syscall {
		t.Fatalf("product commands with the census: %v %v", set, err)
	}
	delete(programs, sharedClassChangeCensusCommand)
	if set, err := sharedCandidateCommandsOf(programs); err != nil || set[sharedClassChangeCensusCommand] != 0 {
		t.Fatalf("product commands without the census: %v %v", set, err)
	}
}

// TestSharedClassChangeCompileGate: a class-changing revision compiles and
// commits only with AllowClassChange on a node that advertises the class
// change; every other combination is ErrSharedClassChange and runs no
// command. The committed route carries the new class (checkPublishedRoute).
func TestSharedClassChangeCompileGate(t *testing.T) {
	pub := newSharedFakePublisher()
	n, _, a, _ := sharedStartPublishingNode(t, pub)
	slot := a.Inspect().RouteSlot
	audit := SharedBindingPolicy{Class: sharedClassAudit, Fallback: 2, Rules: 1}
	capable := func(on bool) {
		n.mu.Lock()
		n.host.classChange = on
		n.mu.Unlock()
	}
	for _, c := range []struct{ allow, capable bool }{{false, false}, {true, false}, {false, true}} {
		capable(c.capable)
		if n.SupportsClassChange() != c.capable {
			t.Fatalf("SupportsClassChange %v", !c.capable)
		}
		p := audit
		p.AllowClassChange = c.allow
		if _, err := a.Compile(p); !errors.Is(err, ErrSharedClassChange) {
			t.Fatalf("allow %v capable %v: Compile %v", c.allow, c.capable, err)
		}
		if _, err := a.Publish(t.Context(), p); !errors.Is(err, ErrSharedClassChange) {
			t.Fatalf("allow %v capable %v: Publish %v", c.allow, c.capable, err)
		}
		if pub.publishes[slot] != 1 {
			t.Fatalf("allow %v capable %v: a refused class change ran a command", c.allow, c.capable)
		}
	}
	capable(true)
	p := audit
	p.AllowClassChange = true
	state, err := a.Publish(t.Context(), p)
	if err != nil || state.Class != sharedClassAudit || state.Generation != 2 {
		t.Fatalf("Strict -> Audit: %+v %v", state, err)
	}
	if st := a.Inspect(); st.Fault != nil || st.Generation != 2 {
		t.Fatalf("binding after the class change: %+v", st)
	}
	// AllowClassChange changes nothing for a same-class revision.
	if _, err := a.Publish(t.Context(), p); err != nil {
		t.Fatalf("same-class revision with AllowClassChange: %v", err)
	}
	// The advisory census needs the product publisher.
	if _, err := a.ClassChangeEligibility(t.Context()); !errors.Is(err, ErrSharedNativeUnavailable) {
		t.Fatalf("eligibility on the fake publisher: %v", err)
	}
	capable(false)
	if _, err := a.ClassChangeEligibility(t.Context()); !errors.Is(err, ErrSharedNativeUnavailable) {
		t.Fatalf("eligibility without the capability: %v", err)
	}
}

// TestCheckPublishedRouteClassChange: the published tuple must carry the
// requested class, also when it differs from the last-good one.
func TestCheckPublishedRouteClassChange(t *testing.T) {
	last := sharedLiveRoute{published: true, state: SharedRouteState{Cgroup: 9, Scope: 3, Incarnation: 1, Generation: 4, Class: sharedClassStrict}, policy: SharedBindingPolicy{Class: sharedClassStrict}}
	next := SharedRouteState{Cgroup: 9, Scope: 3, Incarnation: 1, Generation: 5, Class: sharedClassAudit}
	if err := checkPublishedRoute(last, next, 9, SharedBindingPolicy{Class: sharedClassAudit, AllowClassChange: true}); err != nil {
		t.Fatalf("class change: %v", err)
	}
	if err := checkPublishedRoute(last, next, 9, SharedBindingPolicy{Class: sharedClassStrict}); err == nil {
		t.Fatal("a route of another class accepted for a same-class revision")
	}
}

// sharedClassChangeKernel drives a commander fixture's publish and census:
// the honest kernel stages and commits, the route anchor carries the class
// of the last commit, the census answers from census, and codes (when set)
// answer the next publishes instead.
type sharedClassChangeKernel struct {
	mu       sync.Mutex
	class    uint32
	census   SharedClassChangeCensus
	codes    []uint32
	requests [][]byte
	censuses int
	// onCoded runs (k.mu held) after each publish answered from codes.
	onCoded func(k *sharedClassChangeKernel)
	// onCensus runs (k.mu held) after each census answer.
	onCensus func(k *sharedClassChangeKernel)
}

func installSharedClassChangeKernel(t *testing.T, f *sharedCommanderFixture, class uint32) *sharedClassChangeKernel {
	t.Helper()
	installSharedHonestKernel(f)
	k := &sharedClassChangeKernel{class: class, census: SharedClassChangeCensus{Stamped: true, TaintSequence: 5, Iterated: 3}}
	le := binary.LittleEndian
	patch := func() {
		raw, err := f.routes.LookupBytes(uint32(0))
		if err != nil {
			t.Error(err)
			return
		}
		le.PutUint32(raw[4:], 7)
		le.PutUint64(raw[8:], 100)
		le.PutUint32(raw[56:], k.class)
		le.PutUint32(raw[60:], 2)
		f.routes.set(0, raw)
	}
	publish := f.fakes["opaque_real_route_publish"]
	honest := publish.respond
	publish.respond = func(r []byte) uint32 {
		k.mu.Lock()
		k.requests = append(k.requests, r)
		if len(k.codes) != 0 {
			code := k.codes[0]
			k.codes = k.codes[1:]
			if k.onCoded != nil {
				k.onCoded(k)
			}
			k.mu.Unlock()
			return code
		}
		k.mu.Unlock()
		code := honest(r)
		if code == sharedProductOK {
			k.mu.Lock()
			k.class = le.Uint32(r[sharedProductHeaderBytes+60:])
			k.mu.Unlock()
		}
		patch()
		return code
	}
	census := &sharedFakeCommand{}
	census.respondOut = func(r, out []byte) uint32 {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.censuses++
		b := r[sharedProductHeaderBytes:]
		if le.Uint64(b) != 100 || le.Uint32(b[8:]) != 0 || le.Uint32(b[12:]) != 7 {
			t.Errorf("census request %x, want cgroup 100, slot 0, incarnation 7", b)
			return sharedProductRefused
		}
		o := out[sharedProductHeaderBytes:]
		c := k.census
		le.PutUint64(o[16:], c.TaintSequence)
		le.PutUint64(o[24:], c.Sticky)
		if c.Stamped {
			le.PutUint32(o[32:], 1)
		}
		for i, v := range []uint32{c.Iterated, c.Untracked, c.Tainted, c.Quarantined, c.Unreadable} {
			le.PutUint32(o[36+4*i:], v)
		}
		if k.onCensus != nil {
			k.onCensus(k)
		}
		return sharedProductOK
	}
	f.fakes[sharedClassChangeCensusCommand] = census
	f.cmd.control.programs[sharedClassChangeCensusCommand] = census
	f.cmd.classChange = true
	policy := sharedClassChangeTestPolicy(t, class, 1, false)
	if code, err := f.cmd.publishFirst(t.Context(), 0, 100, policy, SharedInitIdentity{TGID: 1, StartTicks: 1, MountNS: 1}); err != nil || code != sharedProductOK {
		t.Fatalf("first publication: %d %v", code, err)
	}
	patch()
	return k
}

func (k *sharedClassChangeKernel) last(t *testing.T) (flags uint32, token uint64) {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.requests) == 0 {
		t.Fatal("no publish request")
	}
	b := k.requests[len(k.requests)-1][sharedProductHeaderBytes:]
	return binary.LittleEndian.Uint32(b[sharedPublishFlagsOffset:]), binary.LittleEndian.Uint64(b[sharedPublishTokenOffset:])
}

func sharedClassChangeTestPolicy(t *testing.T, class uint32, generation uint64, allow bool) SharedBindingPolicy {
	t.Helper()
	source := sharedTestSourcePolicy("p", "1", "app")
	if class == sharedClassAudit {
		source.Mode = fullpolicy.Audit
	}
	policy, err := SharedBindingPolicy{Source: source, Container: "app", AllowClassChange: allow}.compile(generation, nil)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// TestProductCommanderClassChange: the revision's flag and token, the
// in-publish census and the refusals, one case per kernel code.
func TestProductCommanderClassChange(t *testing.T) {
	strictToAudit := func(t *testing.T, f *sharedCommanderFixture, k *sharedClassChangeKernel, allow bool) (uint32, error) {
		return f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassAudit, 1, allow))
	}

	t.Run("Strict to Audit: flag, no census, no token", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassStrict)
		if code, err := strictToAudit(t, f, k, true); err != nil || code != sharedProductOK {
			t.Fatalf("revise: %d %v", code, err)
		}
		if flags, token := k.last(t); flags != sharedProductPublishFlagClassChange || token != 0 {
			t.Fatalf("request flags %d token %d", flags, token)
		}
		if k.censuses != 0 || k.class != sharedClassAudit {
			t.Fatalf("censuses %d, class %d", k.censuses, k.class)
		}
	})

	t.Run("not asked or not capable: no flag", func(t *testing.T) {
		for _, capable := range []bool{true, false} {
			f := newSharedCommanderFixture(t)
			k := installSharedClassChangeKernel(t, f, sharedClassStrict)
			f.cmd.classChange = capable
			if _, err := strictToAudit(t, f, k, !capable); err != nil {
				t.Fatalf("revise: %v", err)
			}
			if flags, token := k.last(t); flags != 0 || token != 0 || k.censuses != 0 {
				t.Fatalf("capable %v: flags %d token %d censuses %d", capable, flags, token, k.censuses)
			}
		}
	})

	t.Run("Audit to Strict: census token", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		if code, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true)); err != nil || code != sharedProductOK {
			t.Fatalf("revise: %d %v", code, err)
		}
		if flags, token := k.last(t); flags != sharedProductPublishFlagClassChange || token != 5 || k.censuses != 2 || k.class != sharedClassStrict {
			t.Fatalf("flags %d token %d censuses %d class %d", flags, token, k.censuses, k.class)
		}
	})

	t.Run("Audit to Strict: census refuses before staging", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		k.census.Untracked, k.census.Sticky = 2, 1
		staged := len(f.fakes["opaque_real_policy_stage"].requests)
		published := len(k.requests)
		_, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
		var tainted *SharedClassChangeTaintedError
		if !errors.Is(err, ErrSharedClassChangeTainted) || !errors.As(err, &tainted) || tainted.Kernel || tainted.Census.Untracked != 2 || tainted.Census.Sticky != 1 {
			t.Fatalf("revise: %v", err)
		}
		if errors.Is(err, ErrSharedNativeUnavailable) || errors.Is(err, ErrSharedRetryableRefusal) {
			t.Fatalf("tainted refusal is terminal or retryable: %v", err)
		}
		if len(f.fakes["opaque_real_policy_stage"].requests) != staged || len(k.requests) != published {
			t.Fatal("a refused class change staged or published")
		}
		e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100)
		if err != nil || e.Eligible || !errors.Is(e.LastRefusal, ErrSharedClassChangeTainted) {
			t.Fatalf("eligibility %+v %v", e, err)
		}
	})

	t.Run("Audit to Strict: the commit refuses the token", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		k.codes = []uint32{sharedProductTainted}
		code, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
		var tainted *SharedClassChangeTaintedError
		if code != sharedProductTainted || !errors.As(err, &tainted) || !tainted.Kernel || tainted.Census.TaintSequence != 5 {
			t.Fatalf("revise: %d %v", code, err)
		}
		f.cmd.mu.Lock()
		staging := len(f.cmd.staging)
		f.cmd.mu.Unlock()
		if staging != 0 || k.class != sharedClassAudit {
			t.Fatalf("staging %d, class %d after the refusal", staging, k.class)
		}
		// The refusal is reported until a class change commits.
		if code, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true)); err != nil || code != sharedProductOK {
			t.Fatalf("retry: %d %v", code, err)
		}
		if e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100); err != nil || e.LastRefusal != nil {
			t.Fatalf("eligibility after the commit %+v %v", e, err)
		}
	})

	t.Run("busy route: drains or refuses retryably", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassStrict)
		clock := installSharedDrainClock(f.cmd)
		f.cmd.revisionDrainTimeout = time.Second
		k.codes = slices.Repeat([]uint32{sharedProductBusy}, 3)
		if code, err := strictToAudit(t, f, k, true); err != nil || code != sharedProductOK || k.class != sharedClassAudit {
			t.Fatalf("drained after 3 busy commits: %d %v class %d", code, err, k.class)
		}
		if !slices.Equal(clock.sleeps, []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond}) {
			t.Fatalf("backoff %v", clock.sleeps)
		}

		f = newSharedCommanderFixture(t)
		k = installSharedClassChangeKernel(t, f, sharedClassStrict)
		installSharedDrainClock(f.cmd)
		f.cmd.revisionDrainTimeout = time.Second
		k.codes = slices.Repeat([]uint32{sharedProductBusy}, 1000)
		_, err := strictToAudit(t, f, k, true)
		if !errors.Is(err, ErrSharedRevisionDraining) || !errors.Is(err, ErrSharedRetryableRefusal) || k.class != sharedClassStrict {
			t.Fatalf("busy past the timeout: %v class %d", err, k.class)
		}
		if _, ok := f.cmd.revisionReport(0); ok {
			t.Fatal("a class-change drain timeout degraded the revision status")
		}
		e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100)
		if err != nil || !errors.Is(e.LastRefusal, ErrSharedRevisionDraining) {
			t.Fatalf("eligibility %+v %v", e, err)
		}
	})

	// Review of #77: only OPAQUE_REAL_CMD_BUSY is waited out. A plain
	// RETRY on a class change (a generation mismatch, a route not ACTIVE
	// or adopting, a preflight) comes back at once as ErrSharedRetryableRefusal,
	// as without a class change: no backoff, no draining refusal recorded.
	// Before, every RETRY was retried until the drain timeout.
	t.Run("plain retry: at once, not a drain", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassStrict)
		clock := installSharedDrainClock(f.cmd)
		f.cmd.revisionDrainTimeout = time.Second
		k.codes = slices.Repeat([]uint32{sharedProductRetry}, 1000)
		published := len(k.requests)
		code, err := strictToAudit(t, f, k, true)
		if code != sharedProductRetry || err != nil || k.class != sharedClassStrict {
			t.Fatalf("revise: %d %v class %d", code, err, k.class)
		}
		if perr := sharedProductCodeError("revise", code, err); !errors.Is(perr, ErrSharedRetryableRefusal) || errors.Is(perr, ErrSharedRevisionDraining) {
			t.Fatalf("mapped: %v", perr)
		}
		if len(clock.sleeps) != 0 || len(k.requests) != published+1 {
			t.Fatalf("waited %v over %d publishes", clock.sleeps, len(k.requests)-published)
		}
		f.cmd.mu.Lock()
		staging := len(f.cmd.staging)
		f.cmd.mu.Unlock()
		if staging != 0 {
			t.Fatalf("staging %d after the refusal", staging)
		}
		if e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100); err != nil || errors.Is(e.LastRefusal, ErrSharedRevisionDraining) {
			t.Fatalf("eligibility %+v %v", e, err)
		}
	})

	// Review of #77: an Audit -> Strict census token is good for one
	// attempt. A task that moves into the cgroup while the route drains
	// moves no taint sequence; the census after the busy wait sees it
	// (unreadable) and refuses. Before, the first census's token was
	// resent and the commit went through.
	t.Run("Audit to Strict: busy, then the census refuses", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		installSharedDrainClock(f.cmd)
		f.cmd.revisionDrainTimeout = time.Second
		k.codes = []uint32{sharedProductBusy}
		k.onCoded = func(k *sharedClassChangeKernel) { k.census.Unreadable = 1 }
		published := len(k.requests)
		_, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
		var tainted *SharedClassChangeTaintedError
		if !errors.As(err, &tainted) || tainted.Kernel || tainted.Census.Unreadable != 1 {
			t.Fatalf("revise: %v", err)
		}
		if k.class != sharedClassAudit || len(k.requests) != published+1 || k.censuses != 3 {
			t.Fatalf("class %d, %d publishes, %d censuses", k.class, len(k.requests)-published, k.censuses)
		}
		f.cmd.mu.Lock()
		staging := len(f.cmd.staging)
		f.cmd.mu.Unlock()
		if staging != 0 {
			t.Fatalf("staging %d after the refusal", staging)
		}
		if e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100); err != nil || !errors.Is(e.LastRefusal, ErrSharedClassChangeTainted) {
			t.Fatalf("eligibility %+v %v", e, err)
		}
	})

	t.Run("Audit to Strict: busy, then the new token commits", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		installSharedDrainClock(f.cmd)
		f.cmd.revisionDrainTimeout = time.Second
		k.codes = []uint32{sharedProductBusy}
		k.onCoded = func(k *sharedClassChangeKernel) { k.census.TaintSequence = 6 }
		if code, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true)); err != nil || code != sharedProductOK {
			t.Fatalf("revise: %d %v", code, err)
		}
		if flags, token := k.last(t); flags != sharedProductPublishFlagClassChange || token != 6 || k.censuses != 3 || k.class != sharedClassStrict {
			t.Fatalf("flags %d token %d censuses %d class %d", flags, token, k.censuses, k.class)
		}
	})

	// Review of #77: the census before staging is only a pre-check. The
	// census that decides runs after staging and encoding, right before the
	// first publish: a route that turns ineligible while the object is
	// staged is refused there, the object discarded, nothing published.
	// The token comes from that census. Before, the pre-check's token went
	// out with the first publish.
	t.Run("Audit to Strict: ineligible after staging", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		k.onCensus = func(k *sharedClassChangeKernel) {
			if k.censuses == 1 {
				k.census.Untracked = 1 // from the next census on
			}
		}
		published := len(k.requests)
		_, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
		var tainted *SharedClassChangeTaintedError
		if !errors.As(err, &tainted) || tainted.Kernel || tainted.Census.Untracked != 1 {
			t.Fatalf("revise: %v", err)
		}
		if k.censuses != 2 || len(k.requests) != published || k.class != sharedClassAudit {
			t.Fatalf("censuses %d, %d publishes, class %d", k.censuses, len(k.requests)-published, k.class)
		}
		f.cmd.mu.Lock()
		staging := len(f.cmd.staging)
		f.cmd.mu.Unlock()
		if staging != 0 {
			t.Fatalf("staging %d after the refusal", staging)
		}
		if e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100); err != nil || !errors.Is(e.LastRefusal, ErrSharedClassChangeTainted) {
			t.Fatalf("eligibility %+v %v", e, err)
		}
	})

	t.Run("Audit to Strict: the token is the last census's", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		k.onCensus = func(k *sharedClassChangeKernel) { k.census.TaintSequence = 7 }
		if code, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true)); err != nil || code != sharedProductOK {
			t.Fatalf("revise: %d %v", code, err)
		}
		if _, token := k.last(t); token != 7 || k.censuses != 2 {
			t.Fatalf("token %d censuses %d", token, k.censuses)
		}
	})

	// A workload that keeps its route busy blocks Audit -> Strict too: past
	// the drain timeout the refusal is ErrSharedRevisionDraining (not a
	// taint), Audit kept, and it is LastRefusal, where the caller reads it;
	// the revision status stays clean.
	t.Run("Audit to Strict: busy past the timeout is LastRefusal", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		installSharedDrainClock(f.cmd)
		f.cmd.revisionDrainTimeout = time.Second
		k.codes = slices.Repeat([]uint32{sharedProductBusy}, 1000)
		_, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
		if !errors.Is(err, ErrSharedRevisionDraining) || errors.Is(err, ErrSharedClassChangeTainted) || k.class != sharedClassAudit {
			t.Fatalf("revise: %v class %d", err, k.class)
		}
		if _, ok := f.cmd.revisionReport(0); ok {
			t.Fatal("a class-change drain timeout degraded the revision status")
		}
		e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100)
		if err != nil || !e.Eligible || !errors.Is(e.LastRefusal, ErrSharedRevisionDraining) {
			t.Fatalf("eligibility %+v %v", e, err)
		}
	})

	// Review of #77: a refusal is cleared by any committed revision of the
	// route, not only by a committed class change. A Strict -> Audit switch
	// drains out, the operator returns to Strict: the same-class revision
	// commits and no switch is pending any more. Before, LastRefusal stayed
	// ErrSharedRevisionDraining for the container's life.
	t.Run("drain refusal, then a same-class commit: no refusal", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassStrict)
		installSharedDrainClock(f.cmd)
		f.cmd.revisionDrainTimeout = time.Second
		k.codes = slices.Repeat([]uint32{sharedProductBusy}, 1000)
		if _, err := strictToAudit(t, f, k, true); !errors.Is(err, ErrSharedRevisionDraining) {
			t.Fatalf("switch: %v", err)
		}
		k.codes = nil
		if code, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true)); err != nil || code != sharedProductOK || k.class != sharedClassStrict {
			t.Fatalf("same-class revise: %d %v class %d", code, err, k.class)
		}
		if flags, _ := k.last(t); flags&sharedProductPublishFlagClassChange != 0 {
			t.Fatal("the same-class revision sent the class-change flag")
		}
		if e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100); err != nil || e.LastRefusal != nil {
			t.Fatalf("eligibility after the same-class commit %+v %v", e, err)
		}
	})

	t.Run("tainted refusal, then a same-class commit: no refusal", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		k.census.Untracked, k.census.Sticky = 2, 1
		if _, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true)); !errors.Is(err, ErrSharedClassChangeTainted) {
			t.Fatalf("switch: %v", err)
		}
		if code, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassAudit, 1, true)); err != nil || code != sharedProductOK || k.class != sharedClassAudit {
			t.Fatalf("same-class revise: %d %v class %d", code, err, k.class)
		}
		if e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100); err != nil || e.LastRefusal != nil {
			t.Fatalf("eligibility after the same-class commit %+v %v", e, err)
		}
	})

	t.Run("refusal, then withdraw: no refusal", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		k.census.Untracked = 1
		if _, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true)); !errors.Is(err, ErrSharedClassChangeTainted) {
			t.Fatalf("switch: %v", err)
		}
		f.cmd.mu.Lock()
		scope := f.cmd.slots[0].scope
		f.cmd.mu.Unlock()
		if code, err := f.cmd.withdraw(t.Context(), 0, 100); err != nil || code != sharedProductOK {
			t.Fatalf("withdraw: %d %v", code, err)
		}
		if err := f.cmd.classRefusals.get(0, scope); err != nil {
			t.Fatalf("refusal after the withdraw: %v", err)
		}
	})

	t.Run("busy maps to draining", func(t *testing.T) {
		err := sharedProductCodeError("revise", sharedProductBusy, nil)
		if !errors.Is(err, ErrSharedRevisionDraining) || !errors.Is(err, ErrSharedRetryableRefusal) {
			t.Fatalf("mapped: %v", err)
		}
	})
}

// TestSharedClassChangeEligibilityMatchesPublish: on the same kernel state,
// the advisory eligibility and the in-publish census reach the same
// verdict.
func TestSharedClassChangeEligibilityMatchesPublish(t *testing.T) {
	clean := SharedClassChangeCensus{Stamped: true, TaintSequence: 9, Iterated: 4}
	for name, edit := range map[string]func(*SharedClassChangeCensus){
		"clean":       func(*SharedClassChangeCensus) {},
		"untracked":   func(c *SharedClassChangeCensus) { c.Untracked = 1 },
		"tainted":     func(c *SharedClassChangeCensus) { c.Tainted = 1 },
		"quarantined": func(c *SharedClassChangeCensus) { c.Quarantined = 1 },
		"unreadable":  func(c *SharedClassChangeCensus) { c.Unreadable = 1 },
		"sticky":      func(c *SharedClassChangeCensus) { c.Sticky = 1 },
		"unstamped":   func(c *SharedClassChangeCensus) { c.Stamped = false },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSharedCommanderFixture(t)
			k := installSharedClassChangeKernel(t, f, sharedClassAudit)
			k.census = clean
			edit(&k.census)
			e, err := f.cmd.classChangeEligibility(t.Context(), 0, 100)
			if name == "unstamped" {
				// Unknown history, not Audit history: no census, no
				// publish, and never the restart-required refusal.
				_, perr := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
				for _, err := range []error{err, perr} {
					if !errors.Is(err, ErrSharedClassChangeUnstamped) || errors.Is(err, ErrSharedClassChangeTainted) {
						t.Fatalf("unstamped: %v, want ErrSharedClassChangeUnstamped only", err)
					}
				}
				return
			}
			if err != nil || e.Census != k.census {
				t.Fatalf("eligibility %+v %v", e, err)
			}
			_, err = f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
			if committed := err == nil; committed != e.Eligible || (err != nil && !errors.Is(err, ErrSharedClassChangeTainted)) {
				t.Fatalf("eligible %v, publish %v", e.Eligible, err)
			}
			if e.Eligible != (name == "clean") {
				t.Fatalf("eligible %v", e.Eligible)
			}
		})
	}
}

// TestSharedClassChangeCensusDecode: the census reply's offsets.
func TestSharedClassChangeCensusDecode(t *testing.T) {
	raw := make([]byte, sharedProductCensusRequestBytes)
	b := raw[sharedProductHeaderBytes:]
	le := binary.LittleEndian
	le.PutUint64(b[16:], 11)
	le.PutUint64(b[24:], 12)
	for i, v := range []uint32{1, 13, 14, 15, 16, 17} {
		le.PutUint32(b[32+4*i:], v)
	}
	got, err := decodeSharedProductCensus(raw)
	want := SharedClassChangeCensus{TaintSequence: 11, Sticky: 12, Stamped: true, Iterated: 13, Untracked: 14, Tainted: 15, Quarantined: 16, Unreadable: 17}
	if err != nil || got != want {
		t.Fatalf("decoded %+v %v", got, err)
	}
	if _, err := decodeSharedProductCensus(raw[1:]); err == nil {
		t.Fatal("short reply decoded")
	}
}

// A recursion miss of the setns target stash (or misses that cannot be
// read, or no reader) makes every census history unknown: no eligibility,
// no Audit -> Strict, never the restart-required refusal. The census
// itself is clean, so only the miss check refuses.
func TestSharedClassChangeStashRecursionMissesUnknown(t *testing.T) {
	for name, tc := range map[string]struct {
		reader  func() (uint64, error)
		stamped bool
	}{
		"miss":       {func() (uint64, error) { return 1, nil }, true},
		"unreadable": {func() (uint64, error) { return 0, errors.New("EPERM") }, true},
		"no reader":  {nil, true},
		"unstamped":  {func() (uint64, error) { return 0, nil }, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSharedCommanderFixture(t)
			k := installSharedClassChangeKernel(t, f, sharedClassAudit)
			k.census = SharedClassChangeCensus{Stamped: tc.stamped, TaintSequence: 9, Iterated: 4}
			f.cmd.k3Misses = tc.reader
			_, err := f.cmd.classChangeEligibility(t.Context(), 0, 100)
			_, perr := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
			for _, err := range []error{err, perr} {
				if !errors.Is(err, ErrSharedClassChangeUnstamped) || errors.Is(err, ErrSharedClassChangeTainted) {
					t.Fatalf("%s: %v, want ErrSharedClassChangeUnstamped only", name, err)
				}
			}
			// The miss read runs after the census reply, so the revise sent no
			// publish and the ACTIVE Audit route is still in force: the revision
			// error must prove not-committed, not an unknown outcome that stays
			// pending until restart. (Eligibility is advisory, not a revision.)
			if !errors.Is(perr, ErrSharedRevisionNotCommitted) || errors.Is(perr, errSharedPublishUnknown) {
				t.Fatalf("%s: revise %v, want ErrSharedRevisionNotCommitted", name, perr)
			}
		})
	}
}

// TestProductCommanderClassChangeCensusErrorNotCommitted: an Audit -> Strict
// revision whose census fails, before staging (the pre-check) or after it
// (the census right before the publish), committed nothing: the error wraps
// ErrSharedRevisionNotCommitted, never an unknown outcome, and the staged
// object is released.
func TestProductCommanderClassChangeCensusErrorNotCommitted(t *testing.T) {
	for _, failing := range []int{1, 2} {
		t.Run([]string{"", "pre-check", "before the publish"}[failing], func(t *testing.T) {
			f := newSharedCommanderFixture(t)
			k := installSharedClassChangeKernel(t, f, sharedClassAudit)
			census, published := f.cmd.control.programs[sharedClassChangeCensusCommand], len(k.requests)
			drop := func() { delete(f.cmd.control.programs, sharedClassChangeCensusCommand) }
			if failing == 1 {
				drop()
			} else {
				k.onCensus = func(*sharedClassChangeKernel) { drop() }
			}
			_, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
			if err == nil || !errors.Is(err, ErrSharedRevisionNotCommitted) || errors.Is(err, errSharedPublishUnknown) {
				t.Fatalf("revise with census %d failing: %v, want ErrSharedRevisionNotCommitted", failing, err)
			}
			f.cmd.control.programs[sharedClassChangeCensusCommand] = census
			f.cmd.mu.Lock()
			defer f.cmd.mu.Unlock()
			if k.censuses != failing-1 || len(k.requests) != published || len(f.cmd.used) != 1 || len(f.cmd.orphans) != 0 || len(f.cmd.staging) != 0 {
				t.Fatalf("censuses %d publishes %d used %v orphans %v staging %v", k.censuses, len(k.requests)-published, f.cmd.used, f.cmd.orphans, f.cmd.staging)
			}
		})
	}
}

// #83 round 6: misses counted while the census command runs (two skips
// and the host setns they let pass, all before the census reply) are
// caught: the miss count is read after the reply.
func TestSharedClassChangeStashMissDuringCensusUnknown(t *testing.T) {
	f := newSharedCommanderFixture(t)
	k := installSharedClassChangeKernel(t, f, sharedClassAudit)
	k.census = SharedClassChangeCensus{Stamped: true, TaintSequence: 9, Iterated: 4}
	var misses atomic.Uint64
	f.cmd.k3Misses = func() (uint64, error) { return misses.Load(), nil }
	k.onCensus = func(*sharedClassChangeKernel) { misses.Store(2) }
	_, err := f.cmd.classChangeEligibility(t.Context(), 0, 100)
	if !errors.Is(err, ErrSharedClassChangeUnstamped) || errors.Is(err, ErrSharedClassChangeTainted) {
		t.Fatalf("a miss during the census: %v, want ErrSharedClassChangeUnstamped only", err)
	}
}

// #83 round 9: recursion misses (or an unreadable count) refuse Audit to
// Strict on the whole node, so the node reports them Degraded, with the
// reason (ErrSharedSetnsStashMissed only for a miss that was read); a zero
// count and an object without the class change report nothing.
func TestSharedClassChangeMissesDegraded(t *testing.T) {
	for name, c := range map[string]struct {
		classChange bool
		misses      uint64
		err         error
		want        string
	}{
		"none":            {true, 0, nil, ""},
		"missed":          {true, 3, nil, "skipped the K3 setns stash program 3 times"},
		"unreadable":      {true, 0, errors.New("EPERM"), "EPERM"},
		"no class change": {false, 3, nil, ""},
	} {
		f := newSharedCommanderFixture(t)
		f.cmd.classChange = c.classChange
		f.cmd.k3Misses = func() (uint64, error) { return c.misses, c.err }
		n := &NodeEnforcer{host: &sharedHostState{live: &sharedLiveCandidate{publisher: &sharedLiveProductPublisher{productRoutePublisher: &productRoutePublisher{cmd: f.cmd}}}}}
		err := n.k3MissesDegraded()
		if (err != nil) != (c.want != "") || err != nil && (!strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "Audit to Strict switch refused on this node")) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if missed := name == "missed"; errors.Is(err, ErrSharedSetnsStashMissed) != missed {
			t.Errorf("%s: %v, want ErrSharedSetnsStashMissed %v", name, err, missed)
		}
	}
}

// TestProductCommanderClassChangeCensusRouteNotInForce: a census that finds
// the route another cgroup's (ErrSharedRouteFree, the pre-check) or not
// ACTIVE (REFUSED, the census before the publish) is not
// ErrSharedRevisionNotCommitted: no previous route is proven in force.
func TestProductCommanderClassChangeCensusRouteNotInForce(t *testing.T) {
	strict := func(t *testing.T, f *sharedCommanderFixture) error {
		_, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
		return err
	}
	t.Run("pre-check: another cgroup's route", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		installSharedClassChangeKernel(t, f, sharedClassAudit)
		raw, err := f.routes.LookupBytes(uint32(0))
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint64(raw[8:], 999)
		f.routes.set(0, raw)
		if err := strict(t, f); !errors.Is(err, ErrSharedRouteFree) || errors.Is(err, ErrSharedRevisionNotCommitted) {
			t.Fatalf("revise: %v, want ErrSharedRouteFree without ErrSharedRevisionNotCommitted", err)
		}
	})
	t.Run("before the publish: route not ACTIVE", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		k := installSharedClassChangeKernel(t, f, sharedClassAudit)
		census := f.fakes[sharedClassChangeCensusCommand]
		answer := census.respondOut
		census.respondOut = func(r, out []byte) uint32 {
			code := answer(r, out)
			if k.censuses > 1 {
				return sharedProductRefused
			}
			return code
		}
		err := strict(t, f)
		if !errors.Is(err, ErrSharedRetryableRefusal) || errors.Is(err, ErrSharedRevisionNotCommitted) {
			t.Fatalf("revise: %v, want ErrSharedRetryableRefusal without ErrSharedRevisionNotCommitted", err)
		}
		f.cmd.mu.Lock()
		defer f.cmd.mu.Unlock()
		if len(f.cmd.used) != 1 || len(f.cmd.staging) != 0 {
			t.Fatalf("staged object kept: used %v staging %v", f.cmd.used, f.cmd.staging)
		}
	})
}

// TestProductCommanderClassChangeCensusFailureRouteChanged: a census that
// fails while the route changes (its generation moved) or on a closed admin
// thread is not ErrSharedRevisionNotCommitted: the previous route is not
// proven in force.
func TestProductCommanderClassChangeCensusFailureRouteChanged(t *testing.T) {
	strict := func(t *testing.T, f *sharedCommanderFixture) error {
		_, err := f.cmd.revise(t.Context(), 0, 100, sharedClassChangeTestPolicy(t, sharedClassStrict, 1, true))
		return err
	}
	t.Run("route generation moved", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		installSharedClassChangeKernel(t, f, sharedClassAudit)
		census := f.fakes[sharedClassChangeCensusCommand]
		census.respondOut = func(r, out []byte) uint32 {
			raw, err := f.routes.LookupBytes(uint32(0))
			if err != nil {
				t.Error(err)
			}
			binary.LittleEndian.PutUint64(raw[24:], binary.LittleEndian.Uint64(raw[24:])+1)
			f.routes.set(0, raw)
			return sharedProductInvariant
		}
		if err := strict(t, f); err == nil || errors.Is(err, ErrSharedRevisionNotCommitted) {
			t.Fatalf("revise: %v, want an error without ErrSharedRevisionNotCommitted", err)
		}
	})
	t.Run("closed admin thread", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		installSharedClassChangeKernel(t, f, sharedClassAudit)
		if err := f.cmd.control.close(); err != nil {
			t.Fatal(err)
		}
		if err := strict(t, f); !errors.Is(err, ErrControlClosed) || errors.Is(err, ErrSharedRevisionNotCommitted) {
			t.Fatalf("revise: %v, want ErrControlClosed without ErrSharedRevisionNotCommitted", err)
		}
	})
	t.Run("ACTIVE route unchanged: still not committed", func(t *testing.T) {
		f := newSharedCommanderFixture(t)
		installSharedClassChangeKernel(t, f, sharedClassAudit)
		f.fakes[sharedClassChangeCensusCommand].respondOut = func(r, out []byte) uint32 { return sharedProductInvariant }
		if err := strict(t, f); !errors.Is(err, ErrSharedRevisionNotCommitted) {
			t.Fatalf("revise: %v, want ErrSharedRevisionNotCommitted", err)
		}
	})
}
