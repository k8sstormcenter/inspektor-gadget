// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/spf13/viper"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// Live exec mode switch (README "Live mode switch: kernel contract"): a
// revision may change a live route's execution class when the caller asks
// for it (SharedBindingPolicy.AllowClassChange) and the product object
// advertises the capability (SharedClassChangeAnnotation). Without either,
// a class change is refused as before (ErrSharedClassChange).
//
//   - Strict -> Audit: the revision carries the class-change flag; the
//     kernel commits it once nothing holds the route (drain-then-flip).
//   - Audit -> Strict: also the K3 taint check. IG runs the census
//     (opaque_real_route_census) inside the publish, right before the
//     publish command, refuses when it finds any taint
//     (ErrSharedClassChangeTainted), and otherwise sends its taint sequence
//     as the commit's token: the kernel refuses if the sequence moved since.
//     The in-publish census is the authoritative check;
//     BindingSession.ClassChangeEligibility is an advisory read of the same
//     census and verdict.
//   - A route that stays busy past the drain timeout: ErrSharedRevisionDraining
//     (retryable); the last-good route stays.

// SharedClassChangeAnnotation is the image annotation advertising the class
// change ("1"): the object carries the K1-K3 kernel side, the K3 cell map
// (se_k3_routes) and the census command (opaque_real_route_census). The
// image metadata sets it from the object (sharedImageMetadata), and
// admission requires it exactly when the object carries both names.
const SharedClassChangeAnnotation = "enforce-exec-shared-class-change"

const (
	sharedClassChangeCensusCommand = "opaque_real_route_census"
	sharedClassChangeTaintMap      = "se_k3_routes"

	// OPAQUE_REAL_PUBLISH_F_CLASS_CHANGE, OPAQUE_REAL_CMD_TAINTED and
	// OPAQUE_REAL_CMD_BUSY (a class change found holders on the route: the
	// only code the drain waits out; only a flagged request gets it).
	sharedProductPublishFlagClassChange = 1
	sharedProductTainted                = 10
	sharedProductBusy                   = 11

	// struct opaque_real_route_publish_request body offsets (after the
	// header): flags after bank, taint_sequence after the metadata.
	sharedPublishFlagsOffset = 76
	sharedPublishTokenOffset = sharedProductPublishRequestBytes - sharedProductHeaderBytes - 8

	// struct opaque_real_route_census_request.
	sharedProductCensusRequestBytes = 80
)

// sharedClassChangeNames are the map and command a class-change object adds
// to the product manifest.
var (
	sharedClassChangeMaps     = []string{sharedClassChangeTaintMap}
	sharedClassChangePrograms = []string{sharedClassChangeCensusCommand}
)

// ErrSharedClassChangeTainted is the refusal of an Audit -> Strict class
// change on a route with Audit history the census or the kernel counts
// (untracked, tainted, quarantined or unreadable tasks, sticky history, a
// stale K3 cell, or a taint between the census and the commit). Nothing was
// committed; the binding keeps its last-good Audit route. It is not
// retryable while the history lasts: sticky history lasts for the
// container's life, task taint for the tasks' lives. errors.As with a
// *SharedClassChangeTaintedError gives the counts.
var ErrSharedClassChangeTainted = errors.New("class change from Audit to Strict refused: the route has Audit history (restart required)")

// ErrSharedClassChangeUnstamped means the route's K3 history is unknown, not
// tainted: the census read a K3 cell that does not belong to the route's
// incarnation, or the setns target stash lost a call (a kernel recursion
// miss of its program, sharedSetnsStashMisses, or misses that
// cannot be read). It does not wrap ErrSharedClassChangeTainted (no restart
// wording) and nothing is committed. Two sources, kept apart:
//   - The stamping invariant (foreign cell): a product census never reads a
//     cell of another incarnation. The first publication stamps the cell
//     under the route lock in the same commit that makes the route ACTIVE,
//     and the census reads the cell only for an ACTIVE route of that
//     incarnation under that lock. A foreign cell there is the census's
//     invariant fault, so in a product object this branch is unreachable.
//   - The setns stash miss (reachable): the Go caller does receive this
//     error when sharedSetnsStashMisses has no reader, errors, or reports a
//     nonzero count (shared_product_commander, below).
//
// So the stamping invariant holds in the kernel, but a Go caller can still
// get ErrSharedClassChangeUnstamped from the miss read. The miss read runs
// after the census reply, so no publication was sent; the four returns pass
// the error through active(...), so on a route still read ACTIVE it also
// wraps ErrSharedRevisionNotCommitted: the switch committed nothing and the
// Audit route is still in force, not an unknown outcome that stays pending.
var ErrSharedClassChangeUnstamped = errors.New("class change census: the route's K3 history is unknown")

// SharedClassChangeTaintedError is ErrSharedClassChangeTainted with the
// census it was decided on. Kernel: the commit itself refused (the taint
// sequence moved after the census, or the cell is stale); Census is then
// the census the request carried.
type SharedClassChangeTaintedError struct {
	Slot   uint32
	Census SharedClassChangeCensus
	Kernel bool
}

func (e *SharedClassChangeTaintedError) Error() string {
	c := e.Census
	where := "census"
	if e.Kernel {
		where = "kernel commit"
	}
	return fmt.Sprintf("route slot %d (%s): untracked %d, tainted %d, quarantined %d, unreadable %d, sticky %d, cell stamped %v, taint sequence %d: %v",
		e.Slot, where, c.Untracked, c.Tainted, c.Quarantined, c.Unreadable, c.Sticky, c.Stamped, c.TaintSequence, ErrSharedClassChangeTainted)
}

func (e *SharedClassChangeTaintedError) Unwrap() error { return ErrSharedClassChangeTainted }

// SharedClassChangeCensus is one run of opaque_real_route_census over a
// route's cgroup: the K3 cell read under the route lock first, then the
// cgroup's tasks. The counts are a lockless snapshot; the commit's token
// check makes the in-publish one authoritative.
type SharedClassChangeCensus struct {
	// TaintSequence is the K3 taint sequence the census read (the token of
	// the commit that follows it); Sticky the route's sticky history.
	TaintSequence, Sticky uint64
	// Stamped: the K3 cell belongs to this route incarnation.
	Stamped bool
	// Iterated tasks of the cgroup; Untracked have no TASK (ENTRY, an
	// unevaluated birth); Tainted carry the TASK taint word; Quarantined
	// TASKs; Unreadable TASKs whose payload could not be read as theirs
	// (counted as tainted).
	Iterated, Untracked, Tainted, Quarantined, Unreadable uint32
}

// Eligible is the census verdict the publish applies: an Audit -> Strict
// class change may be attempted only when it is true.
func (c SharedClassChangeCensus) Eligible() bool {
	return c.Stamped && c.Sticky == 0 && c.Untracked == 0 && c.Tainted == 0 && c.Quarantined == 0 && c.Unreadable == 0
}

// SharedClassChangeEligibility is BindingSession.ClassChangeEligibility's
// report.
type SharedClassChangeEligibility struct {
	// Census is a fresh census of the route; Eligible is its verdict, the
	// same one the in-publish census applies.
	Census   SharedClassChangeCensus
	Eligible bool
	// LastRefusal is the last class-change refusal of this binding's route
	// (an ErrSharedClassChangeTainted or ErrSharedRevisionDraining error),
	// cleared by any committed revision of the route (the route then
	// carries the desired state: no switch is pending), by a new route on
	// the slot and by the slot's recycle; nil if none. A draining refusal
	// can repeat for as long as the workload holds its route: IG reports it
	// nowhere else (the revision status stays clean), so the caller must
	// surface it.
	LastRefusal error
}

func sharedProductCensusBody(slot, incarnation uint32, cgroup uint64) []byte {
	b := make([]byte, sharedProductCensusRequestBytes-sharedProductHeaderBytes)
	binary.LittleEndian.PutUint64(b[0:], cgroup)
	binary.LittleEndian.PutUint32(b[8:], slot)
	binary.LittleEndian.PutUint32(b[12:], incarnation)
	return b
}

// decodeSharedProductCensus decodes the request context the census wrote
// back (header included).
func decodeSharedProductCensus(raw []byte) (SharedClassChangeCensus, error) {
	if len(raw) != sharedProductCensusRequestBytes {
		return SharedClassChangeCensus{}, fmt.Errorf("census reply is %d bytes, want %d", len(raw), sharedProductCensusRequestBytes)
	}
	le := binary.LittleEndian
	b := raw[sharedProductHeaderBytes:]
	return SharedClassChangeCensus{
		TaintSequence: le.Uint64(b[16:]),
		Sticky:        le.Uint64(b[24:]),
		Stamped:       le.Uint32(b[32:]) != 0,
		Iterated:      le.Uint32(b[36:]),
		Untracked:     le.Uint32(b[40:]),
		Tainted:       le.Uint32(b[44:]),
		Quarantined:   le.Uint32(b[48:]),
		Unreadable:    le.Uint32(b[52:]),
	}, nil
}

// sharedClassChangeOf is the image's class-change capability: the
// annotation is "1" exactly when the object carries the K3 map and the
// census command, and absent exactly when it carries neither.
func sharedClassChangeOf(metadata *viper.Viper, resources *operators.NativeResources) (bool, error) {
	annotation := metadata.GetString("annotations." + SharedClassChangeAnnotation)
	if annotation != "" && annotation != "1" {
		return false, fmt.Errorf("shared image %s %q, want \"1\" or none", SharedClassChangeAnnotation, annotation)
	}
	present := 0
	if resources != nil {
		for _, name := range sharedClassChangeMaps {
			if _, ok := resources.Maps[name]; ok {
				present++
			}
		}
		for _, name := range sharedClassChangePrograms {
			if _, ok := resources.Programs[name]; ok {
				present++
			}
		}
	}
	all := len(sharedClassChangeMaps) + len(sharedClassChangePrograms)
	switch {
	case annotation == "1" && present == all:
		return true, nil
	case annotation == "" && present == 0:
		return false, nil
	}
	return false, fmt.Errorf("shared image %s %q with %d of the %d class-change resources %v %v",
		SharedClassChangeAnnotation, annotation, present, all, sharedClassChangeMaps, sharedClassChangePrograms)
}

// sharedClassChangeShape is the annotation the image metadata carries for
// an object (sharedImageMetadata): "1" when it has the K3 map and the
// census command, "" when it has neither.
func sharedClassChangeShape(object sharedObjectShape) (string, error) {
	present := 0
	for _, name := range sharedClassChangeMaps {
		if object.Maps[name] {
			present++
		}
	}
	for _, name := range sharedClassChangePrograms {
		if object.Programs[name] {
			present++
		}
	}
	switch present {
	case 0:
		return "", nil
	case len(sharedClassChangeMaps) + len(sharedClassChangePrograms):
		return "1", nil
	}
	return "", fmt.Errorf("object carries %d of the class-change resources %v %v", present, sharedClassChangeMaps, sharedClassChangePrograms)
}

// SupportsClassChange reports whether the admitted shared image advertises
// the live class change (SharedClassChangeAnnotation). Without it a
// class-changing revision is refused (ErrSharedClassChange) whatever
// SharedBindingPolicy.AllowClassChange says.
func (n *NodeEnforcer) SupportsClassChange() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.host != nil && n.host.claimed && n.host.classChange
}

// sharedClassRefusal is a slot's last class-change refusal, for the route
// scope it was made on (a recycled slot's refusal is never reported for the
// next binding).
type sharedClassRefusal struct {
	scope uint64
	err   error
}

// sharedClassRefusals keeps the last refusal per route slot; slots are
// bounded by the profile's bindings.
type sharedClassRefusals struct {
	mu   sync.Mutex
	last map[uint32]sharedClassRefusal
}

func (r *sharedClassRefusals) set(slot uint32, scope uint64, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[uint32]sharedClassRefusal{}
	}
	if err == nil {
		delete(r.last, slot)
		return
	}
	r.last[slot] = sharedClassRefusal{scope: scope, err: err}
}

func (r *sharedClassRefusals) get(slot uint32, scope uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.last[slot]; ok && v.scope == scope {
		return v.err
	}
	return nil
}

// errSharedCensusRouteActive marks a census error after census read the
// route ACTIVE for the binding's cgroup (the command's transport, ctx, code
// or reply): the census changes nothing, so that route is still in force.
var errSharedCensusRouteActive = errors.New("census failed on an ACTIVE route")

// census runs opaque_real_route_census for slot's current route.
func (c *productCommander) census(ctx context.Context, slot uint32, cgroup uint64) (SharedClassChangeCensus, error) {
	if !c.classChange {
		return SharedClassChangeCensus{}, fmt.Errorf("census: the product object has no class change: %w", ErrSharedNativeUnavailable)
	}
	route, err := c.productRoute(slot)
	if err != nil {
		return SharedClassChangeCensus{}, err
	}
	if route.State.Phase == 0 || route.State.Incarnation == 0 || route.State.Cgroup != cgroup {
		return SharedClassChangeCensus{}, fmt.Errorf("census: route slot %d is %+v, not the binding's cgroup %d: %w", slot, route.State, cgroup, ErrSharedRouteFree)
	}
	// active marks a failure only when the route read again after it is
	// still this ACTIVE route (same incarnation, cgroup and generation) and
	// the admin thread is still running: a shutdown or a concurrent
	// withdraw or recycle is never reported as the route still in force.
	active := func(err error) error {
		if route.State.Phase != sharedRouteActive || errors.Is(err, ErrControlClosed) || errors.Is(err, ErrSharedNativeUnavailable) ||
			c.control == nil || c.control.thread == nil || c.control.thread.closed() {
			return err
		}
		again, rerr := c.productRoute(slot)
		if rerr != nil || again.State.Phase != sharedRouteActive || again.State.Incarnation != route.State.Incarnation ||
			again.State.Cgroup != route.State.Cgroup || again.State.Generation != route.State.Generation {
			return err
		}
		return fmt.Errorf("%w: %w", err, errSharedCensusRouteActive)
	}
	code, out, err := c.control.runOut(ctx, sharedClassChangeCensusCommand, sharedProductCensusBody(slot, route.State.Incarnation, cgroup))
	if err != nil {
		return SharedClassChangeCensus{}, active(fmt.Errorf("census: %w", err))
	}
	switch code {
	case sharedProductOK:
	case sharedProductRefused:
		// No ACTIVE route of this incarnation and cgroup, or the walk could
		// not start: retry later.
		return SharedClassChangeCensus{}, fmt.Errorf("census: route slot %d not readable: %w", slot, ErrSharedRetryableRefusal)
	default:
		return SharedClassChangeCensus{}, active(sharedProductCodeError("census", code, nil))
	}
	census, err := decodeSharedProductCensus(out)
	if err != nil {
		return census, active(err)
	}
	if !census.Stamped {
		return SharedClassChangeCensus{}, active(fmt.Errorf("census: route slot %d: %w", slot, ErrSharedClassChangeUnstamped))
	}
	// After the census reply: a skip is counted before the capable check
	// it misleads, and the counts only grow, so a zero read here proves no
	// misread up to the reply (a read before the command would miss the
	// ones during it). This read is still under the caller's slot lock, the
	// same hold as the census and the commit.
	if c.k3Misses == nil {
		return SharedClassChangeCensus{}, active(fmt.Errorf("census: route slot %d: no setns stash recursion reader: %w", slot, ErrSharedClassChangeUnstamped))
	}
	misses, rerr := c.k3Misses()
	if rerr != nil {
		return SharedClassChangeCensus{}, active(fmt.Errorf("census: route slot %d: setns stash recursion misses: %w: %w", slot, rerr, ErrSharedClassChangeUnstamped))
	}
	if misses != 0 {
		return SharedClassChangeCensus{}, active(fmt.Errorf("census: route slot %d: setns stash recursion misses %d: %w", slot, misses, ErrSharedClassChangeUnstamped))
	}
	return census, nil
}

// classChangeEligibility is the advisory census of slot's route with the
// slot's last refusal.
func (c *productCommander) classChangeEligibility(ctx context.Context, slot uint32, cgroup uint64) (SharedClassChangeEligibility, error) {
	census, err := c.census(ctx, slot, cgroup)
	if err != nil {
		return SharedClassChangeEligibility{}, err
	}
	c.mu.Lock()
	record := c.slots[slot]
	c.mu.Unlock()
	var last error
	if record != nil {
		last = c.classRefusals.get(slot, record.scope)
	}
	return SharedClassChangeEligibility{Census: census, Eligible: census.Eligible(), LastRefusal: last}, nil
}

// sharedClassChangeEligibilityReader is the publisher side of
// BindingSession.ClassChangeEligibility (the product publisher only).
type sharedClassChangeEligibilityReader interface {
	classChangeEligibility(ctx context.Context, slot uint32, cgroup uint64) (SharedClassChangeEligibility, error)
}

func (p *productRoutePublisher) classChangeEligibility(ctx context.Context, slot uint32, cgroup uint64) (SharedClassChangeEligibility, error) {
	reader, ok := p.cmd.(sharedClassChangeEligibilityReader)
	if !ok {
		return SharedClassChangeEligibility{}, fmt.Errorf("class-change census unavailable: %w", ErrSharedNativeUnavailable)
	}
	return reader.classChangeEligibility(ctx, slot, cgroup)
}

// ClassChangeEligibility runs the class-change census on this binding's
// published route and reports its verdict and the last class-change
// refusal. It is advisory and read-only: node-agent reads it before it
// prepares an Audit -> Strict switch (DESIGN 4.4: eligibility, then the
// fence, then the commit), so a tainted container is not prepared on every
// refresh. The authoritative check is the census Publish runs itself right
// before the commit, with the same verdict (Census.Eligible), followed by
// the kernel's token check; a taint after this call still refuses the
// publish. It needs a node that advertises the class change
// (SupportsClassChange) and a published route; otherwise it returns
// ErrSharedNativeUnavailable. A workload can block a class change
// indefinitely by holding its route (ErrSharedRevisionDraining on every
// attempt); LastRefusal is where IG reports it.
func (s *BindingSession) ClassChangeEligibility(ctx context.Context) (SharedClassChangeEligibility, error) {
	if !s.node.SupportsClassChange() {
		return SharedClassChangeEligibility{}, fmt.Errorf("class change not advertised by the shared image: %w", ErrSharedNativeUnavailable)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	publisher, err := s.publishableLocked(ctx)
	if err != nil {
		return SharedClassChangeEligibility{}, err
	}
	reader, ok := publisher.(sharedClassChangeEligibilityReader)
	if !ok {
		return SharedClassChangeEligibility{}, fmt.Errorf("class-change census needs the product publisher: %w", ErrSharedNativeUnavailable)
	}
	a := s.account
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := s.routeInitLocked(); err != nil {
		return SharedClassChangeEligibility{}, err
	}
	if !a.route.published {
		return SharedClassChangeEligibility{}, fmt.Errorf("binding has no published route: %w", ErrSharedNativeUnavailable)
	}
	return reader.classChangeEligibility(ctx, a.native.slot, s.cgroup)
}
