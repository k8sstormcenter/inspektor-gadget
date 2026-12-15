// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// Stage operations (OPAQUE_REAL_STAGE_*) and wire sizes of the product
// commands not covered in shared_product_wire.go.
const (
	sharedStageBegin    = 1
	sharedStageWrite    = 2
	sharedStageFinalize = 3
	sharedStageAbort    = 4
	sharedStageRetire   = 5
	sharedStageReclaim  = 6

	sharedProductStageRequestBytes = 352 // struct opaque_real_policy_stage_request
	// struct opaque_real_route_publish_request: 528 since the live mode
	// switch's taint_sequence (K3) was appended; flags (the former reserved
	// word) and the token stay zero here. Objects of the 520-byte wire accept
	// the longer context; a 520-byte request is refused by the new objects.
	sharedProductPublishRequestBytes = 528
	sharedProductObjectBytes         = 80  // struct se_shared_object (lock, se_object)
	sharedSnapshotMetadataBytes      = 416 // struct se_snapshot_metadata
)

// sharedObjectPhase values (SE_OBJECT_*).
const (
	sharedObjectFree    = 0
	sharedObjectLoading = 1
	sharedObjectReady   = 2
)

// sharedBytesMap is the read-only map surface the commander needs.
type sharedBytesMap interface {
	LookupBytes(key interface{}) ([]byte, error)
}

// productCommander encodes the product commands over the node's admin
// thread (sharedProductControl) and reads back the maps they change. It owns
// the per-slot route scope and the policy objects each slot holds.
type productCommander struct {
	control                     *sharedProductControl
	routes, objects, adoptState sharedBytesMap
	profile                     SharedProfile
	random                      func() (uint64, error)

	// slotLocks holds one lock per slot (slotLock).
	slotLocks sync.Map // uint32 -> sharedCtxLock

	// stageLock serializes object selection and staging: two concurrent first
	// publications never pick the same FREE object.
	stageLock sharedCtxLock
	mu        sync.Mutex
	slots     map[uint32]*productSlot
	used      map[uint32]bool // object indexes held (staged, published or awaiting release)
	// orphans are objects of failed publications whose release failed; each
	// stage retries them first, so a release failure never leaks c.used.
	orphans []uint32
	// staging holds the objects a publication or revision staged whose
	// outcome is not recorded yet (stageLock is released before the publish):
	// once recorded, a revision's previous object becomes stale and a failed
	// publication's object is released, so a stage that finds no FREE object
	// while any is in flight refuses retryably, never terminally (review M1).
	staging map[uint32]bool
	// releasing counts objects taken off a stale list whose release is in
	// progress; releases counts completed releases. A stage that finds no
	// FREE object refuses retryably while either shows an object may have
	// been freed after its scan.
	releasing int
	releases  uint64

	// G019 gap 3: the revision drain (shared_revision_drain.go).
	// revisionDrainTimeout bounds the wait for a RETIRING record's holders
	// (0: DefaultRevisionDrainTimeout); now and sleep are clock seams;
	// bindings (optional) reads a record's readers for the reports.
	revisionDrainTimeout time.Duration
	now                  func() time.Time
	sleep                func(context.Context, time.Duration) error
	bindings             sharedBytesMap
	starvedSince         map[uint32]time.Time
	revisionStatus       map[uint32]*SharedRevisionStatus
	// unconfirmed: slots with an undecidable revision (PublishUnconfirmed),
	// apart from revisionStatus so no other revision report replaces or
	// clears it; ended only by the slot's withdraw or recycle.
	unconfirmed map[uint32]bool

	// classChange: the object carries the live class change (K1-K3, the
	// census command; SharedClassChangeAnnotation). classRefusals keeps each
	// slot's last class-change refusal (ClassChangeEligibility).
	classChange bool
	// k3Misses reads the kernel recursion misses of the K3 setns target
	// stash (sharedSetnsStashMisses). nil with classChange: every
	// census is history unknown.
	k3Misses      func() (uint64, error)
	classRefusals sharedClassRefusals

	// image is the G020 image index (shared_product_image.go); nil: every
	// publication carries no image (handle 0).
	image *productImageIndex

	// roots (optional) is se_binding_roots: the per-binding root mismatch
	// count of the binding status (sharedRootMismatchReporter).
	roots sharedBytesMap
}

// sharedCtxLock is a mutex whose wait ends with a context: a send takes it,
// a receive frees it.
type sharedCtxLock chan struct{}

func newSharedCtxLock() sharedCtxLock { return make(sharedCtxLock, 1) }

// lock waits for l until ctx ends.
func (l sharedCtxLock) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l sharedCtxLock) tryLock() bool {
	select {
	case l <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l sharedCtxLock) unlock() { <-l }

// slotLock is the slot's single-writer lock: publishFirst, revise, recycle
// and the retry of a faulted image discard hold it across all they do, so
// one slot's image set is never changed by two of them at once.
//
// Lock order: the slot's lock, then stageLock, then c.mu or the image
// index's mu, never the reverse. No operation takes two slots' locks.
func (c *productCommander) slotLock(slot uint32) sharedCtxLock {
	l, _ := c.slotLocks.LoadOrStore(slot, newSharedCtxLock())
	return l.(sharedCtxLock)
}

// lockSlot waits for the slot's lock until ctx ends; the caller then sends
// no command. The returned func frees the lock.
func (c *productCommander) lockSlot(ctx context.Context, slot uint32) (func(), error) {
	l := c.slotLock(slot)
	if err := l.lock(ctx); err != nil {
		return nil, fmt.Errorf("slot %d: waiting for its lock: %w", slot, err)
	}
	return l.unlock, nil
}

// retryImages retries the discard of every faulted image set once, each
// bounded by sharedTeardownTimeout, so a one-time failure heals without a
// new build of the slot. A slot whose lock is held is skipped. Only the
// publisher's retry ticker runs it (startImageRetry): never a stage, whose
// publication's deadline another slot's cleanup would use up, nor health,
// which only reads.
func (c *productCommander) retryImages(ctx context.Context) {
	if c.image == nil {
		return
	}
	for _, slot := range c.image.faults() {
		if l := c.slotLock(slot); l.tryLock() {
			c.image.retryFault(ctx, slot)
			l.unlock()
		}
	}
}

type productSlot struct {
	scope         uint64
	uid, rootRole uint64 // the published policy's identity (revisions keep it)
	object        uint32 // the ACTIVE record's object
	stale         []uint32
	// pending is a revision's object whose outcome the read-back could not
	// decide (ErrSharedPublishUnknown): still held (c.used), resolved by the
	// slot's next revise or withdraw, released by its recycle.
	pending *productPending
	// verified is the route a read-back verified for the slot's last
	// revision (a lost reply that committed), taken once by verifiedRoute
	// so the publisher need not read the route again.
	verified *SharedRouteState
	// withdrawn: the slot's withdraw returned OK; its recycle is next.
	withdrawn bool
}

// productPending is what a revision's read-back needs to decide it later.
type productPending struct {
	object               uint32
	generation, expected uint64 // the object's staged generation; the route's before the request
	from, to             uint32 // the route's class before the request; the requested class
}

// sharedProductInvariant is a command's -1: an undo that failed; the
// command's outcome is unknown.
const sharedProductInvariant = ^uint32(0)

// errSharedPublishUnknown: a publication whose outcome could not be
// confirmed (lost reply or failed undo) and whose route read back is
// undecidable: unreadable, or matching neither the committed nor the
// unchanged route. A first publication's slot is latched: its object stays
// held and the route is never withdrawn or reused before node teardown
// (reported Degraded, PublishUnconfirmed). A revision's (update's) unknown
// outcome comes only from such an undecidable read-back: its object stays
// held (productSlot.pending) until the slot's next revise or withdraw reads
// the route back again, or its recycle releases it.
var errSharedPublishUnknown = errors.New("publication outcome unknown")

// ErrSharedRevisionNotCommitted in a revision's error proves that the
// slot's previous route is still in force, at the previous generation, and
// the staged object (if any) was released, or orphaned (still held) when
// its release failed and retried by each later stage: the route read back
// after a lost reply, a cancelled context or a failed undo proves the
// kernel did not commit it; or the publish never reached the kernel; or the
// caller's context ended with no publish sent or every one refused
// (endedRevisionError); or a class-change census failed (transport, context,
// code or reply) on a route it had read ACTIVE for the binding's cgroup, read
// again unchanged after the failure, with the admin thread still running. If
// this revision first found the slot's earlier, undecided one committed, the
// previous route is that one's.
//
// It is sufficient, not necessary: an error without it is "not proven",
// never "committed". Other errors that committed nothing come without it:
// a context that ended on a slot whose earlier revision is undecided, or
// whose route does not read back as the binding's, a stage that failed or was
// refused for another reason, a census that finds the route free, another
// cgroup's or not ACTIVE (ErrSharedRouteFree, ErrSharedRetryableRefusal). An
// unknown outcome is ErrSharedPublishUnknown.
var ErrSharedRevisionNotCommitted = errors.New("revision not committed")

// sharedCensusRevisionError is a revision's class-change census error:
// not committed only while census saw the previous route ACTIVE.
func sharedCensusRevisionError(slot uint32, err error) error {
	if errors.Is(err, errSharedCensusRouteActive) {
		return fmt.Errorf("revise slot %d: class-change census: %w: %w", slot, err, ErrSharedRevisionNotCommitted)
	}
	return fmt.Errorf("revise slot %d: class-change census: %w", slot, err)
}

// endedRevisionError is the error of a revision that the end of ctx stopped
// with no publish sent, or with every publish it sent refused. It is not
// committed only while the slot has no undecided earlier revision, the admin
// thread runs, and the route read now is the binding's ACTIVE one, at
// generation (0: not read before). Any other err comes back unchanged. The
// binding's account lock keeps its other revisions and its withdrawal out.
func (c *productCommander) endedRevisionError(ctx context.Context, slot uint32, cgroup, generation uint64, err error) error {
	if ctx.Err() == nil || !errors.Is(err, ctx.Err()) || c.control == nil || c.control.thread == nil || c.control.thread.closed() {
		return err
	}
	c.mu.Lock()
	record := c.slots[slot]
	decided := record != nil && record.pending == nil
	c.mu.Unlock()
	if !decided {
		return err
	}
	route, rerr := c.productRoute(slot)
	if rerr != nil || route.State.Phase != sharedRouteActive || route.State.Scope != record.scope || route.State.Cgroup != cgroup ||
		generation != 0 && route.State.Generation != generation {
		return err
	}
	return fmt.Errorf("revise slot %d: %w: %w", slot, err, ErrSharedRevisionNotCommitted)
}

// sharedRouteActive is SE_ROUTE_ACTIVE.
const sharedRouteActive = 2

// ErrSharedPublishUnknown is the typed errSharedPublishUnknown (it wraps it
// and the cause, so errors.Is on either still holds). Scope is the route
// scope this commander minted for the request: the latched route, if the
// kernel committed it, carries it in its events. It is NOT a confirmed
// scope: a caller may use it only to tombstone the binding's late events
// on unbind, never to attribute one (the outcome stays unknown).
//
// From and To are the route's execution class before the request and the
// class it asked for (sharedClassAudit, sharedClassStrict): a revision's
// route holds one of the two. From is 0 for a first publication (no route).
type ErrSharedPublishUnknown struct {
	Slot     uint32
	Cgroup   uint64
	Scope    uint64
	From, To uint32
	Err      error
}

func (e *ErrSharedPublishUnknown) Error() string { return e.Unwrap().Error() }

// Unwrap returns Err, or the sentinel when Err is nil (never panics).
func (e *ErrSharedPublishUnknown) Unwrap() error {
	if e.Err == nil {
		return errSharedPublishUnknown
	}
	return e.Err
}

func newProductCommander(control *sharedProductControl, routes, objects, adoptState sharedBytesMap, profile SharedProfile) *productCommander {
	return &productCommander{
		control: control, routes: routes, objects: objects, adoptState: adoptState, profile: profile,
		random: sharedRandomIdentity, slots: map[uint32]*productSlot{}, used: map[uint32]bool{},
		stageLock: newSharedCtxLock(), staging: map[uint32]bool{}, starvedSince: map[uint32]time.Time{}, revisionStatus: map[uint32]*SharedRevisionStatus{}, unconfirmed: map[uint32]bool{},
	}
}

// sharedObjectState is the part of se_object the stager reads.
type sharedObjectState struct {
	Generation   uint64
	Attempt      uint64 // the stage attempt BEGIN set: a LOADING object's abort needs it
	Phase, Pins  uint32
	Length, Rule uint32
}

func decodeSharedObject(raw []byte) (sharedObjectState, error) {
	if len(raw) != sharedProductObjectBytes {
		return sharedObjectState{}, fmt.Errorf("object is %d bytes, want %d", len(raw), sharedProductObjectBytes)
	}
	// se_shared_object: lock (4) + pad (4), then se_object.
	return sharedObjectState{
		Generation: binary.LittleEndian.Uint64(raw[8:]),
		Attempt:    binary.LittleEndian.Uint64(raw[16:]),
		Phase:      binary.LittleEndian.Uint32(raw[48:]),
		Length:     binary.LittleEndian.Uint32(raw[52:]),
		Pins:       binary.LittleEndian.Uint32(raw[60:]),
		Rule:       binary.LittleEndian.Uint32(raw[68:]),
	}, nil
}

// sharedObjectCapacity mirrors se_object_capacity / se_object_range: object
// indexes are laid out by class (256, 1024, 4096, 16384 cells).
func sharedObjectCapacity(p SharedProfile, object uint32) (uint32, bool) {
	sizes := [4]uint32{256, 1024, 4096, 16384}
	index := uint64(object)
	for class, count := range p.PolicySlots {
		if index < count {
			return sizes[class], true
		}
		index -= count
	}
	return 0, false
}

func sharedProductStageBody(op, object, index, count, class uint32, generation, attempt uint64, cell *fullpolicy.Blob) []byte {
	b := make([]byte, sharedProductStageRequestBytes-sharedProductHeaderBytes)
	binary.LittleEndian.PutUint64(b[0:], generation)
	binary.LittleEndian.PutUint64(b[8:], attempt)
	binary.LittleEndian.PutUint32(b[16:], op)
	binary.LittleEndian.PutUint32(b[20:], object)
	binary.LittleEndian.PutUint32(b[24:], index)
	binary.LittleEndian.PutUint32(b[28:], count)
	binary.LittleEndian.PutUint32(b[32:], class)
	if cell != nil {
		copy(b[40:], cell[:])
	}
	return b
}

// sharedPublishFields is the body of opaque_real_route_publish.
type sharedPublishFields struct {
	cgroup, scope, generationExpected, objectGeneration uint64
	init                                                SharedInitIdentity
	initRole                                            uint64
	slot, class, object, bank                           uint32
	policy                                              sharedCompiledPolicy
	container                                           string
	// imageHandle/imageDev: the binding's sealed image set and its root
	// overlay's kernel dev_t (G020); both zero without one.
	imageHandle uint64
	imageDev    uint32
	// execMap: se_snapshot_metadata.exec_map_flags (sharedExecMapFlags).
	execMap uint32
	// flags: OPAQUE_REAL_PUBLISH_F_* (a class change); token: the K3 taint
	// sequence of the census an Audit -> Strict class change was decided on.
	flags uint32
	token uint64
}

func sharedProductPublishBody(f sharedPublishFields) ([]byte, error) {
	if len(f.container) == 0 || len(f.container) > 255 {
		return nil, fmt.Errorf("container name length %d", len(f.container))
	}
	b := make([]byte, sharedProductPublishRequestBytes-sharedProductHeaderBytes)
	le := binary.LittleEndian
	for i, v := range []uint64{f.cgroup, f.scope, f.generationExpected, f.objectGeneration, f.init.StartTicks, f.init.MountNS, f.initRole} {
		le.PutUint64(b[8*i:], v)
	}
	for i, v := range []uint32{f.slot, f.class, f.object, f.init.TGID, f.bank} {
		le.PutUint32(b[56+4*i:], v)
	}
	if f.flags&^sharedProductPublishFlagClassChange != 0 || (f.token != 0 && f.flags == 0) {
		return nil, fmt.Errorf("publish flags %#x with taint token %d", f.flags, f.token)
	}
	le.PutUint32(b[sharedPublishFlagsOffset:], f.flags)
	le.PutUint64(b[sharedPublishTokenOffset:], f.token)
	if (f.imageHandle == 0) != (f.imageDev == 0) || f.imageDev>>sharedKernelMinorBits != 0 {
		return nil, fmt.Errorf("image handle %d with overlay dev %#x", f.imageHandle, f.imageDev)
	}
	if f.execMap&^sharedExecMapFlagsKnown != 0 || (f.execMap&sharedExecMapFlagJudge != 0 && f.imageHandle == 0) ||
		(f.execMap != 0 && f.execMap&sharedExecMapFlagJudge == 0) {
		return nil, fmt.Errorf("executable-mapping flags %#x with image handle %d", f.execMap, f.imageHandle)
	}
	// struct se_snapshot_metadata: root_epochs[8], policy_uids[8],
	// image_handle, role_writers, required_known, container_length,
	// container[256], image_dev, exec_map_flags, exec_map_reserved. One
	// policy (count 1).
	m := b[80 : 80+sharedSnapshotMetadataBytes]
	le.PutUint64(m[0:], f.policy.RootEpoch)
	le.PutUint64(m[64:], f.policy.UID)
	le.PutUint64(m[128:], f.imageHandle)
	le.PutUint32(m[144:], uint32(len(f.container)))
	copy(m[148:], f.container)
	le.PutUint32(m[404:], f.imageDev)
	le.PutUint32(m[sharedExecMapMetadataOffset:], f.execMap)
	return b, nil
}

func (c *productCommander) object(index uint32) (sharedObjectState, error) {
	raw, err := c.objects.LookupBytes(index)
	if err != nil {
		return sharedObjectState{}, err
	}
	return decodeSharedObject(raw)
}

// stage writes the compiled policy into the smallest FREE object whose class
// fits it and returns the object and its new generation. A failure aborts
// the object. A staged object stays in flight (c.staging) until the caller
// settles it after recording the publication's outcome.
func (c *productCommander) stage(ctx context.Context, policy sharedCompiledPolicy) (uint32, uint64, error) {
	// Held during another stage's bounded cleanup too: wait only while ctx
	// lasts.
	if err := c.stageLock.lock(ctx); err != nil {
		return 0, 0, fmt.Errorf("stage: waiting for another stage: %w", err)
	}
	defer c.stageLock.unlock()
	c.retryOrphans(ctx)
	c.retryStale(ctx)
	admission, err := c.profile.Validate()
	if err != nil {
		return 0, 0, err
	}
	cells := uint32(len(policy.Entries))
	c.mu.Lock()
	releases := c.releases
	c.mu.Unlock()
	chosen, best := uint32(0), uint32(0)
	for index := uint32(0); index < uint32(admission.PolicyObjects); index++ {
		capacity, _ := sharedObjectCapacity(c.profile, index)
		c.mu.Lock()
		used := c.used[index]
		c.mu.Unlock()
		if used || capacity < cells || (best != 0 && capacity >= best) {
			continue
		}
		state, err := c.object(index)
		if err != nil {
			return 0, 0, err
		}
		if state.Phase == sharedObjectFree && state.Pins == 0 {
			chosen, best = index, capacity
		}
	}
	if best == 0 {
		// A held object a revision or recycle retired (stale) or a failed
		// publication left (orphan) is freed once its pins drain, and an
		// in-flight publication frees one once its outcome is recorded:
		// retry later (the publisher's retryable refusal). Only when every
		// fitting object is held by a live route is the refusal terminal.
		if c.drainPending(cells, releases) {
			return 0, 0, fmt.Errorf("stage: %w: no free policy object for %d cells until a retired object's pins drain", ErrSharedRetryableRefusal, cells)
		}
		return 0, 0, fmt.Errorf("no free policy object for %d cells", cells)
	}
	state, err := c.object(chosen)
	if err != nil {
		return 0, 0, err
	}
	attempt, err := c.random()
	if err != nil {
		return 0, 0, err
	}
	generation := state.Generation + 1
	run := func(body []byte) error {
		code, err := c.control.run(ctx, "opaque_real_policy_stage", body)
		return sharedProductCodeError("stage", code, err)
	}
	if code, err := c.control.run(ctx, "opaque_real_policy_stage", sharedProductStageBody(sharedStageBegin, chosen, 0, cells, 0, state.Generation, attempt, nil)); err != nil || code != sharedProductOK {
		beginErr := sharedProductCodeError("stage", code, err)
		if err != nil {
			// The kernel may have run BEGIN (a joined call whose ctx
			// ended): hold the object and release it, which aborts it if
			// LOADING and frees it if still FREE; a failure orphans it.
			c.mu.Lock()
			c.used[chosen] = true
			c.mu.Unlock()
			beginErr = joinIfErr(beginErr, c.discard(context.WithoutCancel(ctx), chosen))
		}
		return 0, 0, beginErr
	}
	c.mu.Lock()
	c.used[chosen] = true // held from BEGIN: a failed stage releases it below
	c.mu.Unlock()
	stageErr := func() error {
		for i := range policy.Entries {
			if err := run(sharedProductStageBody(sharedStageWrite, chosen, uint32(i), 0, 0, generation, attempt, &policy.Entries[i])); err != nil {
				return err
			}
		}
		return run(sharedProductStageBody(sharedStageFinalize, chosen, 0, policy.Rules, policy.Class, generation, attempt, nil))
	}()
	if stageErr != nil {
		// Not ctx: a stage that failed because ctx ended must still free its
		// object. discard goes by the object's phase (a FINALIZE that ran
		// left it READY) and orphans it on a failure, which the error names.
		return 0, 0, fmt.Errorf("stage object %d: %w", chosen, joinIfErr(stageErr, c.discard(context.WithoutCancel(ctx), chosen)))
	}
	c.mu.Lock()
	c.staging[chosen] = true
	c.mu.Unlock()
	return chosen, generation, nil
}

// settle ends a staged object's flight once its publication's outcome is
// recorded (published, stale, released or orphaned).
func (c *productCommander) settle(object uint32) {
	c.mu.Lock()
	delete(c.staging, object)
	c.mu.Unlock()
}

// drainPending: an object may be freed without this node publishing
// anything new: a publication or revision is in flight, a release is in
// progress or completed after the scan (releases moved past since), or a
// held object that fits cells is stale (retired by a revision or recycle)
// or orphaned (a failed publication's) and still awaiting release, i.e. it
// is freed once its pins drain, or is an undecidable revision's (pending)
// on a withdrawn slot.
func (c *productCommander) drainPending(cells uint32, since uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.staging) != 0 || c.releasing != 0 || c.releases != since {
		return true
	}
	fits := func(object uint32) bool {
		capacity, ok := sharedObjectCapacity(c.profile, object)
		return ok && capacity >= cells && c.used[object]
	}
	for _, object := range c.orphans {
		if fits(object) {
			return true
		}
	}
	for _, slot := range c.slots {
		for _, object := range slot.stale {
			if fits(object) {
				return true
			}
		}
		// An undecidable revision's object may be the live route's of a
		// latched binding: only the recycle of a withdrawn slot frees it.
		if slot.pending != nil && slot.withdrawn && fits(slot.pending.object) {
			return true
		}
	}
	return false
}

// joinIfErr adds a failed cleanup to err as text only: err alone decides
// what errors.Is finds, so a cleanup's refusal never makes a terminal err
// retryable. Without an err (the command's code is the result) it returns
// nil: the cleanup's fault is reported by health.
func joinIfErr(err, cleanup error) error {
	if err == nil || cleanup == nil {
		return err
	}
	return fmt.Errorf("%w (cleanup: %s)", err, cleanup.Error())
}

// discard releases the object of a failed publication; one whose release
// fails is kept as an orphan (still held, counted in PolicyObjectsOrphaned)
// and retried by the next stage; the failure is returned.
// Every call is bounded by sharedTeardownTimeout. An object the calling
// operation staged itself is discarded with its WithoutCancel context (its
// own may have ended), any other one with the caller's.
func (c *productCommander) discard(ctx context.Context, object uint32) error {
	ctx, cancel := context.WithTimeout(ctx, sharedTeardownTimeout)
	defer cancel()
	err := c.release(ctx, object)
	if err != nil {
		c.mu.Lock()
		c.orphans = append(c.orphans, object)
		c.mu.Unlock()
		return fmt.Errorf("object %d stays held until a later stage releases it: %w", object, err)
	}
	return nil
}

// orphaned is the number of orphaned objects (sharedOrphanReporter).
func (c *productCommander) orphaned() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.orphans)
}

// retryOrphans retries the release of every orphaned object (stageLock held).
func (c *productCommander) retryOrphans(ctx context.Context) {
	c.mu.Lock()
	orphans := c.orphans
	c.orphans = nil
	c.mu.Unlock()
	for _, object := range orphans {
		c.discard(ctx, object)
	}
}

// retryStale retries the release of every published slot's retired objects
// (stageLock held), so a retryable stage refusal makes progress once their
// pins drain, without waiting for that slot's next revision.
func (c *productCommander) retryStale(ctx context.Context) {
	c.mu.Lock()
	records := make(map[uint32]*productSlot, len(c.slots))
	for slot, record := range c.slots {
		if len(record.stale) != 0 {
			records[slot] = record
		}
	}
	c.mu.Unlock()
	for slot, record := range records {
		c.releaseStale(ctx, slot, record)
	}
}

// release retires and reclaims an object no record pins any more; an object
// still pinned stays held and is retried by the slot's next recycle. A
// LOADING object (an abort that failed) is aborted first.
func (c *productCommander) release(ctx context.Context, object uint32) error {
	state, err := c.object(object)
	if err != nil {
		return err
	}
	op := func(name string, op uint32, attempt uint64) error {
		code, err := c.control.run(ctx, "opaque_real_policy_stage", sharedProductStageBody(op, object, 0, 0, 0, state.Generation, attempt, nil))
		return sharedProductCodeError(name, code, err)
	}
	switch state.Phase {
	case sharedObjectFree:
	case sharedObjectLoading:
		// RECLAIM refuses a LOADING object: ABORT frees it, with the
		// generation and attempt its BEGIN set.
		err = op("abort", sharedStageAbort, state.Attempt)
	case sharedObjectReady:
		if err = op("retire", sharedStageRetire, 0); err == nil {
			err = op("reclaim", sharedStageReclaim, 0)
		}
	default: // RETIRING
		err = op("reclaim", sharedStageReclaim, 0)
	}
	if err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.used, object)
	c.releases++
	c.mu.Unlock()
	return nil
}

func (c *productCommander) compiled(policy SharedBindingPolicy) (sharedCompiledPolicy, error) {
	if policy.program == nil {
		return sharedCompiledPolicy{}, fmt.Errorf("product publication requires a compiled policy (Source)")
	}
	return sharedCompiledPolicyOf(policy.program, policy.object)
}

// armed refuses publication unless the product control is installed (the
// configuration gate armed the hooks): a route is never published over
// unarmed hooks (G019 chain14).
func (c *productCommander) armed() error {
	if c.control == nil || !c.control.installed {
		return fmt.Errorf("product control not installed (hooks unarmed): %w", ErrSharedNativeUnavailable)
	}
	return nil
}

func (c *productCommander) publishFirst(ctx context.Context, slot uint32, cgroup uint64, policy SharedBindingPolicy, init SharedInitIdentity) (uint32, error) {
	unlock, err := c.lockSlot(ctx, slot)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if err := c.armed(); err != nil {
		return 0, err
	}
	compiled, err := c.compiled(policy)
	if err != nil {
		return 0, err
	}
	if compiled.RootRole == 0 {
		return 0, fmt.Errorf("compiled policy has no root role")
	}
	if uint64(slot) >= c.profile.AcceptedUIDs {
		return 0, fmt.Errorf("slot %d has no epoch bank (accepted UIDs %d)", slot, c.profile.AcceptedUIDs)
	}
	scope, err := c.random()
	if err != nil {
		return 0, err
	}
	// G020: the binding's image set, built before the route opens (its
	// PREPARE references it). Required by a FromImage policy; otherwise
	// best effort (a binding without one publishes handle 0).
	imageHandle, imageDev, err := c.image.build(ctx, slot, scope, init)
	if err != nil {
		if sharedPolicyUsesImage(policy.Source) {
			return 0, fmt.Errorf("publish slot %d (FromImage policy): %w", slot, err)
		}
		imageHandle, imageDev = 0, 0
	}
	// Only the set this call built: build already cleaned up after its own
	// failure, and a set it could not clean stays faulted for the retry.
	teardown := func() error {
		if imageHandle == 0 {
			return nil
		}
		return c.image.teardown(ctx, slot)
	}
	execMap, err := sharedExecMapFlags(policy.ExecMap, policy.Source, imageHandle)
	if err != nil {
		return 0, joinIfErr(fmt.Errorf("publish slot %d: %w", slot, err), teardown())
	}
	object, generation, err := c.stage(ctx, compiled)
	if err != nil {
		return 0, joinIfErr(err, teardown())
	}
	defer c.settle(object)
	// M4: one policy per binding, so the slot's epoch-bank cell is its own
	// (bank = slot; AcceptedUIDs >= Bindings is checked above).
	body, err := sharedProductPublishBody(sharedPublishFields{
		cgroup: cgroup, scope: scope, objectGeneration: generation, init: init, initRole: compiled.RootRole,
		slot: slot, class: compiled.Class, object: object, bank: slot, policy: compiled, container: policy.Container,
		imageHandle: imageHandle, imageDev: imageDev, execMap: execMap,
	})
	if err != nil {
		c.discard(context.WithoutCancel(ctx), object)
		return 0, joinIfErr(err, teardown())
	}
	code, err := c.control.runAnswered(ctx, "opaque_real_route_publish", body)
	record := func() {
		c.mu.Lock()
		c.slots[slot] = &productSlot{scope: scope, uid: compiled.UID, rootRole: compiled.RootRole, object: object}
		c.clearSlotReportsLocked(slot) // a new route on the slot: no earlier report is its
		c.mu.Unlock()
	}
	switch {
	case err == nil && code == sharedProductOK:
		record()
		// A first publication: a new route (new scope) on the slot.
		c.classRefusals.set(slot, scope, nil)
		return code, nil
	case err == nil && code != sharedProductInvariant:
		// Refused: BPF undid everything it did, the image reference
		// included (the set is RETIRING or was never referenced): free it.
		c.discard(context.WithoutCancel(ctx), object)
		// The code is the result: a failed teardown is the set's fault
		// (health), never the publication's error.
		_ = teardown()
		return code, nil
	case errors.Is(err, errSharedCommandNotRun):
		// The kernel never saw the publish: nothing to read back.
		c.discard(context.WithoutCancel(ctx), object)
		return code, joinIfErr(err, teardown())
	}
	// Outcome unknown (lost reply, or an undo that failed): the route read
	// back decides (review M2). Only this node's own scope and cgroup on a
	// non-FREE route after a lost reply count as committed; the scope is
	// the one this commander generated, never taken from the kernel.
	route, readErr := c.productRoute(slot)
	switch {
	case readErr == nil && route.State.Phase == 0:
		c.discard(context.WithoutCancel(ctx), object)
		return code, joinIfErr(err, teardown())
	case readErr == nil && err != nil && route.State.Scope == scope && route.State.Cgroup == cgroup:
		// Committed, then the reply was lost: record it (scope, object,
		// identity; the epoch is the compiled one this request carried),
		// so revision, adoption and withdraw work as after a confirmed one.
		record()
		return sharedProductOK, nil
	}
	cause := errors.Join(err, readErr)
	if cause == nil {
		cause = fmt.Errorf("invariant code %d", int32(code))
	}
	return code, &ErrSharedPublishUnknown{
		Slot: slot, Cgroup: cgroup, Scope: scope, To: compiled.Class,
		Err: fmt.Errorf("publish slot %d (route read back %+v): %w: %w", slot, route.State, cause, errSharedPublishUnknown),
	}
}

func (c *productCommander) revise(ctx context.Context, slot uint32, cgroup uint64, policy SharedBindingPolicy) (uint32, error) {
	unlock, err := c.lockSlot(ctx, slot)
	if err != nil {
		return 0, c.endedRevisionError(ctx, slot, cgroup, 0, err)
	}
	defer unlock()
	if err := c.armed(); err != nil {
		return 0, err
	}
	compiled, err := c.compiled(policy)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	record := c.slots[slot]
	c.mu.Unlock()
	if record == nil {
		return 0, fmt.Errorf("slot %d has no product route", slot)
	}
	// G019 limit (lead decision, fail-closed): a revision keeps the policy
	// UID and its root role; either change is terminal.
	if compiled.UID != record.uid || compiled.RootRole != record.rootRole {
		return 0, fmt.Errorf("revision changes the policy UID or root role: %w", ErrSharedNativeUnavailable)
	}
	c.mu.Lock()
	record.verified = nil
	c.mu.Unlock()
	if err := c.resolvePending(ctx, slot, cgroup, record); err != nil {
		return 0, err
	}
	route, err := c.productRoute(slot)
	if err != nil {
		return 0, err
	}
	// Live class change: only when the caller asked for it (compileLocked
	// also requires the capability) and the object carries it. Otherwise a
	// class-changing revision goes out without the flag and the kernel
	// refuses it as before (ErrSharedClassChange).
	var flags uint32
	var token uint64
	var census SharedClassChangeCensus
	classChange := c.classChange && policy.AllowClassChange && route.State.Class != compiled.Class &&
		(route.State.Class == sharedClassAudit || route.State.Class == sharedClassStrict)
	if classChange {
		flags = sharedProductPublishFlagClassChange
		if compiled.Class == sharedClassStrict {
			// Audit -> Strict: a census before anything is staged, a cheap
			// pre-check (a tainted route stages nothing). The commit's token
			// comes from the census right before the first publish.
			if census, err = c.census(ctx, slot, cgroup); err != nil {
				return 0, sharedCensusRevisionError(slot, err)
			}
			if !census.Eligible() {
				refusal := &SharedClassChangeTaintedError{Slot: slot, Census: census}
				c.classRefusals.set(slot, record.scope, refusal)
				return 0, refusal
			}
			token = census.TaintSequence
		}
	}
	// G020: a revision keeps the binding's image set (no refresh: the
	// container's rootfs is immutable for its lifetime); both records
	// reference it during the grace period. The mapping gate's flags are
	// checked against it before anything is staged.
	imageHandle, imageDev := c.image.sealed(slot, record.scope)
	execMap, err := sharedExecMapFlags(policy.ExecMap, policy.Source, imageHandle)
	if err != nil {
		return 0, fmt.Errorf("revise slot %d: %w", slot, err)
	}
	object, generation, err := c.stage(ctx, compiled)
	if err != nil {
		// G019 gap 3: no free object while every spare one is held by a
		// RETIRING record; past the drain timeout the slot is Degraded
		// (RevisionObjectStarved). The refusal stays retryable.
		if errors.Is(err, ErrSharedRetryableRefusal) {
			c.starved(slot)
		}
		return 0, c.endedRevisionError(ctx, slot, cgroup, route.State.Generation, err)
	}
	c.clearRevision(slot, false)
	defer c.settle(object)
	if imageHandle == 0 && sharedPolicyUsesImage(policy.Source) {
		// Not committed: no publish yet (FromImage without a sealed image).
		c.discard(context.WithoutCancel(ctx), object)
		return 0, fmt.Errorf("revise slot %d (FromImage policy): %w: the binding has no sealed image set", slot, ErrSharedImageIndexUnavailable)
	}
	fields := sharedPublishFields{
		cgroup: cgroup, scope: record.scope, generationExpected: route.State.Generation, objectGeneration: generation,
		initRole: compiled.RootRole, slot: slot, class: compiled.Class, object: object, bank: slot, policy: compiled, container: policy.Container,
		imageHandle: imageHandle, imageDev: imageDev, execMap: execMap, flags: flags, token: token,
	}
	strictward := classChange && compiled.Class == sharedClassStrict
	var body []byte
	if !strictward {
		// Audit -> Strict encodes in recensus, with the deciding token.
		if body, err = sharedProductPublishBody(fields); err != nil {
			// Not committed: no publish yet (body encoding).
			c.discard(context.WithoutCancel(ctx), object)
			return 0, err
		}
	}
	// Audit -> Strict: a census token is good for one commit attempt.
	// After a busy wait the route is counted again and the request
	// carries the new token: a task that moved into the cgroup while the
	// route drained moves no taint sequence (it is unreadable or
	// untracked), so the old token would not catch it.
	recensus := func() (uint32, error) {
		if census, err = c.census(ctx, slot, cgroup); err != nil {
			// Not committed: census only: before the first publish, or after a publish that returned RETRY/BUSY with no error.
			c.discard(context.WithoutCancel(ctx), object)
			return 0, sharedCensusRevisionError(slot, err)
		}
		if !census.Eligible() {
			// Not committed: census only: before the first publish, or after a publish that returned RETRY/BUSY with no error.
			c.discard(context.WithoutCancel(ctx), object)
			refusal := &SharedClassChangeTaintedError{Slot: slot, Census: census}
			c.classRefusals.set(slot, record.scope, refusal)
			return 0, refusal
		}
		fields.token = census.TaintSequence
		if body, err = sharedProductPublishBody(fields); err != nil {
			// Not committed: census only: before the first publish, or after a publish that returned RETRY/BUSY with no error.
			c.discard(context.WithoutCancel(ctx), object)
			return 0, err
		}
		return 0, nil
	}
	if strictward {
		// The census that decides: after staging and encoding, right
		// before the first publish, so only that one command separates
		// it from the commit.
		if code, rerr := recensus(); rerr != nil {
			return code, rerr
		}
	}
	// G019 gap 3: a retryable refusal while the slot's candidate record is
	// still RETIRING with holders waits for them (dropping the record as
	// soon as they are gone), bounded by the drain timeout; on timeout the
	// staged object is discarded and the slot reported Degraded.
	deadline := c.clock().Add(c.drainTimeout())
	backoff := sharedDrainBackoffMin
	for {
		code, err := c.control.runAnswered(ctx, "opaque_real_route_publish", body)
		if err == nil && code == sharedProductOK {
			break
		}
		if err == nil && code == sharedProductTainted && strictward {
			// The commit's K3 check: the taint sequence moved after the
			// census, or the cell is stale. Nothing was committed.
			// Not committed: TAINTED with no error: a refusal, BPF undid it.
			c.discard(context.WithoutCancel(ctx), object)
			refusal := &SharedClassChangeTaintedError{Slot: slot, Census: census, Kernel: true}
			c.classRefusals.set(slot, record.scope, refusal)
			return code, refusal
		}
		// A class change's holders are BUSY (11); every other refusal,
		// a generation mismatch or a route not ACTIVE included, is RETRY
		// and comes back at once, as without a class change.
		busy := classChange && code == sharedProductBusy
		if err == nil && (code == sharedProductRetry || busy) {
			if _, _, _, held, rerr := c.retiring(slot); rerr == nil && held {
				drained, derr := c.drainForRevision(ctx, slot, deadline)
				if derr == nil && drained && c.clock().Before(deadline) {
					if strictward {
						if code, rerr := recensus(); rerr != nil {
							return code, rerr
						}
					}
					continue
				}
				// Not committed: after RETRY/BUSY with no error; drop_retired never commits a route.
				c.discard(context.WithoutCancel(ctx), object)
				if derr != nil {
					return code, c.endedRevisionError(ctx, slot, cgroup, route.State.Generation, derr)
				}
				if drained {
					c.reportRevision(SharedRevisionStatus{Reason: RevisionDrainTimeout, Slot: slot})
				}
				if classChange {
					c.classRefusals.set(slot, record.scope, ErrSharedRevisionDraining)
				}
				return code, ErrSharedRevisionDraining
			}
			if busy {
				// K1 drain-then-flip: the route still has holders (an
				// exec or fork in flight). Retried with the drain backoff
				// up to the drain timeout; then refused retryably, with
				// the last-good route kept.
				if c.clock().Before(deadline) {
					if werr := c.wait(ctx, backoff); werr != nil {
						// Not committed: after BUSY with no error; wait only sleeps.
						c.discard(context.WithoutCancel(ctx), object)
						return code, c.endedRevisionError(ctx, slot, cgroup, route.State.Generation, werr)
					}
					backoff = min(2*backoff, sharedDrainBackoffMax)
					if strictward {
						if code, rerr := recensus(); rerr != nil {
							return code, rerr
						}
					}
					continue
				}
				// Not committed: after BUSY with no error, past the drain deadline.
				c.discard(context.WithoutCancel(ctx), object)
				refusal := fmt.Errorf("class change of route slot %d: the route did not drain within %s: %w", slot, c.drainTimeout(), ErrSharedRevisionDraining)
				c.classRefusals.set(slot, record.scope, refusal)
				return code, refusal
			}
		}
		if err == nil && code != sharedProductInvariant {
			// Not committed: a refusal code with no error, never INVARIANT: BPF undid it.
			c.discard(context.WithoutCancel(ctx), object)
			return code, err
		}
		if errors.Is(err, errSharedCommandNotRun) {
			// Not committed: the kernel never saw the command.
			c.discard(context.WithoutCancel(ctx), object)
			return code, fmt.Errorf("revise slot %d: %w: %w", slot, err, ErrSharedRevisionNotCommitted)
		}
		// Outcome unknown (lost reply, a command that did not run, failed
		// undo): the route read back decides, as for a first publication.
		// A reply the program returned stands even after ctx ended.
		pending := &productPending{object: object, generation: generation, expected: fields.generationExpected, from: route.State.Class, to: compiled.Class}
		outcome, verified, readErr := c.revisionOutcome(slot, cgroup, record.scope, pending)
		cause := err
		if cause == nil {
			cause = fmt.Errorf("invariant code %d", int32(code))
		}
		switch outcome {
		case revisionCommitted:
			c.mu.Lock()
			record.verified = &verified
			c.mu.Unlock()
		case revisionNotCommitted:
			c.discard(context.WithoutCancel(ctx), object)
			return code, fmt.Errorf("revise slot %d: %w: %w", slot, cause, ErrSharedRevisionNotCommitted)
		default:
			// The object may be live: keep it held until a later
			// revise, withdraw or recycle resolves it.
			c.mu.Lock()
			record.pending = pending
			c.unconfirmed[slot] = true
			c.mu.Unlock()
			return code, &ErrSharedPublishUnknown{
				Slot: slot, Cgroup: cgroup, Scope: record.scope, From: pending.from, To: pending.to,
				Err: fmt.Errorf("revise slot %d: %w: %w", slot, errors.Join(cause, readErr), errSharedPublishUnknown),
			}
		}
		break
	}
	c.commitRevision(ctx, slot, record, object)
	return sharedProductOK, nil
}

// commitRevision records a committed revision: object becomes the record's
// ACTIVE object, the previous one stale.
func (c *productCommander) commitRevision(ctx context.Context, slot uint32, record *productSlot, object uint32) {
	// Any committed revision clears the route's class-change refusal: the
	// route now carries the desired state, so no switch is pending (a
	// drained-out Strict -> Audit followed by a return to Strict commits a
	// same-class revision and must not leave ExecModeSwitchDraining).
	c.classRefusals.set(slot, record.scope, nil)
	c.clearRevision(slot, true)
	c.mu.Lock()
	previous := record.object
	record.object = object
	record.stale = append(record.stale, previous)
	record.pending = nil // a resolved pending revision is this one
	c.mu.Unlock()
	c.releaseStale(ctx, slot, record)
}

// Outcomes of a revision's route read-back.
const (
	revisionUnknown = iota
	revisionCommitted
	revisionNotCommitted
)

// sharedSnapshotTicketsOffset is the offset of se_snapshot.tickets[0];
// se_pin_ticket holds object_generation at 16 and object_slot at 28.
const sharedSnapshotTicketsOffset = 56

// revisionOutcome reads the route back after a revision whose outcome is
// unknown (the command was joined, so nothing is still in flight). The
// route's generation tells: the kernel commits a revision only while the
// binding's generation equals the request's generation_expected and sets
// it to exactly expected+1, the account lock serializes the slot's
// revisions, and the route's scope is the one this commander minted, so
// no other request can have produced expected+1. That is why, without the
// bindings map (unit fixtures; live wiring always sets it), the generation
// alone decides. With it, the ACTIVE record's ticket must also name the
// staged object (object and generation), else the outcome is unknown.
func (c *productCommander) revisionOutcome(slot uint32, cgroup, scope uint64, p *productPending) (int, SharedRouteState, error) {
	// A map read can fail once; a route that matches neither case reads
	// the same again. Bounded, no wait: the caller may hold the account lock.
	var outcome int
	var route SharedRouteState
	var err error
	for range sharedReadBackAttempts {
		if outcome, route, err = c.readOutcome(slot, cgroup, scope, p); outcome != revisionUnknown {
			break
		}
	}
	return outcome, route, err
}

// sharedReadBackAttempts bounds a revision's route read-back.
const sharedReadBackAttempts = 3

func (c *productCommander) readOutcome(slot uint32, cgroup, scope uint64, p *productPending) (int, SharedRouteState, error) {
	route, err := c.productRoute(slot)
	if err != nil {
		return revisionUnknown, SharedRouteState{}, err
	}
	s := route.State
	if s.Phase != sharedRouteActive || s.Scope != scope || s.Cgroup != cgroup {
		return revisionUnknown, s, fmt.Errorf("route read back %+v", s)
	}
	switch s.Generation {
	case p.expected:
		return revisionNotCommitted, s, nil
	case p.expected + 1:
		if c.bindings == nil {
			return revisionCommitted, s, nil
		}
		raw, err := c.bindings.LookupBytes(slot)
		if err != nil {
			return revisionUnknown, s, err
		}
		o := sharedBindingRecordsOffset + int(s.Record&1)*sharedSnapshotBytes + sharedSnapshotTicketsOffset
		if len(raw) < o+32 {
			return revisionUnknown, s, fmt.Errorf("binding record is %d bytes", len(raw))
		}
		if binary.LittleEndian.Uint64(raw[o+16:]) == p.generation && binary.LittleEndian.Uint32(raw[o+28:]) == p.object {
			return revisionCommitted, s, nil
		}
	}
	return revisionUnknown, s, fmt.Errorf("route read back %+v", s)
}

// verifiedRoute takes the route a read-back verified for the slot's last
// revision, if any.
func (c *productCommander) verifiedRoute(slot uint32) (SharedRouteState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	record := c.slots[slot]
	if record == nil || record.verified == nil {
		return SharedRouteState{}, false
	}
	route := *record.verified
	record.verified = nil
	return route, true
}

// resolvePending decides a revision left unknown: committed records it,
// not committed releases its object; still undecidable keeps it and
// returns the unknown outcome again.
func (c *productCommander) resolvePending(ctx context.Context, slot uint32, cgroup uint64, record *productSlot) error {
	c.mu.Lock()
	p := record.pending
	c.mu.Unlock()
	if p == nil {
		return nil
	}
	outcome, _, err := c.revisionOutcome(slot, cgroup, record.scope, p)
	switch outcome {
	case revisionUnknown:
		return &ErrSharedPublishUnknown{
			Slot: slot, Cgroup: cgroup, Scope: record.scope, From: p.from, To: p.to,
			Err: fmt.Errorf("slot %d: earlier revision: %w: %w", slot, err, errSharedPublishUnknown),
		}
	case revisionCommitted:
		// commitRevision clears pending as it makes the object the
		// record's, so a concurrent stage always sees the slot's
		// objects (drainPending).
		c.commitRevision(ctx, slot, record, p.object)
	default:
		// From pending to releasing in one step, so a concurrent stage
		// always sees the object as freeable (drainPending).
		c.mu.Lock()
		record.pending = nil
		c.releasing++
		c.mu.Unlock()
		// An earlier revision's object: the caller's context bounds it (a
		// failure leaves an orphan, retried by the next stage).
		c.discard(ctx, p.object)
		c.mu.Lock()
		c.releasing--
		c.mu.Unlock()
	}
	return nil
}

// clearUnconfirmedLocked ends the slot's PublishUnconfirmed revision report
// (c.mu held). Resolving the pending object does not end it, nor does a
// later committed revision or any other revision report: the caller
// latched the binding on the route before the revision, so only a route
// that no longer enforces (withdrawn, recycled) does.
func (c *productCommander) clearUnconfirmedLocked(slot uint32) {
	delete(c.unconfirmed, slot)
}

// clearSlotReportsLocked ends every revision report of the slot's route and
// its starvation window (c.mu held), for a route that is gone (recycle) or
// replaced (a first publication): they describe revisions of the earlier
// route only.
func (c *productCommander) clearSlotReportsLocked(slot uint32) {
	c.clearUnconfirmedLocked(slot)
	delete(c.revisionStatus, slot)
	delete(c.starvedSince, slot)
}

// releaseStale releases the objects of retired records that are no longer
// pinned; the rest stay held for a later attempt: on the record while it is
// still the slot's, as orphans once a recycle detached it (review M2: a
// failure appended to a detached record would leak the object's c.used).
func (c *productCommander) releaseStale(ctx context.Context, slot uint32, record *productSlot) {
	// G019 gap 3: a stale object is pinned by the slot's RETIRING record
	// until that record is dropped (best effort here; holders keep it).
	_, _ = c.dropRetired(ctx, slot)
	c.mu.Lock()
	stale := c.takeStaleLocked(record)
	c.mu.Unlock()
	c.releaseTaken(ctx, slot, record, stale)
}

// takeStaleLocked takes the record's stale objects for release (c.mu
// held); they count as releasing until releaseTaken settles each.
func (c *productCommander) takeStaleLocked(record *productSlot) []uint32 {
	stale := record.stale
	record.stale = nil
	c.releasing += len(stale)
	return stale
}

func (c *productCommander) releaseTaken(ctx context.Context, slot uint32, record *productSlot, stale []uint32) {
	for _, object := range stale {
		released := c.release(ctx, object) == nil
		c.mu.Lock()
		switch {
		case released:
		case c.slots[slot] == record:
			record.stale = append(record.stale, object)
		default:
			c.orphans = append(c.orphans, object)
		}
		c.releasing--
		c.mu.Unlock()
	}
}

func (c *productCommander) adopt(ctx context.Context, command string, slot uint32, cgroup uint64, tid uint32) (uint32, error) {
	return c.control.run(ctx, command, sharedProductAdoptBody(cgroup, slot, tid))
}

// verify runs adopt_verify. A refusal whose only mismatches were tasks
// already exiting (exiting > 0, bad == exiting, within the TASK quota; the
// leader may be the exiting one) is a thread that exited mid-adoption
// (AdoptionThreadExited), not an identity mismatch.
func (c *productCommander) verify(ctx context.Context, slot uint32, cgroup uint64, _ SharedInitIdentity) (uint32, bool, error) {
	code, err := c.adopt(ctx, "opaque_real_adopt_verify", slot, cgroup, 0)
	if err != nil || code != sharedProductRefused {
		return code, false, err
	}
	state, err := c.slotState(slot)
	if err != nil {
		return code, false, nil // unreadable detail: an identity refusal
	}
	exited := state.Exiting > 0 && state.Bad == state.Exiting && uint64(state.Iterated) <= c.profile.PerBinding.Tasks
	return code, exited, nil
}

func (c *productCommander) adoptTask(ctx context.Context, slot uint32, cgroup uint64, tid uint32, _ SharedInitIdentity) (uint32, error) {
	return c.adopt(ctx, "opaque_real_adopt_task", slot, cgroup, tid)
}

// finish runs adopt_finish. Its refusal detail comes from this run's own
// counts only: the state's finishes sequence must advance by exactly one
// (finish reset and recounted iterated/bad/exiting); otherwise (an early
// refusal, or a concurrent run) the detail is empty, a generic
// AdoptionFinishRefused, never verify's leftover counts.
func (c *productCommander) finish(ctx context.Context, slot uint32, cgroup uint64) (uint32, sharedFinishDetail, error) {
	before, err := c.slotState(slot)
	if err != nil {
		return 0, sharedFinishDetail{}, err
	}
	code, err := c.adopt(ctx, "opaque_real_adopt_finish", slot, cgroup, 0)
	if err != nil || code != sharedProductRefused {
		return code, sharedFinishDetail{}, err
	}
	state, err := c.slotState(slot)
	if err != nil {
		return code, sharedFinishDetail{}, err
	}
	if state.Finishes != before.Finishes+1 {
		return code, sharedFinishDetail{}, nil
	}
	route, err := c.productRoute(slot)
	if err != nil {
		return code, sharedFinishDetail{}, err
	}
	return code, sharedFinishDetailOf(state, route), nil
}

func (c *productCommander) quarantine(ctx context.Context, slot uint32, cgroup uint64) (sharedQuarantineResult, error) {
	code, err := c.adopt(ctx, "opaque_real_adopt_quarantine", slot, cgroup, 0)
	if err != nil {
		return sharedQuarantineResult{}, err
	}
	switch code {
	case sharedProductOK, sharedProductRetry:
		state, err := c.slotState(slot)
		if err != nil {
			return sharedQuarantineResult{}, err
		}
		return sharedQuarantineResult{
			Complete: code == sharedProductOK && state.Missed == 0, Quarantined: state.Quarantined, Missed: state.Missed, Gone: state.Gone,
		}, nil
	}
	return sharedQuarantineResult{}, sharedProductCodeError("quarantine", code, nil)
}

func (c *productCommander) withdraw(ctx context.Context, slot uint32, cgroup uint64) (uint32, error) {
	c.mu.Lock()
	record := c.slots[slot]
	c.mu.Unlock()
	// The scope is only ever the one this commander published: never a
	// kernel read-back, which would let a withdraw match a route this node
	// did not publish.
	if record == nil {
		return 0, fmt.Errorf("withdraw slot %d: no product route published by this node", slot)
	}
	// An earlier revision's unknown outcome is decided first (while the
	// route is still ACTIVE); one still undecidable stays held, and the
	// slot's recycle releases it.
	_ = c.resolvePending(ctx, slot, cgroup, record)
	code, err := c.control.run(ctx, "opaque_real_route_withdraw", sharedProductWithdrawBody(cgroup, record.scope, slot))
	if err == nil && code == sharedProductOK {
		// The binding is withdrawn: no switch is pending on its route.
		c.classRefusals.set(slot, record.scope, nil)
		c.mu.Lock()
		record.withdrawn = true
		if record.pending == nil {
			c.clearUnconfirmedLocked(slot)
		}
		c.mu.Unlock()
	}
	return code, err
}

// recycle frees the slot's route. It waits for a publication or revision of
// the slot still in flight until ctx ends (lockSlot).
func (c *productCommander) recycle(ctx context.Context, slot uint32) (uint32, error) {
	unlock, err := c.lockSlot(ctx, slot)
	if err != nil {
		return 0, err
	}
	defer unlock()
	code, err := c.control.run(ctx, "opaque_real_route_recycle", sharedProductRecycleBody(slot))
	if err != nil || code != sharedProductOK {
		return code, err
	}
	// The binding is gone with its route: no switch is pending on the slot.
	c.classRefusals.set(slot, 0, nil)
	// Detach the record and take its objects for release in one step, so a
	// concurrent stage always sees them as releasing (drainPending).
	c.mu.Lock()
	record := c.slots[slot]
	delete(c.slots, slot)
	// The route is gone: none of its revision reports holds for the slot's
	// next binding (also when an earlier withdraw resolved it and lost its
	// reply, or when the pending revision stayed undecidable through it).
	c.clearSlotReportsLocked(slot)
	var stale []uint32
	if record != nil {
		record.stale = append(record.stale, record.object)
		if record.pending != nil {
			// Both records are FREE: the pending object is pinned by
			// none (release refuses one that still is).
			record.stale = append(record.stale, record.pending.object)
			record.pending = nil
		}
		stale = c.takeStaleLocked(record)
	}
	c.mu.Unlock()
	if record != nil {
		// The slot record is gone: objects still pinned become orphans
		// (still held), retried by the next stage.
		c.releaseTaken(ctx, slot, record, stale)
	}
	// G020: both records are FREE, so the image set is RETIRING: exact
	// deletes and reclaim, until ctx ends. A failure keeps it charged and
	// faulted (health: Degraded): the retry ticker or the slot's next first
	// publication discards it.
	_ = c.image.clean(ctx, slot)
	return code, nil
}

func (c *productCommander) productRoute(slot uint32) (sharedProductRoute, error) {
	raw, err := c.routes.LookupBytes(slot)
	if err != nil {
		return sharedProductRoute{}, err
	}
	return decodeSharedProductRoute(raw)
}

func (c *productCommander) route(slot uint32) (SharedRouteState, error) {
	r, err := c.productRoute(slot)
	if err != nil {
		return SharedRouteState{}, err
	}
	if r.State.Phase == 0 {
		return SharedRouteState{}, fmt.Errorf("route slot %d: %w", slot, ErrSharedRouteFree)
	}
	return r.State, nil
}

func (c *productCommander) adopting(slot uint32) (bool, uint32, error) {
	r, err := c.productRoute(slot)
	if err != nil {
		return false, 0, err
	}
	return r.Adopting != 0, r.State.Class, nil
}

// rootMismatches reads the slot's root mismatch count when its anchor
// record is the one of the binding scope (false: no anchor recorded for
// that scope, or no roots map).
func (c *productCommander) rootMismatches(slot uint32, scope uint64) (uint64, bool) {
	if c.roots == nil || scope == 0 {
		return 0, false
	}
	raw, err := c.roots.LookupBytes(slot)
	if err != nil {
		return 0, false
	}
	root, err := decodeSharedBindingRoot(raw)
	if err != nil || root.Scope != scope {
		return 0, false
	}
	return root.RootMismatches, true
}

func (c *productCommander) slotState(slot uint32) (sharedProductAdoptState, error) {
	raw, err := c.adoptState.LookupBytes(slot)
	if err != nil {
		return sharedProductAdoptState{}, err
	}
	return decodeSharedProductAdoptState(raw)
}
