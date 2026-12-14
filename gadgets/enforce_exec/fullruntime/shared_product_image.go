// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// G020 image index, command side (bpf/opaque_real_owner_product_image.h):
// the agent resolves a container's lower layers (sharedImageLayerResolver),
// builds a sealed key set for the binding's slot with the authenticated
// opaque_real_image_command, and publishes its handle and overlay dev_t in
// the snapshot metadata. The kernel references the set at PREPARE and
// releases it when the record is FREE again, so a reader's claim always
// holds a sealed set; the agent deletes and reclaims a set only after the
// last record released it (the descriptor is RETIRING).
const (
	sharedImageCommand     = "opaque_real_image_command"
	sharedImageKeysMap     = "se_image_keys"
	sharedImageBindingsMap = "se_image_bindings"
	sharedImageWitnessMap  = "se_image_witness"
	sharedImageScratchMap  = "se_image_scratch"

	sharedImageBegin   = 1
	sharedImageKeys    = 2
	sharedImageSeal    = 3
	sharedImageAbort   = 4
	sharedImageDelete  = 5
	sharedImageReclaim = 6
	sharedImageInspect = 7

	sharedImageKeysPerCommand = 16
	// sharedImageRetryInterval spaces health's retries of a faulted set's
	// discard (each bounded by sharedTeardownTimeout).
	sharedImageRetryInterval       = 30 * time.Second
	sharedProductImageRequestBytes = 320 // struct opaque_real_image_request
	sharedImageBindingBytes        = 216 // struct se_binding_images
	sharedImageWitnessBytes        = 104 // struct se_image_class_witness
	sharedImageScratchBytes        = 304 // struct real_owner_image_loop

	// sharedProductUncertain: a key operation's outcome is unknown; it
	// stays pending and charged until INSPECT reconciles it.
	sharedProductUncertain = 8
	// sharedProductImage (route_publish): the metadata's image handle was
	// not a sealed descriptor of the binding with that overlay dev_t; the
	// PREPARE was undone and PREPARE_REFUSED counted.
	sharedProductImage = 9
)

// Descriptor phases (SE_IMAGE_*, full/shared_image.h).
const (
	sharedImageFree     = 0
	sharedImageBuilding = 1
	sharedImageComplete = 2
	sharedImageRetiring = 3
)

// ErrSharedImageIndexUnavailable reports that the binding has no sealed image index
// (no containerd source or container ID, an unsupported or unattested
// rootfs, or an index command refused). A policy with a FromImage predicate
// is not published without one (the binding stays NotReady with this
// reason); any other policy is published without an index (handle 0).
var ErrSharedImageIndexUnavailable = errors.New("shared image index unavailable")

// errSharedImageUncertain: a key operation stays UNCERTAIN in the kernel
// after reconciliation; the set stays charged and the node is Degraded.
var errSharedImageUncertain = errors.New("image key operation uncertain")

// errSharedImageReferenced: a discard found the set referenced by a
// snapshot record (a publication references it, also one that overlapped
// the discard): the set is live, not a fault.
var errSharedImageReferenced = errors.New("image set still referenced")

// sharedImageDescriptor is struct se_image_descriptor (72 B).
type sharedImageDescriptor struct {
	Scope, Handle, NextOperation, PendingSequence uint64
	PendingKey                                    SharedImageLayerKey
	Expected, Present, Phase, References          uint32
	PendingKind, OverlayDev                       uint32
}

// sharedImageReference is struct se_image_reference (24 B).
type sharedImageReference struct {
	Serial, Handle   uint64
	Descriptor, Held uint32
}

// sharedImageBinding is struct se_binding_images (216 B), one slot's image
// state in se_image_bindings.
type sharedImageBinding struct {
	Scope, LastHandle uint64
	Limit, Reserved   uint32
	Descriptors       [2]sharedImageDescriptor
	Snapshots         [2]sharedImageReference
}

func decodeSharedImageBinding(raw []byte) (sharedImageBinding, error) {
	if len(raw) != sharedImageBindingBytes {
		return sharedImageBinding{}, fmt.Errorf("image binding is %d bytes, want %d", len(raw), sharedImageBindingBytes)
	}
	le := binary.LittleEndian
	b := sharedImageBinding{Scope: le.Uint64(raw[0:]), LastHandle: le.Uint64(raw[8:]), Limit: le.Uint32(raw[16:]), Reserved: le.Uint32(raw[20:])}
	for i := range b.Descriptors {
		d := raw[24+72*i:]
		b.Descriptors[i] = sharedImageDescriptor{
			Scope: le.Uint64(d[0:]), Handle: le.Uint64(d[8:]), NextOperation: le.Uint64(d[16:]), PendingSequence: le.Uint64(d[24:]),
			PendingKey: SharedImageLayerKey{Ino: le.Uint64(d[32:]), Major: le.Uint32(d[40:]), Minor: le.Uint32(d[44:])},
			Expected:   le.Uint32(d[48:]), Present: le.Uint32(d[52:]), Phase: le.Uint32(d[56:]), References: le.Uint32(d[60:]),
			PendingKind: le.Uint32(d[64:]), OverlayDev: le.Uint32(d[68:]),
		}
	}
	for i := range b.Snapshots {
		r := raw[168+24*i:]
		b.Snapshots[i] = sharedImageReference{Serial: le.Uint64(r[0:]), Handle: le.Uint64(r[8:]), Descriptor: le.Uint32(r[16:]), Held: le.Uint32(r[20:])}
	}
	return b, nil
}

// present is the slot's kernel key cells: every non-FREE descriptor's
// present count.
func (b sharedImageBinding) present() uint64 {
	var n uint64
	for _, d := range b.Descriptors {
		if d.Phase != sharedImageFree {
			n += uint64(d.Present)
		}
	}
	return n
}

// sharedProductImageBody is the body of opaque_real_image_command after
// the header: {u64 scope, handle; u32 op, slot, descriptor, expected,
// overlay_dev, count; struct se_image_key keys[16]}.
func sharedProductImageBody(op, slot, descriptor, expected, overlayDev uint32, scope, handle uint64, keys []SharedImageLayerKey) ([]byte, error) {
	if len(keys) > sharedImageKeysPerCommand {
		return nil, fmt.Errorf("%d image keys in one command (at most %d)", len(keys), sharedImageKeysPerCommand)
	}
	b := make([]byte, sharedProductImageRequestBytes-sharedProductHeaderBytes)
	le := binary.LittleEndian
	le.PutUint64(b[0:], scope)
	le.PutUint64(b[8:], handle)
	for i, v := range []uint32{op, slot, descriptor, expected, overlayDev, uint32(len(keys))} {
		le.PutUint32(b[16+4*i:], v)
	}
	for i, k := range keys {
		le.PutUint64(b[40+16*i:], k.Ino)
		le.PutUint32(b[48+16*i:], k.Major)
		le.PutUint32(b[52+16*i:], k.Minor)
	}
	return b, nil
}

// sharedImageResolving is the resolver surface the index needs
// (sharedImageLayerResolver; tests substitute it).
type sharedImageResolving interface {
	Resolve(ctx context.Context, containerID string, init SharedInitIdentity) (*SharedImageLayers, error)
	Keys(layers *SharedImageLayers) ([]SharedImageLayerKey, error)
	Reattest(ctx context.Context, layers *SharedImageLayers) error
}

// productImageSlot is one slot's image set: the descriptor the agent built
// and its keys in insertion order (the kernel's present count is always a
// prefix of them: KEYS and DELETE stop at the first key not APPLIED).
type productImageSlot struct {
	// scope, descriptor, overlayDev and keys are fixed at creation.
	scope      uint64
	descriptor uint32
	overlayDev uint32
	keys       []SharedImageLayerKey
	// handle is set once, under productImageIndex.mu, from the BUILDING
	// read-back by begin or by a discard that overlaps it (a recycle):
	// read it with handleOf.
	handle uint64
	// discarding serializes discards of this set (a recycle and the
	// builder's cleanup): each reads the descriptor and runs its commands
	// whole, and inserted, deleting and deleted are read and written under
	// it.
	discarding sync.Mutex
	// inserted is the kernel's present count before the first DELETE
	// (deleting: one was sent): KEYS and DELETE work on a prefix, so the
	// keys still present are keys[deleted:inserted], and deleted is
	// inserted minus the kernel's present count. It is derived from the
	// kernel's count, never tallied: a DELETE that ran in part and then
	// returned an error (its context ended) leaves no local count stale.
	inserted, deleted int
	deleting          bool
	sealed            bool
	// retired: a discard is aborting the set (under mu); it is never
	// published or returned by a build from then on.
	retired bool
	// building: the build that made the set is still running (under mu).
	// It owns the set: a discard that cannot retire it leaves it to that
	// build, which sees retired and discards it itself.
	building bool
	// retryAt is when retryFaulted may next retry the discard of a faulted set
	// (under mu).
	retryAt time.Time
	// fault is a reconciliation that did not settle (still UNCERTAIN) or an
	// exact delete that failed: the set stays charged, the node Degraded.
	fault error
}

// productImageIndex runs the image commands for the product commander.
type productImageIndex struct {
	run      func(ctx context.Context, name string, body []byte) (uint32, error)
	bindings sharedBytesMap
	resolver sharedImageResolving // nil: no containerd source configured
	ledger   *sharedImageLedger
	slotsMax uint32
	// overlayUnavailable (nil: always available) is the node's overlay layout
	// failure; a build is refused while it reports one.
	overlayUnavailable func() error

	mu    sync.Mutex
	slots map[uint32]*productImageSlot
	// busy counts the slot's mutating operations in flight (build,
	// discard) and generation their completions, both under mu: health
	// compares kernel and ledger only for a slot quiescent across its reads
	// (review M5: a command between the kernel read and the ledger read is
	// not a fault).
	busy       map[uint32]int
	generation map[uint32]uint64
}

// enter marks a mutating operation on slot in flight; the returned func
// ends it.
func (x *productImageIndex) enter(slot uint32) func() {
	x.mu.Lock()
	x.busy[slot]++
	x.mu.Unlock()
	return func() {
		x.mu.Lock()
		x.busy[slot]--
		x.generation[slot]++
		x.mu.Unlock()
	}
}

// quiescent returns the slot's operation generation and whether no
// mutating operation is in flight.
func (x *productImageIndex) quiescent(slot uint32) (uint64, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.generation[slot], x.busy[slot] == 0
}

func newProductImageIndex(run func(context.Context, string, []byte) (uint32, error), bindings sharedBytesMap, resolver sharedImageResolving, p SharedProfile) (*productImageIndex, error) {
	ledger, err := newSharedImageLedger(p.PerBinding.Images, p.Images)
	if err != nil {
		return nil, err
	}
	return &productImageIndex{run: run, bindings: bindings, resolver: resolver, ledger: ledger, slotsMax: uint32(p.Bindings), slots: map[uint32]*productImageSlot{}, busy: map[uint32]int{}, generation: map[uint32]uint64{}}, nil
}

func (x *productImageIndex) state(slot uint32) (sharedImageBinding, error) {
	raw, err := x.bindings.LookupBytes(slot)
	if err != nil {
		return sharedImageBinding{}, err
	}
	return decodeSharedImageBinding(raw)
}

// handleOf is s's handle, read under mu (0: BEGIN not read back yet).
func (x *productImageIndex) handleOf(s *productImageSlot) uint64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	return s.handle
}

// adopt sets s's handle to h unless it is set already, and returns it.
func (x *productImageIndex) adopt(s *productImageSlot, h uint64) uint64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s.handle == 0 {
		s.handle = h
	}
	return s.handle
}

func (x *productImageIndex) command(ctx context.Context, op, slot uint32, s *productImageSlot, expected uint32, keys []SharedImageLayerKey) (uint32, error) {
	body, err := sharedProductImageBody(op, slot, s.descriptor, expected, s.overlayDev, s.scope, x.handleOf(s), keys)
	if err != nil {
		return 0, err
	}
	return x.run(ctx, sharedImageCommand, body)
}

// sealed returns the slot's sealed set for a publication (0, 0 without).
func (x *productImageIndex) sealed(slot uint32, scope uint64) (uint64, uint32) {
	if x == nil {
		return 0, 0
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.slots[slot]
	if s == nil || !s.sealed || s.retired || s.scope != scope || s.fault != nil {
		return 0, 0
	}
	return s.handle, s.overlayDev
}

// build resolves the container's lower layers and builds and seals a key
// set for slot under scope: Resolve -> BEGIN -> KEYS -> Reattest -> SEAL,
// every step's kernel counts recorded in the ledger. Any failure discards
// the set (abort, exact deletes, reclaim) and wraps
// ErrSharedImageIndexUnavailable. A set left from an earlier publication
// of the slot is discarded first.
func (x *productImageIndex) build(ctx context.Context, slot uint32, scope uint64, init SharedInitIdentity) (uint64, uint32, error) {
	if x == nil || x.resolver == nil {
		return 0, 0, fmt.Errorf("%w: no container runtime source", ErrSharedImageIndexUnavailable)
	}
	if x.overlayUnavailable != nil {
		if err := x.overlayUnavailable(); err != nil {
			return 0, 0, fmt.Errorf("%w: %w", ErrSharedImageIndexUnavailable, err)
		}
	}
	if init.ContainerID == "" {
		return 0, 0, fmt.Errorf("%w: the binding has no container ID", ErrSharedImageIndexUnavailable)
	}
	defer x.enter(slot)()
	if err := x.discard(ctx, slot); err != nil {
		return 0, 0, fmt.Errorf("%w: slot %d holds an earlier image set: %w", ErrSharedImageIndexUnavailable, slot, err)
	}
	layers, err := x.resolver.Resolve(ctx, init.ContainerID, init)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrSharedImageIndexUnavailable, err)
	}
	keys, err := x.resolver.Keys(layers)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrSharedImageIndexUnavailable, err)
	}
	s, err := x.begin(ctx, slot, scope, layers.OverlayDev, keys)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrSharedImageIndexUnavailable, err)
	}
	if err := x.fill(ctx, slot, s, layers); err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrSharedImageIndexUnavailable, joinIfErr(err, x.built(s).teardown(ctx, slot, s)))
	}
	// A recycle discard can abort the set while it fills (its KEYS and
	// SEAL landed first): never return a retired or forgotten set.
	x.mu.Lock()
	lost := x.slots[slot] != s || s.retired
	handle := s.handle
	x.mu.Unlock()
	if !lost {
		state, err := x.state(slot)
		if err != nil {
			return 0, 0, fmt.Errorf("%w: %w", ErrSharedImageIndexUnavailable, joinIfErr(err, x.built(s).teardown(ctx, slot, s)))
		}
		d := state.Descriptors[s.descriptor]
		lost = d.Handle != handle || d.Phase != sharedImageComplete
	}
	if lost {
		err := fmt.Errorf("slot %d image set discarded while it was built", slot)
		return 0, 0, fmt.Errorf("%w: %w", ErrSharedImageIndexUnavailable, joinIfErr(err, x.built(s).teardown(ctx, slot, s)))
	}
	x.built(s)
	return handle, layers.OverlayDev, nil
}

// begin picks a FREE descriptor, runs BEGIN and reserves the ledger cells.
// The handle is BEGIN's own authenticated sequence, read back.
func (x *productImageIndex) begin(ctx context.Context, slot uint32, scope uint64, overlayDev uint32, keys []SharedImageLayerKey) (*productImageSlot, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("no lower layer keys")
	}
	before, err := x.state(slot)
	if err != nil {
		return nil, err
	}
	index := uint32(2)
	for i, d := range before.Descriptors {
		if d.Phase == sharedImageFree {
			index = uint32(i)
			break
		}
	}
	if index == 2 {
		return nil, fmt.Errorf("slot %d has no FREE image descriptor", slot)
	}
	s := &productImageSlot{scope: scope, descriptor: index, overlayDev: overlayDev, keys: keys, building: true}
	// Tracked from BEGIN on (handle 0 until read back): a BEGIN the kernel
	// ran but whose call failed (ctx ended) is found by discard, by scope.
	// Image operations on a slot are not serialized (a recycle discards
	// outside any slot lock), so a concurrent discard can forget s before
	// BEGIN runs: begin checks it after the read-back.
	x.mu.Lock()
	x.slots[slot] = s
	x.mu.Unlock()
	fail := func(err error) (*productImageSlot, error) {
		x.built(s)
		return nil, joinIfErr(err, x.teardown(ctx, slot, s))
	}
	code, err := x.command(ctx, sharedImageBegin, slot, s, uint32(len(keys)), nil)
	if err == nil && code != sharedProductOK {
		// Refused: the kernel created nothing.
		return nil, joinIfErr(sharedProductCodeError("image begin", code, nil), x.forget(slot, s))
	}
	if err != nil {
		return fail(sharedProductCodeError("image begin", code, err))
	}
	after, err := x.state(slot)
	if err != nil {
		return fail(err)
	}
	d := after.Descriptors[index]
	if d.Phase != sharedImageBuilding || d.Scope != scope || d.Handle == 0 || d.Expected != uint32(len(keys)) || d.OverlayDev != overlayDev || d.Present != 0 {
		return fail(fmt.Errorf("image begin read back %+v", d))
	}
	x.mu.Lock()
	if s.handle == 0 {
		s.handle = d.Handle
	}
	forgotten := x.slots[slot] != s || s.handle != d.Handle
	x.mu.Unlock()
	if forgotten {
		return fail(fmt.Errorf("slot %d image set discarded while BEGIN ran", slot))
	}
	if err := x.ledger.Reserve(slot, d.Handle, uint64(len(keys))); err != nil {
		return fail(err)
	}
	return s, nil
}

// fill inserts the keys (16 per command), re-attests and seals.
func (x *productImageIndex) fill(ctx context.Context, slot uint32, s *productImageSlot, layers *SharedImageLayers) error {
	for start := 0; start < len(s.keys); {
		end := min(start+sharedImageKeysPerCommand, len(s.keys))
		code, err := x.command(ctx, sharedImageKeys, slot, s, 0, s.keys[start:end])
		present, rerr := x.settle(ctx, slot, s, code, err)
		if rerr != nil {
			return rerr
		}
		if code != sharedProductOK || err != nil {
			return sharedProductCodeError("image keys", code, err)
		}
		if present != uint32(end) {
			return fmt.Errorf("image keys: %d present after %d keys", present, end)
		}
		start = end
	}
	if err := x.resolver.Reattest(ctx, layers); err != nil {
		return err
	}
	code, err := x.command(ctx, sharedImageSeal, slot, s, 0, nil)
	if err := sharedProductCodeError("image seal", code, err); err != nil {
		return err
	}
	x.mu.Lock()
	s.sealed = true
	x.mu.Unlock()
	return nil
}

// settle reconciles an UNCERTAIN key command (INSPECT), then records the
// kernel's present count in the ledger and returns it.
func (x *productImageIndex) settle(ctx context.Context, slot uint32, s *productImageSlot, code uint32, err error) (uint32, error) {
	handle := x.handleOf(s)
	if err == nil && code == sharedProductUncertain {
		icode, ierr := x.command(ctx, sharedImageInspect, slot, s, 0, nil)
		if ierr = sharedProductCodeError("image inspect", icode, ierr); ierr != nil {
			x.mu.Lock()
			s.fault = fmt.Errorf("slot %d image handle %d: %w: %w", slot, handle, errSharedImageUncertain, ierr)
			x.mu.Unlock()
		}
	}
	state, rerr := x.state(slot)
	if rerr != nil {
		return 0, rerr
	}
	d := state.Descriptors[s.descriptor]
	if d.Handle != handle || d.Scope != s.scope {
		return 0, fmt.Errorf("image descriptor %d of slot %d is no longer handle %d", s.descriptor, slot, handle)
	}
	if d.PendingSequence != 0 {
		x.mu.Lock()
		if s.fault == nil {
			s.fault = fmt.Errorf("slot %d image handle %d: %w", slot, handle, errSharedImageUncertain)
		}
		fault := s.fault
		x.mu.Unlock()
		return d.Present, fault
	}
	if err := x.ledger.SetPresent(slot, handle, uint64(d.Present)); err != nil {
		return d.Present, err
	}
	return d.Present, nil
}

// discard retires and frees the slot's set once no snapshot record
// references it: ABORT (an unreferenced BUILDING or COMPLETE set), exact
// DELETEs of the present prefix of its keys, RECLAIM, then the ledger
// release. A set still referenced (a published record) is kept and
// reported; an unsettled operation keeps it charged (Degraded).
func (x *productImageIndex) discard(ctx context.Context, slot uint32) error {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	s := x.slots[slot]
	x.mu.Unlock()
	return x.discardSet(ctx, slot, s)
}

// abortFailed settles an ABORT that was refused or whose outcome is
// unknown, from the kernel's descriptor: a set left BUILDING or COMPLETE
// and referenced is a publication's (errSharedImageReferenced: live, not
// retired, not faulted); one left unreferenced stays retired, so a build
// still running fails and discards it (the discard's intent wins).
func (x *productImageIndex) abortFailed(slot uint32, s *productImageSlot, handle uint64, err error) error {
	state, rerr := x.state(slot)
	if rerr != nil {
		return errors.Join(err, rerr)
	}
	d := state.Descriptors[s.descriptor]
	if d.Handle != handle || (d.Phase != sharedImageBuilding && d.Phase != sharedImageComplete) {
		return err
	}
	if d.References != 0 {
		x.ownedByPublication(s)
		return fmt.Errorf("%w: slot %d image handle %d by %d snapshot records: %w", errSharedImageReferenced, slot, handle, d.References, err)
	}
	// Unreferenced: the discard's intent stands (retired stays). A build
	// still running sees it and discards the set itself; otherwise
	// teardown faults it and the retry discards it.
	return err
}

// ownedByPublication: a snapshot record references s, so a publication
// owns it. It is live: not retired, and no fault (a fault means a held
// descriptor nobody owns).
func (x *productImageIndex) ownedByPublication(s *productImageSlot) {
	x.mu.Lock()
	s.retired, s.fault = false, nil
	x.mu.Unlock()
}

// built ends the build's ownership of s (its own cleanup, or its result,
// follows) and returns x.
func (x *productImageIndex) built(s *productImageSlot) *productImageIndex {
	x.mu.Lock()
	s.building = false
	x.mu.Unlock()
	return x
}

// teardown discards the set s of a failed build or publication with a
// context of its own, bounded by sharedTeardownTimeout, so the caller's
// ended context never leaves it held. If that fails, s stays tracked with
// a fault: the slot's next build discards it first, and health reports it
// (Degraded) until then.
func (x *productImageIndex) teardown(ctx context.Context, slot uint32, s *productImageSlot) error {
	if s == nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), sharedTeardownTimeout)
	defer cancel()
	err := x.discardSet(cleanup, slot, s)
	if err == nil || errors.Is(err, errSharedImageReferenced) {
		// Referenced: a publication holds it; it stays tracked, sealed.
		return err
	}
	x.mu.Lock()
	owned := s.building
	if !owned {
		if x.slots[slot] == nil {
			x.slots[slot] = s
		}
		s.retryAt = time.Now().Add(sharedImageRetryInterval)
	}
	x.mu.Unlock()
	if owned {
		// A build still running owns it: it sees retired, fails and
		// discards it with its own teardown (which faults it if that
		// fails).
		return err
	}
	return x.faulted(slot, s, fmt.Errorf("slot %d image set of a failed build or publication not discarded: %w", slot, err))
}

// teardownSlot is teardown of the slot's tracked set (nil: nothing).
func (x *productImageIndex) teardownSlot(ctx context.Context, slot uint32) error {
	if x == nil {
		return nil
	}
	x.mu.Lock()
	s := x.slots[slot]
	x.mu.Unlock()
	return x.teardown(ctx, slot, s)
}

// discardSet is discard of the set s of slot (nil: nothing).
func (x *productImageIndex) discardSet(ctx context.Context, slot uint32, s *productImageSlot) error {
	if s == nil {
		return nil
	}
	s.discarding.Lock()
	defer s.discarding.Unlock()
	defer x.enter(slot)()
	state, err := x.state(slot)
	if err != nil {
		return err
	}
	d := state.Descriptors[s.descriptor]
	handle := x.handleOf(s)
	if handle == 0 && d.Phase != sharedImageFree && d.Scope == s.scope {
		// A BEGIN that ran but was not read back (its call failed, or
		// begin's read-back still runs): the descriptor carries this
		// set's scope, so the handle is its.
		handle = x.adopt(s, d.Handle)
	}
	if d.Phase == sharedImageFree || d.Handle != handle {
		// Never begun in the kernel (or reclaimed already): nothing held.
		return x.forget(slot, s)
	}
	if d.PendingSequence != 0 {
		if _, err := x.settle(ctx, slot, s, sharedProductUncertain, nil); err != nil {
			return err
		}
		if state, err = x.state(slot); err != nil {
			return err
		}
		d = state.Descriptors[s.descriptor]
	}
	if d.References != 0 {
		x.ownedByPublication(s)
		return fmt.Errorf("%w: slot %d image handle %d by %d snapshot records", errSharedImageReferenced, slot, handle, d.References)
	}
	if d.Phase == sharedImageBuilding || d.Phase == sharedImageComplete {
		x.mu.Lock()
		s.retired = true
		x.mu.Unlock()
		code, err := x.command(ctx, sharedImageAbort, slot, s, 0, nil)
		if err := sharedProductCodeError("image abort", code, err); err != nil {
			return x.abortFailed(slot, s, handle, err)
		}
		// The kernel refuses inserts from here on. Read the count again:
		// a concurrent build's KEYS or SEAL may have landed after the
		// read above (a recycle overlapping a build).
		if state, err = x.state(slot); err != nil {
			return err
		}
		if d = state.Descriptors[s.descriptor]; d.Handle != handle {
			return fmt.Errorf("image descriptor %d of slot %d is no longer handle %d after abort", s.descriptor, slot, handle)
		}
		if d.PendingSequence != 0 {
			present, err := x.settle(ctx, slot, s, sharedProductUncertain, nil)
			if err != nil {
				return err
			}
			d.Present, d.PendingSequence = present, 0
		}
	}
	present := int(d.Present)
	if !s.deleting {
		// No DELETE sent yet: the present keys are the inserted prefix.
		s.inserted, s.deleting = present, true
	}
	if s.inserted > len(s.keys) || present > s.inserted {
		return x.faulted(slot, s, fmt.Errorf("slot %d image handle %d has %d keys present, %d were inserted of %d", slot, handle, present, s.inserted, len(s.keys)))
	}
	s.deleted = s.inserted - present
	for present > 0 {
		start := s.deleted
		end := start + min(present, sharedImageKeysPerCommand)
		code, err := x.command(ctx, sharedImageDelete, slot, s, 0, s.keys[start:end])
		left, serr := x.settle(ctx, slot, s, code, err)
		if serr != nil {
			// Not read back: the next discard derives deleted from the
			// kernel's count again.
			return serr
		}
		// DELETE removes keys in order and stops at the first one not
		// APPLIED: record what it removed before any error, also one
		// whose context ended after the kernel ran part of the batch.
		s.deleted = s.inserted - int(left)
		if code == sharedProductRefused {
			// An owned key is absent: the exact accounting is broken.
			return x.faulted(slot, s, fmt.Errorf("slot %d image handle %d: a present key was not deleted", slot, handle))
		}
		if err == nil && code != sharedProductOK && code != sharedProductUncertain {
			return sharedProductCodeError("image delete", code, nil)
		}
		if err != nil {
			return sharedProductCodeError("image delete", code, err)
		}
		if int(left) >= present {
			return fmt.Errorf("image delete made no progress (%d present)", left)
		}
		present = int(left)
	}
	code, err := x.command(ctx, sharedImageReclaim, slot, s, 0, nil)
	if err := sharedProductCodeError("image reclaim", code, err); err != nil {
		return err
	}
	return x.forget(slot, s)
}

func (x *productImageIndex) forget(slot uint32, s *productImageSlot) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.slots[slot] == s {
		delete(x.slots, slot)
	}
	if _, ok := x.ledger.Entry(slot, s.handle); ok {
		return x.ledger.Release(slot, s.handle)
	}
	return nil
}

func (x *productImageIndex) faulted(slot uint32, s *productImageSlot, err error) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if s.fault == nil {
		s.fault = err
	}
	return err
}

// retryFaulted retries the discard of one tracked set with a fault on a
// quiescent slot (a teardown that failed or timed out once) whose retry is
// due (each set at most once per sharedImageRetryInterval), bounded by
// sharedTeardownTimeout, so a one-time failure heals without a new build
// of the slot. It runs at each stage and from the publisher's retry
// ticker (startImageRetry), never from health, which only reads.
func (x *productImageIndex) retryFaulted(ctx context.Context) {
	if x == nil {
		return
	}
	now := time.Now()
	var slot uint32
	var due *productImageSlot
	x.mu.Lock()
	for i, s := range x.slots {
		if s.fault != nil && !now.Before(s.retryAt) && x.busy[i] == 0 {
			s.retryAt = now.Add(sharedImageRetryInterval)
			slot, due = i, s
			break
		}
	}
	x.mu.Unlock()
	if due == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sharedTeardownTimeout)
	defer cancel()
	_ = x.discardSet(ctx, slot, due) // success forgets it; else retried later
}

// health compares every quiescent slot's kernel key cells with the ledger
// and reports any set left uncertain or with a failed exact delete. Every
// error is an index integrity fault: Degraded, never NotReady (G020
// ruling M5). A slot with an operation in flight, or one that ran during
// the reads, is skipped: its counts are compared at a later check, and an
// operation that does not settle records a sticky slot fault.
func (x *productImageIndex) health() error {
	if x == nil {
		return nil
	}
	var result error
	for slot := range x.slotsMax {
		generation, idle := x.quiescent(slot)
		if !idle {
			continue
		}
		state, err := x.state(slot)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("image slot %d: %w", slot, err))
			continue
		}
		ledgerErr := x.ledger.CheckKernel(slot, state.present())
		for i, d := range state.Descriptors {
			// CheckKernel compares present counts only: a set with no key
			// present yet (BUILDING) and no ledger entry would pass it.
			if _, ok := x.ledger.Entry(slot, d.Handle); d.Phase != sharedImageFree && !ok {
				ledgerErr = errors.Join(ledgerErr, fmt.Errorf("%w: slot %d descriptor %d handle %d (phase %d) has no ledger entry", ErrSharedImageLedger, slot, i, d.Handle, d.Phase))
			}
		}
		if after, idle := x.quiescent(slot); !idle || after != generation {
			continue
		}
		result = errors.Join(result, ledgerErr)
		for i, d := range state.Descriptors {
			if d.PendingSequence != 0 {
				result = errors.Join(result, fmt.Errorf("image slot %d descriptor %d: %w", slot, i, errSharedImageUncertain))
			}
		}
	}
	x.mu.Lock()
	for _, s := range x.slots {
		if s.fault != nil {
			result = errors.Join(result, s.fault)
		}
	}
	x.mu.Unlock()
	return result
}

// sharedPolicyUsesImage reports whether any rule or exception of p uses a
// FromImage predicate (actor or target).
func sharedPolicyUsesImage(p *fullpolicy.Policy) bool {
	if p == nil {
		return false
	}
	uses := func(a fullpolicy.Actor, t fullpolicy.Target) bool {
		kinds := sharedPredicateKinds(a, t)
		return slices.Contains(kinds, SharedPredicateActorImage) || slices.Contains(kinds, SharedPredicateTargetImage)
	}
	for _, r := range p.Rules {
		if uses(r.Actor, r.Target) {
			return true
		}
		for _, ex := range r.Except {
			if uses(ex.Actor, ex.Target) {
				return true
			}
		}
	}
	return false
}

// sharedImageReporter is a live publisher with an image index: its health
// is part of the node's (sharedLiveHealth.check).
type sharedImageReporter interface {
	imageHealth() error
}

// imageHealth is the image index's health (nil without one): any ledger
// vs kernel count mismatch, and any UNCERTAIN or failed exact delete.
func (p *productRoutePublisher) imageHealth() error {
	cmd, ok := p.cmd.(*productCommander)
	if !ok || cmd.image == nil {
		return nil
	}
	if err := cmd.image.health(); err != nil {
		return fmt.Errorf("image index: %w", err)
	}
	return nil
}
