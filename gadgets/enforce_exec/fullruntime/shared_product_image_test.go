// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

func encodeSharedImageBinding(b sharedImageBinding) []byte {
	raw := make([]byte, sharedImageBindingBytes)
	le := binary.LittleEndian
	le.PutUint64(raw[0:], b.Scope)
	le.PutUint64(raw[8:], b.LastHandle)
	le.PutUint32(raw[16:], b.Limit)
	le.PutUint32(raw[20:], b.Reserved)
	for i, d := range b.Descriptors {
		o := raw[24+72*i:]
		for j, v := range []uint64{d.Scope, d.Handle, d.NextOperation, d.PendingSequence, d.PendingKey.Ino} {
			le.PutUint64(o[8*j:], v)
		}
		for j, v := range []uint32{d.PendingKey.Major, d.PendingKey.Minor, d.Expected, d.Present, d.Phase, d.References, d.PendingKind, d.OverlayDev} {
			le.PutUint32(o[40+4*j:], v)
		}
	}
	for i, r := range b.Snapshots {
		o := raw[168+24*i:]
		le.PutUint64(o[0:], r.Serial)
		le.PutUint64(o[8:], r.Handle)
		le.PutUint32(o[16:], r.Descriptor)
		le.PutUint32(o[20:], r.Held)
	}
	return raw
}

// sharedImageFakeKernel models opaque_real_image_command and the image
// lifetime of opaque_real_route_publish/recycle exactly as the BPF does
// (full/shared_image.h, full/shared_image_snapshot.h): handles are BEGIN's
// sequence, KEYS/DELETE stop at the first key not APPLIED, an UNCERTAIN key
// stays pending until INSPECT, PREPARE references a sealed set and FREE
// releases it (the last release retires it).
type sharedImageFakeKernel struct {
	mu    sync.Mutex
	state [2]sharedImageBinding
	keys  map[[2]uint64]SharedImageLayerKey // {handle, ino}
	// uncertain: the n-th key operation (1-based, inserts and deletes)
	// reports UNCERTAIN; applied says whether it physically happened.
	uncertain, ops int
	applied        bool
	// inspectRefused: INSPECT cannot settle (malformed membership).
	inspectRefused bool
	// refuseKey: a key whose insert is NOT_APPLIED (already present).
	refuseKey uint64
	// publishCode: route_publish refuses after referencing (BPF undo).
	publishCode uint32
	published   []sharedImageMeta
	quota       uint32
}

type sharedImageMeta struct {
	handle uint64
	dev    uint32
}

func (k *sharedImageFakeKernel) LookupBytes(key interface{}) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	slot := key.(uint32)
	if slot >= 2 {
		return nil, fmt.Errorf("fake image binding %d", slot)
	}
	return encodeSharedImageBinding(k.state[slot]), nil
}

func (k *sharedImageFakeKernel) has(handle uint64, key SharedImageLayerKey) bool {
	v, ok := k.keys[[2]uint64{handle, key.Ino}]
	return ok && v == key
}

func (k *sharedImageFakeKernel) command(request []byte) uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	le := binary.LittleEndian
	sequence := le.Uint64(request[16:])
	b := request[sharedProductHeaderBytes:]
	scope, handle := le.Uint64(b[0:]), le.Uint64(b[8:])
	op, slot, index, expected, dev, count := le.Uint32(b[16:]), le.Uint32(b[20:]), le.Uint32(b[24:]), le.Uint32(b[28:]), le.Uint32(b[32:]), le.Uint32(b[36:])
	if slot >= 2 || index >= 2 || scope == 0 {
		return sharedProductRetry
	}
	s := &k.state[slot]
	d := &s.Descriptors[index]
	match := d.Scope == scope && d.Handle == handle && d.Phase != sharedImageFree && s.Scope == scope
	switch op {
	case sharedImageBegin:
		if s.Scope != scope {
			if s.Reserved != 0 || s.Snapshots[0].Held != 0 || s.Snapshots[1].Held != 0 || s.Descriptors[0].Phase != 0 || s.Descriptors[1].Phase != 0 {
				return sharedProductRetry
			}
			*s = sharedImageBinding{Scope: scope, LastHandle: s.LastHandle, Limit: k.quota}
			d = &s.Descriptors[index]
		}
		if handle != 0 || d.Phase != sharedImageFree || sequence <= s.LastHandle || expected > s.Limit-s.Reserved || dev == 0 || dev>>20 != 0 {
			return sharedProductRetry
		}
		*d = sharedImageDescriptor{Scope: scope, Handle: sequence, Expected: expected, Phase: sharedImageBuilding, OverlayDev: dev}
		s.LastHandle = sequence
		s.Reserved += expected
		return sharedProductOK
	case sharedImageKeys, sharedImageDelete:
		insert := op == sharedImageKeys
		for i := range count {
			kb := b[40+16*i:]
			key := SharedImageLayerKey{Ino: le.Uint64(kb), Major: le.Uint32(kb[8:]), Minor: le.Uint32(kb[12:])}
			if !match || d.PendingSequence != 0 || d.References != 0 ||
				(insert && (d.Phase != sharedImageBuilding || d.Present == d.Expected)) ||
				(!insert && (d.Phase != sharedImageRetiring || d.Present == 0)) {
				return sharedProductRetry
			}
			k.ops++
			if k.ops == k.uncertain {
				d.NextOperation++
				d.PendingSequence, d.PendingKey = d.NextOperation, key
				d.PendingKind = 1
				if !insert {
					d.PendingKind = 2
				}
				if k.applied {
					if insert {
						k.keys[[2]uint64{handle, key.Ino}] = key
					} else {
						delete(k.keys, [2]uint64{handle, key.Ino})
					}
				}
				return sharedProductUncertain
			}
			if insert && (key.Ino == k.refuseKey || k.has(handle, key)) || !insert && !k.has(handle, key) {
				return sharedProductRefused
			}
			if insert {
				k.keys[[2]uint64{handle, key.Ino}] = key
				d.Present++
			} else {
				delete(k.keys, [2]uint64{handle, key.Ino})
				d.Present--
			}
		}
		return sharedProductOK
	case sharedImageInspect:
		if !match || k.inspectRefused {
			return sharedProductRetry
		}
		if d.PendingSequence != 0 {
			present := k.has(handle, d.PendingKey)
			if (d.PendingKind == 1) == present {
				if present {
					d.Present++
				} else {
					d.Present--
				}
			}
			d.PendingSequence, d.PendingKind, d.PendingKey = 0, 0, SharedImageLayerKey{}
		}
		return sharedProductOK
	case sharedImageSeal:
		if !match || d.Phase != sharedImageBuilding || d.PendingSequence != 0 || d.Present != d.Expected {
			return sharedProductRetry
		}
		d.Phase = sharedImageComplete
		return sharedProductOK
	case sharedImageAbort:
		if !match || d.References != 0 || d.PendingSequence != 0 {
			return sharedProductRetry
		}
		d.Phase = sharedImageRetiring
		return sharedProductOK
	case sharedImageReclaim:
		if !match || d.Phase != sharedImageRetiring || d.References != 0 || d.PendingSequence != 0 || d.Present != 0 {
			return sharedProductRetry
		}
		s.Reserved -= d.Expected
		*d = sharedImageDescriptor{}
		return sharedProductOK
	}
	return sharedProductRetry
}

// publish references the metadata's sealed set (PREPARE) and, with a
// refusal code, undoes it (the abort's FREE releases it).
func (k *sharedImageFakeKernel) publish(request []byte) uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	le := binary.LittleEndian
	b := request[sharedProductHeaderBytes:]
	slot := le.Uint32(b[56:])
	m := b[80:]
	handle, dev := le.Uint64(m[128:]), le.Uint32(m[404:])
	k.published = append(k.published, sharedImageMeta{handle, dev})
	if handle == 0 {
		return k.publishCode
	}
	s := &k.state[slot]
	for i := range s.Descriptors {
		d := &s.Descriptors[i]
		if d.Handle == handle && d.Phase == sharedImageComplete && d.OverlayDev == dev && d.References < 2 {
			d.References++
			if k.publishCode != sharedProductOK {
				k.releaseLocked(slot, i)
			}
			return k.publishCode
		}
	}
	return sharedProductImage
}

func (k *sharedImageFakeKernel) releaseLocked(slot uint32, i int) {
	d := &k.state[slot].Descriptors[i]
	d.References--
	if d.References == 0 {
		d.Phase = sharedImageRetiring
	}
}

// recycle frees both records: every reference released.
func (k *sharedImageFakeKernel) recycle(request []byte) uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	slot := binary.LittleEndian.Uint32(request[sharedProductHeaderBytes:])
	for i := range k.state[slot].Descriptors {
		for k.state[slot].Descriptors[i].References > 0 {
			k.releaseLocked(slot, i)
		}
	}
	return sharedProductOK
}

type sharedFakeImageResolver struct {
	keys     []SharedImageLayerKey
	dev      uint32
	resolve  error
	reattest error
	calls    []string
}

func (r *sharedFakeImageResolver) Resolve(_ context.Context, containerID string, init SharedInitIdentity) (*SharedImageLayers, error) {
	r.calls = append(r.calls, "resolve "+containerID)
	if r.resolve != nil {
		return nil, r.resolve
	}
	return &SharedImageLayers{ContainerID: containerID, Init: init, OverlayDev: r.dev}, nil
}

func (r *sharedFakeImageResolver) Keys(layers *SharedImageLayers) ([]SharedImageLayerKey, error) {
	r.calls = append(r.calls, "keys")
	layers.Keys, layers.Expected = r.keys, uint64(len(r.keys))
	return r.keys, nil
}

func (r *sharedFakeImageResolver) Reattest(context.Context, *SharedImageLayers) error {
	r.calls = append(r.calls, "reattest")
	return r.reattest
}

func sharedTestImageKeys(n int) []SharedImageLayerKey {
	keys := make([]SharedImageLayerKey, n)
	for i := range keys {
		keys[i] = SharedImageLayerKey{Ino: uint64(100 + i), Major: 259, Minor: 1}
	}
	return keys
}

type sharedImageIndexFixture struct {
	*sharedCommanderFixture
	kernel   *sharedImageFakeKernel
	resolver *sharedFakeImageResolver
}

func newSharedImageIndexFixture(t *testing.T, keys int) *sharedImageIndexFixture {
	t.Helper()
	f := newSharedCommanderFixture(t)
	p := sharedCandidateQualificationProfile()
	kernel := &sharedImageFakeKernel{keys: map[[2]uint64]SharedImageLayerKey{}, quota: uint32(p.PerBinding.Images)}
	resolver := &sharedFakeImageResolver{keys: sharedTestImageKeys(keys), dev: 0x2a}
	index, err := newProductImageIndex(f.cmd.control.run, kernel, resolver, p)
	if err != nil {
		t.Fatal(err)
	}
	f.cmd.image = index
	f.fakes[sharedImageCommand].respond = kernel.command
	f.fakes["opaque_real_route_publish"].respond = kernel.publish
	f.fakes["opaque_real_route_recycle"].respond = kernel.recycle
	return &sharedImageIndexFixture{sharedCommanderFixture: f, kernel: kernel, resolver: resolver}
}

func sharedImageOps(requests [][]byte) []uint32 {
	var ops []uint32
	for _, r := range requests {
		ops = append(ops, binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]))
	}
	return ops
}

var sharedImageTestInit = SharedInitIdentity{TGID: 77, StartTicks: 4242, MountNS: 4026531999, ContainerID: "c0ffee"}

// TestSharedProductImageWire pins the request and state layouts against
// the BPF structs (opaque_real_image_request 320 B, se_binding_images 216
// B) and the metadata words (image_handle at m[128:], image_dev at m[404:]).
func TestSharedProductImageWire(t *testing.T) {
	keys := sharedTestImageKeys(16)
	body, err := sharedProductImageBody(sharedImageKeys, 1, 1, 7, 0x2a, 0x5c09e, 0x44, keys)
	if err != nil || len(body)+sharedProductHeaderBytes != sharedProductImageRequestBytes {
		t.Fatalf("body %d %v", len(body), err)
	}
	le := binary.LittleEndian
	if le.Uint64(body) != 0x5c09e || le.Uint64(body[8:]) != 0x44 || le.Uint32(body[16:]) != sharedImageKeys || le.Uint32(body[20:]) != 1 ||
		le.Uint32(body[24:]) != 1 || le.Uint32(body[28:]) != 7 || le.Uint32(body[32:]) != 0x2a || le.Uint32(body[36:]) != 16 ||
		le.Uint64(body[40+16*15:]) != 115 || le.Uint32(body[48+16*15:]) != 259 || le.Uint32(body[52+16*15:]) != 1 {
		t.Fatalf("image request %x", body[:64])
	}
	if _, err := sharedProductImageBody(sharedImageKeys, 0, 0, 0, 0, 1, 1, sharedTestImageKeys(17)); err == nil {
		t.Fatal("17 keys in one command encoded")
	}
	want := sharedImageBinding{
		Scope: 9, LastHandle: 8, Limit: 128, Reserved: 3,
		Descriptors: [2]sharedImageDescriptor{{Scope: 9, Handle: 8, NextOperation: 4, PendingSequence: 4, PendingKey: keys[2], Expected: 3, Present: 2, Phase: 1, References: 0, PendingKind: 1, OverlayDev: 0x2a}},
		Snapshots:   [2]sharedImageReference{{}, {Serial: 5, Handle: 8, Descriptor: 0, Held: 1}},
	}
	got, err := decodeSharedImageBinding(encodeSharedImageBinding(want))
	if err != nil || got != want {
		t.Fatalf("binding round trip %+v %v", got, err)
	}
	if _, err := decodeSharedImageBinding(make([]byte, 215)); err == nil {
		t.Fatal("short binding decoded")
	}
	policy, compiled := sharedCompiledTestPolicy(t)
	f := sharedPublishFields{cgroup: 1, scope: 2, slot: 0, policy: compiled, container: policy.Container, imageHandle: 0x44, imageDev: 0x2a}
	b, err := sharedProductPublishBody(f)
	if err != nil || le.Uint64(b[80+128:]) != 0x44 || le.Uint32(b[80+404:]) != 0x2a {
		t.Fatalf("metadata image words %v", err)
	}
	for name, bad := range map[string]sharedPublishFields{
		"handle without dev": {imageHandle: 1},
		"dev without handle": {imageDev: 1},
		"dev with a major":   {imageHandle: 1, imageDev: 1 << sharedKernelMinorBits},
	} {
		bad.container, bad.policy = "app", compiled
		if _, err := sharedProductPublishBody(bad); err == nil {
			t.Errorf("%s encoded", name)
		}
	}
}

// TestSharedProductImageBuildAndPublish: Resolve -> BEGIN (the handle is
// BEGIN's own sequence) -> KEYS in commands of 16 -> Reattest -> SEAL, then
// the publication carries the handle and overlay dev; the ledger matches
// the kernel; a revision reuses the handle; recycle deletes and reclaims.
func TestSharedProductImageBuildAndPublish(t *testing.T) {
	f := newSharedImageIndexFixture(t, 20)
	policy, _ := sharedCompiledTestPolicy(t)
	if code, err := f.cmd.publishFirst(t.Context(), 1, 0xc0, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
		t.Fatalf("publish: %d %v", code, err)
	}
	image := f.fakes[sharedImageCommand].requests
	if ops := sharedImageOps(image); fmt.Sprint(ops) != fmt.Sprint([]uint32{sharedImageBegin, sharedImageKeys, sharedImageKeys, sharedImageSeal}) {
		t.Fatalf("image ops %v", ops)
	}
	if strings.Join(f.resolver.calls, ",") != "resolve c0ffee,keys,reattest" {
		t.Fatalf("resolver calls %v", f.resolver.calls)
	}
	begin := binary.LittleEndian.Uint64(image[0][16:])
	state := f.kernel.state[1]
	d := state.Descriptors[0]
	if d.Handle != begin || d.Phase != sharedImageComplete || d.Present != 20 || d.References != 1 || d.OverlayDev != 0x2a {
		t.Fatalf("descriptor %+v, BEGIN sequence %d", d, begin)
	}
	if fmt.Sprint(f.kernel.published) != fmt.Sprint([]sharedImageMeta{{begin, 0x2a}}) {
		t.Fatalf("published metadata %v", f.kernel.published)
	}
	if e := f.cmd.image.ledger.Binding(1); e.Reserved != 20 || e.Present != 20 {
		t.Fatalf("ledger %+v", e)
	}
	if err := f.cmd.image.health(); err != nil {
		t.Fatalf("health: %v", err)
	}
	if _, err := f.cmd.revise(t.Context(), 1, 0xc0, policy); err != nil {
		t.Fatalf("revise: %v", err)
	}
	if fmt.Sprint(f.kernel.published) != fmt.Sprint([]sharedImageMeta{{begin, 0x2a}, {begin, 0x2a}}) || f.kernel.state[1].Descriptors[0].References != 2 {
		t.Fatalf("revision metadata %v refs %d (grace period: both records)", f.kernel.published, f.kernel.state[1].Descriptors[0].References)
	}
	if code, err := f.cmd.recycle(t.Context(), 1); err != nil || code != sharedProductOK {
		t.Fatalf("recycle: %d %v", code, err)
	}
	if ops := sharedImageOps(f.fakes[sharedImageCommand].requests[4:]); fmt.Sprint(ops) != fmt.Sprint([]uint32{sharedImageDelete, sharedImageDelete, sharedImageReclaim}) {
		t.Fatalf("unbind ops %v", ops)
	}
	if len(f.kernel.keys) != 0 || f.kernel.state[1].Descriptors[0] != (sharedImageDescriptor{}) || f.kernel.state[1].Reserved != 0 {
		t.Fatalf("unbind left %d keys, %+v", len(f.kernel.keys), f.kernel.state[1])
	}
	if e := f.cmd.image.ledger.Totals(); e != (SharedImageLedgerEntry{}) {
		t.Fatalf("ledger after unbind %+v", e)
	}
	if err := f.cmd.image.health(); err != nil {
		t.Fatalf("health after unbind: %v", err)
	}
}

// TestSharedProductImageFailures: a refused key, a failed re-attestation
// and a refused publication each discard the set exactly (abort, deletes of
// the inserted prefix, reclaim) and keep the ledger equal to the kernel; a
// policy without FromImage then publishes without an index, a FromImage
// policy is not published.
func TestSharedProductImageFailures(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	clean := func(t *testing.T, f *sharedImageIndexFixture, slot uint32) {
		t.Helper()
		if len(f.kernel.keys) != 0 || f.kernel.state[slot].Reserved != 0 || f.kernel.state[slot].Descriptors != [2]sharedImageDescriptor{} {
			t.Fatalf("set not discarded: %d keys %+v", len(f.kernel.keys), f.kernel.state[slot])
		}
		if e := f.cmd.image.ledger.Totals(); e != (SharedImageLedgerEntry{}) {
			t.Fatalf("ledger %+v", e)
		}
		if err := f.cmd.image.health(); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("refused key", func(t *testing.T) {
		f := newSharedImageIndexFixture(t, 20)
		f.kernel.refuseKey = 118 // the 19th key: 18 inserted, then NOT_APPLIED
		if code, err := f.cmd.publishFirst(t.Context(), 0, 1, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
			t.Fatalf("publish without an index: %d %v", code, err)
		}
		ops := sharedImageOps(f.fakes[sharedImageCommand].requests)
		if fmt.Sprint(ops) != fmt.Sprint([]uint32{sharedImageBegin, sharedImageKeys, sharedImageKeys, sharedImageAbort, sharedImageDelete, sharedImageDelete, sharedImageReclaim}) {
			t.Fatalf("ops %v", ops)
		}
		if fmt.Sprint(f.kernel.published) != fmt.Sprint([]sharedImageMeta{{0, 0}}) {
			t.Fatalf("published %v, want no index", f.kernel.published)
		}
		clean(t, f, 0)
	})
	t.Run("reattestation", func(t *testing.T) {
		f := newSharedImageIndexFixture(t, 3)
		f.resolver.reattest = sharedImageAttestFailed(SharedImageReasonLowerIdentity, "changed")
		fromImage := policy
		source := *policy.Source
		source.Rules = append([]fullpolicy.Rule(nil), source.Rules...)
		yes := true
		source.Rules[0].Target.FromImage = &yes
		fromImage.Source = &source
		_, err := f.cmd.publishFirst(t.Context(), 0, 1, fromImage, sharedImageTestInit)
		if !errors.Is(err, ErrSharedImageIndexUnavailable) || !errors.Is(err, ErrSharedImageAttestation) {
			t.Fatalf("FromImage without a sealed set: %v", err)
		}
		if len(f.fakes["opaque_real_route_publish"].requests) != 0 || len(f.fakes["opaque_real_policy_stage"].requests) != 0 {
			t.Fatal("FromImage policy staged or published without an index")
		}
		clean(t, f, 0)
	})
	t.Run("overlay layout unavailable", func(t *testing.T) {
		// Degraded (G020 ruling): a policy without a FromImage predicate
		// publishes without an index; a FromImage policy is refused before
		// anything is staged or published.
		f := newSharedImageIndexFixture(t, 3)
		f.cmd.image.overlayUnavailable = func() error { return errors.New("overlay layout unavailable: test") }
		if code, err := f.cmd.publishFirst(t.Context(), 0, 1, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
			t.Fatalf("non-FromImage publish with the overlay unavailable: %d %v", code, err)
		}
		if ops := sharedImageOps(f.fakes[sharedImageCommand].requests); len(ops) != 0 || fmt.Sprint(f.kernel.published) != fmt.Sprint([]sharedImageMeta{{0, 0}}) {
			t.Fatalf("image ops %v published %v, want none and no index", ops, f.kernel.published)
		}
		clean(t, f, 0)
		g := newSharedImageIndexFixture(t, 3)
		g.cmd.image.overlayUnavailable = func() error { return errors.New("overlay layout unavailable: test") }
		fromImage := policy
		source := *policy.Source
		source.Rules = append([]fullpolicy.Rule(nil), source.Rules...)
		yes := true
		source.Rules[0].Target.FromImage = &yes
		fromImage.Source = &source
		if _, err := g.cmd.publishFirst(t.Context(), 0, 1, fromImage, sharedImageTestInit); !errors.Is(err, ErrSharedImageIndexUnavailable) || !strings.Contains(err.Error(), "overlay layout unavailable") {
			t.Fatalf("FromImage publish with the overlay unavailable: %v", err)
		}
		if len(g.fakes["opaque_real_route_publish"].requests) != 0 || len(g.fakes["opaque_real_policy_stage"].requests) != 0 {
			t.Fatal("FromImage policy staged or published without an overlay layout")
		}
	})
	t.Run("refused publication", func(t *testing.T) {
		f := newSharedImageIndexFixture(t, 3)
		f.kernel.publishCode = sharedProductRetry
		if code, err := f.cmd.publishFirst(t.Context(), 0, 1, policy, sharedImageTestInit); err != nil || code != sharedProductRetry {
			t.Fatalf("refused publication: %d %v", code, err)
		}
		clean(t, f, 0)
	})
	t.Run("no container ID", func(t *testing.T) {
		f := newSharedImageIndexFixture(t, 3)
		init := sharedImageTestInit
		init.ContainerID = ""
		if code, err := f.cmd.publishFirst(t.Context(), 0, 1, policy, init); err != nil || code != sharedProductOK {
			t.Fatalf("publish: %d %v", code, err)
		}
		if len(f.fakes[sharedImageCommand].requests) != 0 || len(f.resolver.calls) != 0 {
			t.Fatal("image index built without a container ID")
		}
	})
}

// TestSharedProductImageUncertain: an UNCERTAIN key is reconciled by
// INSPECT (physically applied: counted; not applied: retried by nothing,
// the set is discarded); one INSPECT cannot settle keeps the set charged,
// never sealed or reclaimed, and the node Degraded.
func TestSharedProductImageUncertain(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	t.Run("applied", func(t *testing.T) {
		f := newSharedImageIndexFixture(t, 4)
		f.kernel.uncertain, f.kernel.applied = 2, true
		code, err := f.cmd.publishFirst(t.Context(), 0, 1, policy, sharedImageTestInit)
		if err != nil || code != sharedProductOK {
			t.Fatalf("publish: %d %v", code, err)
		}
		// The KEYS command stopped at the uncertain key: its run reported
		// UNCERTAIN, so the set is discarded (no partial seal).
		ops := sharedImageOps(f.fakes[sharedImageCommand].requests)
		if fmt.Sprint(ops) != fmt.Sprint([]uint32{sharedImageBegin, sharedImageKeys, sharedImageInspect, sharedImageAbort, sharedImageDelete, sharedImageReclaim}) {
			t.Fatalf("ops %v", ops)
		}
		if len(f.kernel.keys) != 0 || f.kernel.state[0].Reserved != 0 {
			t.Fatalf("left %d keys %+v", len(f.kernel.keys), f.kernel.state[0])
		}
		if err := f.cmd.image.health(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unsettled", func(t *testing.T) {
		f := newSharedImageIndexFixture(t, 4)
		f.kernel.uncertain, f.kernel.inspectRefused = 3, true
		if code, err := f.cmd.publishFirst(t.Context(), 0, 1, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
			t.Fatalf("publish without an index: %d %v", code, err)
		}
		d := f.kernel.state[0].Descriptors[0]
		if d.PendingSequence == 0 || d.Phase != sharedImageBuilding || f.kernel.state[0].Reserved != 4 {
			t.Fatalf("uncertain set not retained charged: %+v", f.kernel.state[0])
		}
		for _, op := range sharedImageOps(f.fakes[sharedImageCommand].requests) {
			if op == sharedImageSeal || op == sharedImageReclaim {
				t.Fatalf("uncertain set sealed or reclaimed: %v", sharedImageOps(f.fakes[sharedImageCommand].requests))
			}
		}
		if err := f.cmd.image.health(); !errors.Is(err, errSharedImageUncertain) {
			t.Fatalf("health %v, want Degraded (uncertain)", err)
		}
		// Reconciled later (the next build of the slot discards first).
		f.kernel.inspectRefused = false
		if err := f.cmd.image.teardown(t.Context(), 0); err != nil {
			t.Fatal(err)
		}
		if len(f.kernel.keys) != 0 || f.kernel.state[0].Reserved != 0 {
			t.Fatalf("left %d keys %+v", len(f.kernel.keys), f.kernel.state[0])
		}
	})
}

// TestSharedProductImageHealthMismatch: any ledger vs kernel count
// difference is Degraded.
func TestSharedProductImageHealthMismatch(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	policy, _ := sharedCompiledTestPolicy(t)
	if code, err := f.cmd.publishFirst(t.Context(), 0, 1, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
		t.Fatalf("publish: %d %v", code, err)
	}
	f.kernel.mu.Lock()
	f.kernel.state[0].Descriptors[0].Present--
	f.kernel.mu.Unlock()
	if err := f.cmd.image.health(); !errors.Is(err, ErrSharedImageLedger) {
		t.Fatalf("health %v, want a ledger mismatch", err)
	}
	f.kernel.mu.Lock()
	f.kernel.state[0].Descriptors[0].Present++
	f.kernel.state[1].Descriptors[1] = sharedImageDescriptor{Phase: sharedImageBuilding, Present: 1}
	f.kernel.mu.Unlock()
	if err := f.cmd.image.health(); !errors.Is(err, ErrSharedImageLedger) {
		t.Fatalf("health %v, want the unaccounted slot 1 cell", err)
	}
	var reporter sharedImageReporter = &productRoutePublisher{cmd: f.cmd}
	if err := reporter.imageHealth(); err == nil || !strings.Contains(err.Error(), "image index") {
		t.Fatalf("live health %v", err)
	}
}

// TestSharedProductImageHealthRace (review M5): health while a build is
// between a kernel KEYS command and its ledger record, and concurrently
// with publish/recycle cycles, reports no integrity fault; a slot that is
// quiescent again is compared.
func TestSharedProductImageHealthRace(t *testing.T) {
	f := newSharedImageIndexFixture(t, 20)
	policy, _ := sharedCompiledTestPolicy(t)
	var during []error
	f.fakes[sharedImageCommand].respond = func(request []byte) uint32 {
		code := f.kernel.command(request)
		if binary.LittleEndian.Uint32(request[sharedProductHeaderBytes+16:]) == sharedImageKeys {
			// The kernel holds the keys; the ledger does not yet.
			during = append(during, f.cmd.image.health())
		}
		return code
	}
	if code, err := f.cmd.publishFirst(t.Context(), 1, 0xc0, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
		t.Fatalf("publish: %d %v", code, err)
	}
	if len(during) != 2 || errors.Join(during...) != nil {
		t.Fatalf("health during the build: %v", during)
	}
	f.kernel.mu.Lock()
	f.kernel.state[1].Descriptors[0].Present--
	f.kernel.mu.Unlock()
	if err := f.cmd.image.health(); !errors.Is(err, ErrSharedImageLedger) {
		t.Fatalf("quiescent health %v, want a ledger mismatch", err)
	}
	f.kernel.mu.Lock()
	f.kernel.state[1].Descriptors[0].Present++
	f.kernel.mu.Unlock()

	f.fakes[sharedImageCommand].respond = f.kernel.command
	done := make(chan struct{})
	faults := make(chan error, 1)
	go func() {
		defer close(faults)
		for {
			select {
			case <-done:
				return
			default:
			}
			if err := f.cmd.image.health(); err != nil {
				faults <- err
				return
			}
		}
	}()
	for range 20 {
		if code, err := f.cmd.recycle(t.Context(), 1); err != nil || code != sharedProductOK {
			t.Fatalf("recycle: %d %v", code, err)
		}
		if code, err := f.cmd.publishFirst(t.Context(), 1, 0xc0, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
			t.Fatalf("publish: %d %v", code, err)
		}
	}
	close(done)
	if err := <-faults; err != nil {
		t.Fatalf("health during publish/recycle cycles: %v", err)
	}
}

// TestSharedContainerIDValidation: Bind accepts only a containerd
// identifier; the policy predicate scan finds FromImage in rules and
// exceptions.
func TestSharedContainerIDValidation(t *testing.T) {
	for id, ok := range map[string]bool{
		strings.Repeat("ab", 32): true, "c0ffee": true, "a.b_c-d": true,
		"": false, "-a": false, "a-": false, "a..b": false, "a/b": false, strings.Repeat("a", 77): false,
	} {
		if ValidSharedContainerID(id) != ok {
			t.Errorf("ValidSharedContainerID(%q) != %v", id, ok)
		}
	}
	n := &NodeEnforcer{bindings: map[uint64]*BindingSession{}}
	if _, err := n.Bind(t.Context(), SharedBindingConfig{CgroupID: 1, InitHostPID: 1, ContainerID: "a/b", Acquire: func(context.Context) (BindingLease, error) { return nil, nil }}); err == nil || !strings.Contains(err.Error(), "containerd identifier") {
		t.Fatalf("invalid container ID bound: %v", err)
	}
	yes := true
	p := sharedTestSourcePolicy("p", "1", "app")
	if sharedPolicyUsesImage(p) || sharedPolicyUsesImage(nil) {
		t.Fatal("no FromImage predicate found one")
	}
	p.Rules[0].Except = append(p.Rules[0].Except, fullpolicy.Exception{Actor: fullpolicy.Actor{FromImage: &yes}})
	if !sharedPolicyUsesImage(p) {
		t.Fatal("exception FromImage missed")
	}
}

// TestSharedProductImageSourcePins pins the PREPARE/FREE image lifetime in
// the product publisher and the image command's shape.
func TestSharedProductImageSourcePins(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return squashSpace(string(raw))
	}
	publisher := read("bpf/opaque_real_owner_product_publisher.h")
	image := read("bpf/opaque_real_owner_product_image.h")
	snapshot := read("../full/shared_snapshot.h")
	for _, pin := range []struct {
		name, source, text string
		count              int
	}{
		// Every FREE transition of a product record releases its image
		// reference in the same locked transition: the drop's reclaim is
		// the only one (abort, withdraw, recycle, drop_retired and the
		// revision's drops all go through real_owner_snapshot_drop).
		{"drop reclaims through the image release", publisher, "se_image_snapshot_reclaim_locked( images, &binding->state, real_owner_record(record))", 1},
		{"no reclaim without release", publisher, "se_snapshot_reclaim_locked(", 0},
		{"PREPARE references (first and revision)", publisher, "se_image_snapshot_prepare_locked(", 2},
		{"refused PREPARE counted", publisher, "real_owner_image_witness(SE_IMAGE_CLASS_PREPARE_REFUSED);", 2},
		{"refused first PREPARE undoes the open", publisher, "b->records[0] = (struct se_snapshot){}; real_owner_binding_clear_locked(b);", 1},
		{"command authenticated", image, "if (!r || !real_owner_cmd_authenticate(&r->header)) return OPAQUE_REAL_CMD_AUTH;", 1},
		{"handle is the consumed sequence", image, "__u64 sequence = r->header.sequence;", 1},
		{"keys through bpf_loop", image, "bpf_loop(count, real_owner_image_step, 0, 0);", 1},
		{"uncertain counted", image, "SE_IMAGE_CLASS_INSERT_UNCERTAIN : SE_IMAGE_CLASS_DELETE_UNCERTAIN);", 1},
		{"metadata image validity", snapshot, "!m->image_handle != !m->image_dev || (m->image_dev >> 20) ||", 1},
	} {
		if got := strings.Count(pin.source, squashSpace(pin.text)); got != pin.count {
			t.Errorf("%s: %d occurrences, want %d", pin.name, got, pin.count)
		}
	}
	if !regexp.MustCompile(`structse_snapshot_metadata\{[^}]*__u32image_dev;__u32exec_map_flags,exec_map_reserved;\};`).MatchString(snapshot) {
		t.Error("se_snapshot_metadata does not end with image_dev, exec_map_flags, exec_map_reserved")
	}
}

// TestSharedProductConstants (review M8, M7): a product object is admitted
// only with se_image_ovl_layout (4 bytes) and se_verdict_load_epoch (8
// bytes) set; every collection load gets a fresh nonzero epoch.
func TestSharedProductConstants(t *testing.T) {
	if err := validateSharedProductConstants(sharedProductFakeManifest()); err != nil {
		t.Fatal(err)
	}
	for name, constants := range map[string]map[string]uint32{
		"none":         nil,
		"no layout":    {sharedImageFmodeBackingConstant: 4, sharedVerdictLoadEpochConstant: 8},
		"no epoch":     {sharedImageOverlayLayoutConstant: 4, sharedImageFmodeBackingConstant: 4},
		"32-bit epoch": {sharedImageOverlayLayoutConstant: 4, sharedImageFmodeBackingConstant: 4, sharedVerdictLoadEpochConstant: 4},
		"no backing":   {sharedImageOverlayLayoutConstant: 4, sharedVerdictLoadEpochConstant: 8},
	} {
		r := sharedProductFakeManifest()
		r.Constants = constants
		if err := validateSharedProductConstants(r); err == nil || !strings.Contains(err.Error(), "native constant") {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	first, err := sharedImageOverlayConstants()
	if err != nil {
		t.Fatal(err)
	}
	second, err := sharedImageOverlayConstants()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := first[sharedImageOverlayLayoutConstant].(uint32); !ok {
		t.Fatalf("layout %T, want uint32", first[sharedImageOverlayLayoutConstant])
	}
	a, ok1 := first[sharedVerdictLoadEpochConstant].(uint64)
	b, ok2 := second[sharedVerdictLoadEpochConstant].(uint64)
	if !ok1 || !ok2 || a == 0 || b == 0 || a == b {
		t.Fatalf("load epochs %#x %#x, want two distinct nonzero uint64", a, b)
	}
}

// TestSharedProductImageBeginCancelled: a BEGIN the kernel ran while the
// caller's ctx ended leaves a BUILDING descriptor; build discards it at
// once, so cancelled builds never use up the slot's two descriptors, and a
// later build seals a set.
func TestSharedProductImageBeginCancelled(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	for scope := range uint64(3) {
		ctx, cancel := context.WithCancel(t.Context())
		f.fakes[sharedImageCommand].respond = func(r []byte) uint32 {
			code := f.kernel.command(r)
			if binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) == sharedImageBegin {
				cancel()
			}
			return code
		}
		if _, _, err := f.cmd.image.build(ctx, 0, 10+scope, sharedImageTestInit); !errors.Is(err, context.Canceled) {
			t.Fatalf("build %d cancelled during BEGIN: %v, want context.Canceled", scope, err)
		}
		cancel()
		f.kernel.mu.Lock()
		descriptors := f.kernel.state[0].Descriptors
		f.kernel.mu.Unlock()
		f.cmd.image.mu.Lock()
		tracked := len(f.cmd.image.slots)
		f.cmd.image.mu.Unlock()
		if descriptors != [2]sharedImageDescriptor{} || tracked != 0 {
			t.Fatalf("after cancelled build %d: descriptors %+v, %d slots tracked", scope, descriptors, tracked)
		}
	}
	f.fakes[sharedImageCommand].respond = f.kernel.command
	if handle, _, err := f.cmd.image.build(t.Context(), 0, 20, sharedImageTestInit); err != nil || handle == 0 {
		t.Fatalf("build after the cancelled ones: handle %d %v", handle, err)
	}
}

// TestSharedProductImageBeginDiscardFails: when the discard of a failed
// BEGIN's set fails as well, the set stays tracked and health reports it
// until the slot's next build discards it.
func TestSharedProductImageBeginDiscardFails(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	refuseAbort := true
	f.fakes[sharedImageCommand].respond = func(r []byte) uint32 {
		switch binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) {
		case sharedImageBegin:
			defer cancel()
		case sharedImageAbort:
			if refuseAbort {
				return sharedProductRetry
			}
		}
		return f.kernel.command(r)
	}
	if _, _, err := f.cmd.image.build(ctx, 0, 10, sharedImageTestInit); !errors.Is(err, context.Canceled) {
		t.Fatalf("build cancelled during BEGIN: %v, want context.Canceled", err)
	}
	if err := f.cmd.image.health(); err == nil {
		t.Fatal("undiscarded set of a failed BEGIN not reported by health")
	}
	f.cmd.image.mu.Lock()
	tracked := f.cmd.image.slots[0]
	f.cmd.image.mu.Unlock()
	if tracked == nil || tracked.handle == 0 {
		t.Fatalf("undiscarded set not tracked: %+v", tracked)
	}
	refuseAbort = false
	if handle, _, err := f.cmd.image.build(t.Context(), 0, 20, sharedImageTestInit); err != nil || handle == 0 || handle == tracked.handle {
		t.Fatalf("next build: handle %d %v, want a new set", handle, err)
	}
	if err := f.cmd.image.health(); err != nil {
		t.Fatalf("health after the retry: %v", err)
	}
}

// TestSharedProductImageReserveFailureDiscardFails: the ledger refuses the
// set BEGIN made (here: more keys than the per-binding quota) and its
// discard fails too (ABORT errors). The set stays tracked with a fault, so
// health reports it, and the slot's next build discards it first.
func TestSharedProductImageReserveFailureDiscardFails(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	x := f.cmd.image
	ledger, err := newSharedImageLedger(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	x.ledger = ledger
	abortFails := true
	f.fakes[sharedImageCommand].respond = func(r []byte) uint32 {
		if abortFails && binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) == sharedImageAbort {
			return sharedProductInvariant
		}
		return f.kernel.command(r)
	}
	if _, _, err := x.build(t.Context(), 0, 10, sharedImageTestInit); !errors.Is(err, ErrSharedImageLedger) {
		t.Fatalf("build over the ledger quota: %v", err)
	}
	x.mu.Lock()
	tracked := x.slots[0]
	x.mu.Unlock()
	if tracked == nil {
		t.Fatal("set of a failed reserve whose discard failed is not tracked")
	}
	if err := x.health(); err == nil {
		t.Fatal("undiscarded set of a failed reserve not reported by health")
	}
	abortFails = false
	x.ledger, _ = newSharedImageLedger(16, 16)
	if handle, _, err := x.build(t.Context(), 0, 20, sharedImageTestInit); err != nil || handle == 0 {
		t.Fatalf("next build: handle %d %v", handle, err)
	}
	if err := x.health(); err != nil {
		t.Fatalf("health after the next build: %v", err)
	}
}

// TestSharedProductImageHealthDescriptorWithoutLedgerEntry: a quiescent
// slot with a BUILDING descriptor that no ledger entry accounts for (no key
// present yet, so the present counts agree) is reported.
func TestSharedProductImageHealthDescriptorWithoutLedgerEntry(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	f.kernel.mu.Lock()
	f.kernel.state[0].Descriptors[0] = sharedImageDescriptor{Scope: 10, Handle: 7, Expected: 3, Phase: sharedImageBuilding}
	f.kernel.mu.Unlock()
	if err := f.cmd.image.health(); !errors.Is(err, ErrSharedImageLedger) {
		t.Fatalf("BUILDING descriptor without a ledger entry: health %v", err)
	}
}

// TestSharedProductImageRecycleReclaimFails: a recycle whose image discard
// fails (RECLAIM errors after the exact deletes) keeps the set charged and
// reports it (Degraded) until the slot's next publication discards it.
func TestSharedProductImageRecycleReclaimFails(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	policy, _ := sharedCompiledTestPolicy(t)
	if code, err := f.cmd.publishFirst(t.Context(), 1, 0xc0, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
		t.Fatalf("publish: %d %v", code, err)
	}
	reclaimFails := true
	f.fakes[sharedImageCommand].respond = func(r []byte) uint32 {
		if reclaimFails && binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) == sharedImageReclaim {
			return sharedProductInvariant
		}
		return f.kernel.command(r)
	}
	if code, err := f.cmd.recycle(t.Context(), 1); err != nil || code != sharedProductOK {
		t.Fatalf("recycle: %d %v", code, err)
	}
	if err := f.cmd.image.health(); err == nil {
		t.Fatal("image set of a recycle whose RECLAIM failed not reported by health")
	}
	reclaimFails = false
	if code, err := f.cmd.publishFirst(t.Context(), 1, 0xc1, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
		t.Fatalf("next publish: %d %v", code, err)
	}
	if err := f.cmd.image.health(); err != nil {
		t.Fatalf("health after the next publish: %v", err)
	}
}

// TestSharedProductImageDeleteDeadline (the reviewer's reproducer): a
// teardown DELETE that the kernel runs (16 of 17 keys) but whose call
// returns after the teardown deadline. The next build derives what was
// deleted from the kernel's count, deletes the last key and reuses the
// slot.
func TestSharedProductImageDeleteDeadline(t *testing.T) {
	f := newSharedImageIndexFixture(t, 17)
	x := f.cmd.image
	if _, _, err := x.build(t.Context(), 0, 10, sharedImageTestInit); err != nil {
		t.Fatal(err)
	}
	run := x.run
	x.run = func(ctx context.Context, name string, body []byte) (uint32, error) {
		if binary.LittleEndian.Uint32(body[16:]) == sharedImageDelete {
			f.fakes[sharedImageCommand].respond = func(r []byte) uint32 {
				code := f.kernel.command(r)
				<-ctx.Done()
				return code
			}
		}
		return run(ctx, name, body)
	}
	if err := x.teardown(t.Context(), 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline, got %v", err)
	}
	x.run = run
	f.fakes[sharedImageCommand].respond = f.kernel.command
	f.kernel.mu.Lock()
	present := f.kernel.state[0].Descriptors[0].Present
	f.kernel.mu.Unlock()
	if s := x.slots[0]; s == nil || present != 1 || s.inserted != 17 {
		t.Fatalf("after the late DELETE: present %d, set %+v", present, s)
	}
	if _, _, err := x.build(t.Context(), 0, 20, sharedImageTestInit); err != nil {
		t.Fatalf("rebuild after timeout: %v", err)
	}
	if err := x.health(); err != nil {
		t.Fatalf("health after the rebuild: %v", err)
	}
}

// failNextLookup fails the next state read once armed.
type failNextLookup struct {
	sharedBytesMap
	armed atomic.Bool
}

func (m *failNextLookup) LookupBytes(k interface{}) ([]byte, error) {
	if m.armed.CompareAndSwap(true, false) {
		return nil, errors.New("lookup failed")
	}
	return m.sharedBytesMap.LookupBytes(k)
}

// TestSharedProductImageDeleteNotReadBack: a DELETE the kernel ran (16 of
// 17 keys) returns an error, and the read-back after it fails too, so
// nothing is recorded. The next build reconciles the batch from the
// kernel's present count (not a local tally) and reuses the slot.
func TestSharedProductImageDeleteNotReadBack(t *testing.T) {
	f := newSharedImageIndexFixture(t, 17)
	x := f.cmd.image
	if _, _, err := x.build(t.Context(), 0, 10, sharedImageTestInit); err != nil {
		t.Fatal(err)
	}
	m := &failNextLookup{sharedBytesMap: x.bindings}
	x.bindings = m
	run := x.run
	lost := errors.New("reply lost")
	x.run = func(ctx context.Context, name string, body []byte) (uint32, error) {
		code, err := run(ctx, name, body)
		if binary.LittleEndian.Uint32(body[16:]) == sharedImageDelete {
			m.armed.Store(true)
			return code, lost
		}
		return code, err
	}
	if err := x.teardown(t.Context(), 0); err == nil {
		t.Fatal("teardown of a DELETE not read back succeeded")
	}
	x.run = run
	f.kernel.mu.Lock()
	present := f.kernel.state[0].Descriptors[0].Present
	f.kernel.mu.Unlock()
	if present != 1 {
		t.Fatalf("after the DELETE: present %d", present)
	}
	if _, _, err := x.build(t.Context(), 0, 20, sharedImageTestInit); err != nil {
		t.Fatalf("rebuild after the lost read-back: %v", err)
	}
	if err := x.health(); err != nil {
		t.Fatalf("health after the rebuild: %v", err)
	}
}

// faultImageSlot0 builds slot 0 and fails its teardown once (ABORT
// refused with INVARIANT): the set stays tracked with a fault.
func faultImageSlot0(t *testing.T, f *sharedImageIndexFixture) *productImageSlot {
	t.Helper()
	x := f.cmd.image
	if _, _, err := x.build(t.Context(), 0, 10, sharedImageTestInit); err != nil {
		t.Fatal(err)
	}
	f.fakes[sharedImageCommand].respond = func(r []byte) uint32 {
		if binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) == sharedImageAbort {
			return sharedProductInvariant
		}
		return f.kernel.command(r)
	}
	if err := x.teardown(t.Context(), 0); err == nil {
		t.Fatal("teardown with a failing ABORT succeeded")
	}
	f.fakes[sharedImageCommand].respond = f.kernel.command
	x.mu.Lock()
	defer x.mu.Unlock()
	s := x.slots[0]
	if s == nil || s.fault == nil {
		t.Fatalf("set after the failed teardown: %+v", s)
	}
	return s
}

// assertImageSlot0Free: the set was discarded and forgotten.
func assertImageSlot0Free(t *testing.T, f *sharedImageIndexFixture) {
	t.Helper()
	x := f.cmd.image
	x.mu.Lock()
	tracked := len(x.slots)
	x.mu.Unlock()
	f.kernel.mu.Lock()
	descriptors := f.kernel.state[0].Descriptors
	f.kernel.mu.Unlock()
	if tracked != 0 || descriptors != [2]sharedImageDescriptor{} {
		t.Fatalf("after the retry: %d tracked, %+v", tracked, descriptors)
	}
	if err := x.health(); err != nil {
		t.Fatalf("health after the retry: %v", err)
	}
}

// TestSharedProductImageHealthOnlyReads: with a faulted set whose ABORT
// would hang, health reports the fault at once and sends no kernel command;
// the next retry heals it.
func TestSharedProductImageHealthOnlyReads(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	x := f.cmd.image
	faultImageSlot0(t, f)
	run := x.run
	var commands atomic.Int32
	x.run = func(ctx context.Context, name string, body []byte) (uint32, error) {
		commands.Add(1)
		<-ctx.Done()
		return 0, ctx.Err()
	}
	start := time.Now()
	err := x.health()
	took := time.Since(start)
	x.run = run
	if err == nil || commands.Load() != 0 || took > time.Second {
		t.Fatalf("health: %v after %v, %d kernel commands", err, took, commands.Load())
	}
	f.cmd.retryImages(t.Context())
	assertImageSlot0Free(t, f)
}

// TestSharedProductImageRetryTicker: the publisher's image retry heals a
// faulted set with no stage or build, and Close joins it.
func TestSharedProductImageRetryTicker(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	faultImageSlot0(t, f)
	p := newProductRoutePublisher(f.cmd, nil)
	p.startImageRetry(f.cmd, 10*time.Millisecond)
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.cmd.image.mu.Lock()
		tracked := len(f.cmd.image.slots)
		f.cmd.image.mu.Unlock()
		if tracked == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the retry ticker never discarded the faulted set")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	assertImageSlot0Free(t, f)
}

// TestSharedProductImageFaultedSetReferencedClears: a faulted set (its
// teardown failed) that a snapshot record references is a publication's:
// the next retry finds it referenced and clears the fault, so health heals
// and sealed() returns it.
func TestSharedProductImageFaultedSetReferencedClears(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	x := f.cmd.image
	s := faultImageSlot0(t, f)
	f.kernel.mu.Lock()
	f.kernel.state[0].Descriptors[0].References++ // the publication
	f.kernel.mu.Unlock()
	f.cmd.retryImages(t.Context())
	x.mu.Lock()
	fault := s.fault
	x.mu.Unlock()
	if fault != nil {
		t.Fatalf("referenced set after the retry: fault %v", fault)
	}
	if err := x.health(); err != nil {
		t.Fatalf("health: %v", err)
	}
	if got, _ := x.sealed(0, 10); got != s.handle {
		t.Fatalf("sealed handle %d, want %d", got, s.handle)
	}
}

// TestSharedProductRecycleWaitsForPublish: a recycle of a slot whose first
// publication is still building its image set (its second KEYS held) sends
// nothing until that publication is done, then frees the slot: one writer
// per slot. No fault, and nothing is left held.
func TestSharedProductRecycleWaitsForPublish(t *testing.T) {
	f := newSharedImageIndexFixture(t, 40)
	policy, _ := sharedCompiledTestPolicy(t)
	recycling := make(chan struct{})
	f.fakes["opaque_real_route_recycle"].respond = func(r []byte) uint32 {
		close(recycling)
		return f.kernel.recycle(r)
	}
	x := f.cmd.image
	run := x.run
	keysHeld, keysGo := make(chan struct{}), make(chan struct{})
	keys := 0
	x.run = func(ctx context.Context, name string, body []byte) (uint32, error) {
		if binary.LittleEndian.Uint32(body[16:]) == sharedImageKeys {
			if keys++; keys == 2 {
				close(keysHeld)
				<-keysGo
			}
		}
		return run(ctx, name, body)
	}
	type result struct {
		code uint32
		err  error
	}
	published, recycled := make(chan result, 1), make(chan result, 1)
	go func() {
		code, err := f.cmd.publishFirst(t.Context(), 0, 0xc0, policy, sharedImageTestInit)
		published <- result{code, err}
	}()
	<-keysHeld
	go func() {
		code, err := f.cmd.recycle(t.Context(), 0)
		recycled <- result{code, err}
	}()
	select {
	case <-recycling:
		t.Error("the recycle ran during the publication")
	case <-time.After(100 * time.Millisecond):
	}
	close(keysGo)
	if r := <-published; r.err != nil || r.code != sharedProductOK {
		t.Errorf("publish: %+v", r)
	}
	if r := <-recycled; r.err != nil || r.code != sharedProductOK {
		t.Errorf("recycle: %+v", r)
	}
	f.kernel.mu.Lock()
	published0 := f.kernel.published
	f.kernel.mu.Unlock()
	if len(published0) != 1 || published0[0].handle == 0 {
		t.Errorf("published %+v, want one image set", published0)
	}
	assertImageSlot0Free(t, f)
}

// holdSlot0 runs the retry of slot 0's faulted set and holds it in its
// ABORT, with the slot's lock; the returned func lets it finish.
func holdSlot0(t *testing.T, f *sharedImageIndexFixture) func() {
	t.Helper()
	faultImageSlot0(t, f)
	x := f.cmd.image
	run := x.run
	held, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	x.run = func(ctx context.Context, name string, body []byte) (uint32, error) {
		once.Do(func() { close(held); <-release })
		return run(ctx, name, body)
	}
	p := newProductRoutePublisher(f.cmd, nil)
	p.startImageRetry(f.cmd, time.Millisecond)
	go func() {
		defer close(done)
		<-release
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			x.mu.Lock()
			tracked := len(x.slots)
			x.mu.Unlock()
			if tracked == 0 {
				break
			}
		}
		_ = p.Close()
	}()
	<-held
	return func() { close(release); <-done }
}

// TestSharedProductSlotLockCancelled: publishFirst, revise and recycle of a
// slot whose faulted set the ticker is discarding return when their context
// ends, and send no command.
func TestSharedProductSlotLockCancelled(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	for name, op := range map[string]func(context.Context, *productCommander) error{
		"publishFirst": func(ctx context.Context, c *productCommander) error {
			_, err := c.publishFirst(ctx, 0, 0xc0, policy, sharedImageTestInit)
			return err
		},
		"revise": func(ctx context.Context, c *productCommander) error {
			_, err := c.revise(ctx, 0, 0xc0, policy)
			return err
		},
		"recycle": func(ctx context.Context, c *productCommander) error {
			_, err := c.recycle(ctx, 0)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSharedImageIndexFixture(t, 3)
			finish := holdSlot0(t, f)
			sent := func() int {
				return len(f.fakes["opaque_real_policy_stage"].requests) + len(f.fakes["opaque_real_route_publish"].requests) + len(f.fakes["opaque_real_route_recycle"].requests)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- op(ctx, f.cmd) }()
			select {
			case err := <-done:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("while the slot was held: %v, want its deadline", err)
				}
				finish()
			case <-time.After(2 * time.Second):
				t.Error("still waiting for the slot after its context ended")
				finish()
				<-done
			}
			if n := sent(); n != 0 {
				t.Errorf("%d commands sent", n)
			}
			assertImageSlot0Free(t, f)
		})
	}
}

// TestSharedProductRetrySkipsBusySlot: the retry of a faulted set skips a
// slot whose lock is held, at once, and heals it once the lock is free.
func TestSharedProductRetrySkipsBusySlot(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	faultImageSlot0(t, f)
	before := len(f.fakes[sharedImageCommand].requests)
	unlock, err := f.cmd.lockSlot(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	f.cmd.retryImages(t.Context())
	if n := len(f.fakes[sharedImageCommand].requests) - before; n != 0 {
		t.Errorf("the retry sent %d commands on a busy slot", n)
	}
	unlock()
	f.cmd.retryImages(t.Context())
	assertImageSlot0Free(t, f)
}

// TestSharedProductPublishIgnoresOtherSlotsFault: the publication of a
// healthy slot never cleans another slot's faulted set, whose commands here
// would use up its deadline.
func TestSharedProductPublishIgnoresOtherSlotsFault(t *testing.T) {
	f := newSharedImageIndexFixture(t, 3)
	policy, _ := sharedCompiledTestPolicy(t)
	s := faultImageSlot0(t, f)
	x := f.cmd.image
	run := x.run
	x.run = func(ctx context.Context, name string, body []byte) (uint32, error) {
		if binary.LittleEndian.Uint32(body[20:]) == 0 {
			t.Error("a command on the faulted slot 0")
			<-ctx.Done()
			return 0, ctx.Err()
		}
		return run(ctx, name, body)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if code, err := f.cmd.publishFirst(ctx, 1, 0xc1, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
		t.Fatalf("publish of slot 1: %d %v", code, err)
	}
	if s.fault == nil {
		t.Error("slot 0 is no longer faulted")
	}
}

// TestSharedProductCleanupErrorIdentity: a failed cleanup (the image set's
// ABORT or RECLAIM answers RETRY) never makes a publication's terminal
// result retryable, nor replaces its refusal code.
func TestSharedProductCleanupErrorIdentity(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	setup := func(t *testing.T) *sharedImageIndexFixture {
		f := newSharedImageIndexFixture(t, 3)
		f.fakes[sharedImageCommand].respond = func(r []byte) uint32 {
			switch binary.LittleEndian.Uint32(r[sharedProductHeaderBytes+16:]) {
			case sharedImageAbort, sharedImageReclaim:
				return sharedProductRetry
			}
			return f.kernel.command(r)
		}
		return f
	}
	t.Run("stage refused", func(t *testing.T) {
		f := setup(t)
		f.fakes["opaque_real_policy_stage"].respond = func([]byte) uint32 { return sharedProductRefused }
		_, err := f.cmd.publishFirst(t.Context(), 0, 0xc0, policy, sharedImageTestInit)
		if err == nil || errors.Is(err, ErrSharedRetryableRefusal) || !strings.Contains(err.Error(), "cleanup: ") {
			t.Fatalf("publish: %v, want a terminal error with the cleanup as text", err)
		}
		if err := f.cmd.image.health(); err == nil {
			t.Error("the failed cleanup is not reported by health")
		}
	})
	t.Run("publish refused", func(t *testing.T) {
		f := setup(t)
		f.kernel.publishCode = sharedProductRefused
		code, err := f.cmd.publishFirst(t.Context(), 0, 0xc0, policy, sharedImageTestInit)
		if err != nil || code != sharedProductRefused {
			t.Fatalf("publish: %d %v, want REFUSED", code, err)
		}
		if err := f.cmd.image.health(); err == nil {
			t.Error("the failed cleanup is not reported by health")
		}
	})
	t.Run("publish undo failed", func(t *testing.T) {
		f := setup(t)
		f.kernel.publishCode = sharedProductInvariant // the route reads back FREE
		code, err := f.cmd.publishFirst(t.Context(), 0, 0xc0, policy, sharedImageTestInit)
		if err != nil || code != sharedProductInvariant {
			t.Fatalf("publish: %d %v, want INVARIANT", code, err)
		}
	})
}

// TestSharedProductEarlierSetUsesCallersContext: the cleanup of an image set
// the operation did not create (a faulted earlier set before a first
// publication, the published set of a recycle) ends with the caller's
// context instead of running for sharedTeardownTimeout, and is not tried
// again. The set stays faulted and the ticker's retry frees it.
func TestSharedProductEarlierSetUsesCallersContext(t *testing.T) {
	policy, _ := sharedCompiledTestPolicy(t)
	for name, tc := range map[string]struct {
		setup func(*testing.T, *sharedImageIndexFixture)
		op    func(context.Context, *productCommander) error
		want  error
	}{
		"publishFirst": {
			setup: func(t *testing.T, f *sharedImageIndexFixture) { faultImageSlot0(t, f) },
			op: func(ctx context.Context, c *productCommander) error {
				_, err := c.publishFirst(ctx, 0, 0xc0, policy, sharedImageTestInit)
				return err
			},
			want: context.DeadlineExceeded,
		},
		"recycle": {
			setup: func(t *testing.T, f *sharedImageIndexFixture) {
				if code, err := f.cmd.publishFirst(t.Context(), 0, 0xc0, policy, sharedImageTestInit); err != nil || code != sharedProductOK {
					t.Fatalf("publish: %d %v", code, err)
				}
			},
			op: func(ctx context.Context, c *productCommander) error {
				code, err := c.recycle(ctx, 0)
				if err == nil && code != sharedProductOK {
					err = fmt.Errorf("recycle code %d", code)
				}
				return err // the route is recycled: only the set is left
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSharedImageIndexFixture(t, 3)
			tc.setup(t, f)
			x := f.cmd.image
			run := x.run
			live := 0 // image commands sent under a context that had not ended
			x.run = func(ctx context.Context, _ string, _ []byte) (uint32, error) {
				if ctx.Err() == nil {
					live++
				}
				<-ctx.Done() // the kernel never answers
				return 0, ctx.Err()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			start := time.Now()
			err := tc.op(ctx, f.cmd)
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("returned after %v, its deadline was 100ms", took)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
			if live != 1 {
				t.Errorf("%d cleanup attempts, want 1", live)
			}
			if err := x.health(); err == nil {
				t.Error("the set left behind is not reported by health")
			}
			x.run = run
			f.cmd.retryImages(t.Context())
			assertImageSlot0Free(t, f)
		})
	}
}
