// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	specs "github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/oci"
)

// The shared image metadata: the product gadget.yaml and the packaged
// attach declaration, merged in this order.
var (
	//go:embed candidate/gadget.yaml
	sharedCandidateGadgetYAMLData []byte
	//go:embed bpf/opaque_real_owner_child_candidate.programs.yaml
	sharedCandidatePackagingData []byte
)

// Media types of a gadget image.
const (
	sharedImageConfigMediaType  = "application/vnd.gadget.config.v1+yaml"
	sharedImageProgramMediaType = "application/vnd.gadget.ebpf.program.v1+binary"
)

// sharedImageMetadata is a shared image's gadget.yaml for elf: the product
// metadata merged with overlays (the diagnostic twins' only), its packaging
// for the object (sharedPackagingForObject), the geometry annotations of
// profile and, once the verdict emitter landed, the event ABI. Stage 1 (D1):
// no failure-frame attach_to target, so the metadata is the same for every
// kernel. yaml.Marshal sorts the keys, so the bytes are a function of the
// inputs and this source.
func sharedImageMetadata(elf []byte, profile SharedProfile, overlays ...[]byte) ([]byte, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(elf))
	if err != nil {
		return nil, fmt.Errorf("candidate object: %w", err)
	}
	files := append([][]byte{sharedCandidateGadgetYAMLData, sharedCandidatePackagingData}, overlays...)
	merged := viper.New()
	merged.SetConfigType("yaml")
	for k, data := range files {
		read := merged.MergeConfig
		if k == 0 {
			read = merged.ReadConfig
		}
		if err := read(bytes.NewReader(data)); err != nil {
			return nil, fmt.Errorf("candidate metadata %d: %w", k, err)
		}
	}
	shape := sharedObjectShapeOf(spec)
	merged, err = sharedPackagingForObject(merged, shape)
	if err != nil {
		return nil, err
	}
	// The live class change (K1-K3): advertised exactly when the object
	// carries its map and census command. Objects without them get the
	// same metadata as before.
	classChange, err := sharedClassChangeShape(shape)
	if err != nil {
		return nil, err
	}
	if classChange != "" {
		merged.Set("annotations."+SharedClassChangeAnnotation, classChange)
	}
	for key, value := range sharedGeometryAnnotations(profile) {
		merged.Set(key, value)
	}
	if sharedVerdictEmitterLanded {
		merged.Set("annotations."+SharedEventABIAnnotation, SharedEventABIVersion)
	}
	return yaml.Marshal(merged.AllSettings())
}

// pushSharedManifest pushes the gadget manifest of elf with metadata into
// store: a config blob (metadata), the object as the eBPF program layer and a
// manifest over them. Nothing else is written (no annotations, no
// timestamps), so the manifest digest is a pure function of (elf, metadata).
// Blobs already in store are reused. It returns the manifest descriptor with
// its platform, linux/arch (the platform is in the index entry, not in the
// manifest).
func pushSharedManifest(ctx context.Context, store oras.Target, elf, metadata []byte, arch string) (ocispec.Descriptor, error) {
	config, err := pushSharedBlob(ctx, store, sharedImageConfigMediaType, metadata)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	layer, err := pushSharedBlob(ctx, store, sharedImageProgramMediaType, elf)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	manifest, err := json.Marshal(ocispec.Manifest{Versioned: specs.Versioned{SchemaVersion: 2}, Config: config, Layers: []ocispec.Descriptor{layer}})
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc, err := pushSharedBlob(ctx, store, ocispec.MediaTypeImageManifest, manifest)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc.Platform = &ocispec.Platform{Architecture: arch, OS: "linux"}
	return desc, nil
}

// pushSharedIndex pushes an image index holding manifests, in the given
// order, into store and returns its descriptor. Nothing else is written, so
// its digest is a pure function of the manifest descriptors.
func pushSharedIndex(ctx context.Context, store oras.Target, manifests ...ocispec.Descriptor) (ocispec.Descriptor, error) {
	index, err := json.Marshal(ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, Manifests: manifests})
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	return pushSharedBlob(ctx, store, ocispec.MediaTypeImageIndex, index)
}

// pushSharedBlob pushes data as media into store; a blob already there is
// reused.
func pushSharedBlob(ctx context.Context, store oras.Target, media string, data []byte) (ocispec.Descriptor, error) {
	desc := content.NewDescriptorFromBytes(media, data)
	if err := store.Push(ctx, desc, bytes.NewReader(data)); err != nil && !errors.Is(err, errdef.ErrAlreadyExists) {
		return desc, fmt.Errorf("push %s: %w", media, err)
	}
	return desc, nil
}

// pushSharedImage pushes the single-platform gadget image of elf with
// metadata into store: its manifest (pushSharedManifest) and an index holding
// that one manifest for linux/arch. Both digests are a pure function of (elf,
// metadata, arch). It returns the manifest descriptor (with its platform) and
// the index's.
func pushSharedImage(ctx context.Context, store oras.Target, elf, metadata []byte, arch string) (ocispec.Descriptor, ocispec.Descriptor, error) {
	manifest, err := pushSharedManifest(ctx, store, elf, metadata, arch)
	if err != nil {
		return ocispec.Descriptor{}, ocispec.Descriptor{}, err
	}
	index, err := pushSharedIndex(ctx, store, manifest)
	if err != nil {
		return ocispec.Descriptor{}, ocispec.Descriptor{}, err
	}
	return manifest, index, nil
}

// sharedProductImageRepository is the local name of the product images in
// an image archive (the node-agent tracers.tar). It is never pushed to a
// registry; like any short gadget image name it resolves under the IG
// default domain (oci.SplitIGDomain).
const sharedProductImageRepository = "enforce-exec-shared"

// sharedProductProfiles are the product object geometries, in pin order
// (build-product.sh PROFILES): name, per-binding TASK and WORK quota.
var sharedProductProfiles = []struct {
	Name       string
	Task, Work uint64
}{{"g19pkg64", 64, 8}, {"g19pkg128", 128, 32}, {"g19pkg256", 256, 32}, {"g19pkg512", 512, 16}}

// sharedProductImageProfile is the SharedProfile of the product q(task,
// work) object. Its geometry is compiled into the object and annotated on
// the image (two bindings, the product policy objects 4/0/0/0, 8 accepted
// UIDs, 2/1 inode facts, 128 image roots per binding, 8192 exit tombstones),
// as the attached product tests run it. The budget fields (CompileBytes 8 MiB,
// CompileConcurrency 2, TelemetryBytes 4096, RolloutBytes 4096,
// CandidateBytes 1 MiB, PossibleCPUs 64) are host-side runtime limits, not in
// the object or the image digests: these values are the qualification
// sizes. PossibleCPUs 64 is also the hard limit (Validate): a host with more
// possible CPUs is refused (ErrSharedNativeUnavailable, fail closed).
func sharedProductImageProfile(task, work uint64) SharedProfile {
	return SharedProfile{
		Version: SharedProfileVersion, Bindings: 2, PolicySlots: [4]uint64{4, 0, 0, 0},
		Tasks: 2 * task, Scratch: 2 * work, InodeFacts: 2, AcceptedUIDs: 8, Images: 2 * sharedImageLayersMax,
		CompileBytes: 8 << 20, CompileConcurrency: 2, TelemetryBytes: 4096, RolloutBytes: 4096, CandidateBytes: 1 << 20,
		PossibleCPUs:   64,
		PerBinding:     SharedQuota{Tasks: task, Scratch: work, InodeFacts: 1, AcceptedUIDs: 4, Images: sharedImageLayersMax},
		ExitTombstones: 8192,
	}
}

// sharedProductImageName is the local image reference of profile:
// enforce-exec-shared:<profile>. A product image is kernel-neutral (one CO-RE
// object per profile for every kernel).
func sharedProductImageName(profile string) string {
	return sharedProductImageRepository + ":" + profile
}

// sharedProductImagePin is one product image of
// testdata/shared_product_images.tsv: its platforms (one row each, in arch
// order) and the index over them.
type sharedProductImagePin struct {
	Profile   string
	Platforms []SharedProductImagePlatform
	Index     string
}

// sharedProductImagePins are the product images built from the pinned
// objects (neutral build paths), one per profile, in profile order, each an
// index over one manifest per architecture (sharedProductArches order).
// TestSharedProductImagePinsMatchTestdata requires them to equal
// testdata/shared_product_images.tsv; the product-objects CI job rebuilds
// the objects and the images and requires these digests. The image
// reference (its tag) is not part of any digest.
var sharedProductImagePins = []sharedProductImagePin{
	{Profile: "g19pkg64", Index: "sha256:63ce6cd2d98b76c169aa54ffe113edaafba69cf79cb7634e41c820a0992464d3", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "3bee1978da9e9018fa3cea14caf5a5a963c4615e61862017b9382b29b58086a0", ManifestDigest: "sha256:c42a6c610cd9524715ff95b3bd9d7648fe7c8d352f0fc50808907ca2c5e830ed"},
		{Arch: "arm64", ObjectSHA256: "35ac169284c01397e84096fa2ed4557a56205d9e3aeac1ec14cf23d75a470d26", ManifestDigest: "sha256:0c8c13178878242fe7c14853a118feaf40226f98f190bd88e9cfb5b3c213920c"},
	}},
	{Profile: "g19pkg128", Index: "sha256:45d22fa1bdb646153747e8c0212bfab7263d1a4e67e834f8d613403a8e62d246", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "d3ab7dcb38e1632181d54cd11e81c34593421eac0237065c904912b5be125e34", ManifestDigest: "sha256:7f5b967722a86a56bb41d992036762e70704b715ece9bc6874e8b471a3d8d0ca"},
		{Arch: "arm64", ObjectSHA256: "e30a21031f4579d0e1520ad432d22e9292e5ea25a85fcfcd3e75f44241aa2497", ManifestDigest: "sha256:c37a52d1cfbe214c0f52480d22322d630c6fe15d0639978f614cf907d75aa5fd"},
	}},
	{Profile: "g19pkg256", Index: "sha256:ae2ff7c2701b82af0189a44d8e5c48894d240d4857ac3d5f8e1f58b78ad7ebae", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "7cebd871f4563574fb2643405c352da082ff63b80481a8052ff5962b6f86cf64", ManifestDigest: "sha256:15bbf8de7e5d4ff6ab8ddbb9642416e97eb230c69d951f61d02f8c8f25a3df42"},
		{Arch: "arm64", ObjectSHA256: "d4eb54a7682a7008d8bef4c659c34840ce273c04c741713b18e5e96f171ac771", ManifestDigest: "sha256:7bb685f6a240bb9cb3bc4c81bde17d2a45a7f99583fcdbf8981e592d7f1e9673"},
	}},
	{Profile: "g19pkg512", Index: "sha256:73280cdb8f3b8f121f748c64cc2e59c604895c0625f790e8c1ab00fb9cf9b1c3", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "a1c1e3d9f37fd3dc3d38edb3f05033f26f67bebf430d6fc89c825ca5c5dc443d", ManifestDigest: "sha256:9e87d5d80dafb5bcedc6937ee227a48f292767b5bd57286c1b91e84d3ab74372"},
		{Arch: "arm64", ObjectSHA256: "59ae9e2491d3f0de49b1be6b7993672ffb6d038676502c3598b1fd44ad869d6b", ManifestDigest: "sha256:17c2740a96475d140eb26970f0fd2014ac0ed1b1c8a42b6e1f53dd5fb671a268"},
	}},
}

// SharedProductImagePlatform is one platform (linux/Arch) of a product
// image: the pinned product object of that architecture and the manifest
// holding it.
type SharedProductImagePlatform struct {
	// Arch is the Go architecture name (amd64, arm64).
	Arch string
	// ObjectSHA256 is the sha256 of the pinned product object of Arch.
	ObjectSHA256 string
	// ManifestDigest is the linux/Arch manifest. IG does not check it at run
	// time (its runtime binding is the product object digest of the running
	// architecture and the geometry annotations); the consumer (node-agent)
	// pins the manifest of the architecture it checks.
	ManifestDigest string
}

// SharedProductImagePin is one product gadget image: the image built by
// BuildSharedProductImage from the pinned product objects of Profile, one
// per architecture. It is kernel-neutral: the same image runs on every
// kernel the product kernel gate (SharedProductKernel) admits, each kernel
// pulling the manifest of its architecture.
type SharedProductImagePin struct {
	// Profile names the object geometry (g19pkg64/128/256/512).
	Profile string
	// Image is the local image reference in an image archive (tracers.tar):
	// enforce-exec-shared:<profile>.
	Image string
	// Platforms are the image's manifests, one per product architecture, in
	// arch order (amd64, arm64).
	Platforms []SharedProductImagePlatform
	// IndexDigest is the image index over the Platforms manifests, in that
	// order. IG does not check it at run time.
	IndexDigest string
	// SharedProfile is the object's profile: the geometry compiled into the
	// object, and the qualification sizes of the host-side runtime budgets
	// (sharedProductImageProfile).
	SharedProfile SharedProfile
}

// SharedProductImagePins returns every pinned product image, one per
// profile, in profile order (g19pkg64, 128, 256, 512). The slice and its
// Platforms are copies.
func SharedProductImagePins() []SharedProductImagePin {
	out := make([]SharedProductImagePin, 0, len(sharedProductImagePins))
	for _, p := range sharedProductImagePins {
		pin := SharedProductImagePin{
			Profile: p.Profile, Image: sharedProductImageName(p.Profile),
			Platforms: slices.Clone(p.Platforms), IndexDigest: p.Index,
		}
		for _, q := range sharedProductProfiles {
			if q.Name == p.Profile {
				pin.SharedProfile = sharedProductImageProfile(q.Task, q.Work)
			}
		}
		out = append(out, pin)
	}
	return out
}

// buildSharedProductImage pushes the product image of the product profile
// into store, one manifest per architecture of sharedProductArches (objects
// holds each one's object, keyed by arch, and nothing else), and tags its
// index with the normalized local reference. It checks neither the objects
// nor the digests against the pins (tests use it on non-product objects).
func buildSharedProductImage(ctx context.Context, store oras.Target, objects map[string][]byte, profile string) (SharedProductImagePin, error) {
	var none SharedProductImagePin
	if store == nil {
		return none, fmt.Errorf("missing image store")
	}
	out := SharedProductImagePin{Profile: profile, Image: sharedProductImageName(profile)}
	found := false
	for _, q := range sharedProductProfiles {
		if q.Name == profile {
			out.SharedProfile, found = sharedProductImageProfile(q.Task, q.Work), true
		}
	}
	if !found {
		return none, fmt.Errorf("unknown product profile %q", profile)
	}
	if len(objects) != len(sharedProductArches) {
		return none, fmt.Errorf("%s: %d objects, want one per architecture %v", profile, len(objects), sharedProductArches)
	}
	var manifests []ocispec.Descriptor
	for _, arch := range sharedProductArches {
		elf, ok := objects[arch]
		if !ok {
			return none, fmt.Errorf("%s: no %s object", profile, arch)
		}
		metadata, err := sharedImageMetadata(elf, out.SharedProfile)
		if err != nil {
			return none, fmt.Errorf("%s %s: %w", profile, arch, err)
		}
		manifest, err := pushSharedManifest(ctx, store, elf, metadata, arch)
		if err != nil {
			return none, err
		}
		manifests = append(manifests, manifest)
		sum := sha256.Sum256(elf)
		out.Platforms = append(out.Platforms, SharedProductImagePlatform{Arch: arch, ObjectSHA256: hex.EncodeToString(sum[:]), ManifestDigest: manifest.Digest.String()})
	}
	index, err := pushSharedIndex(ctx, store, manifests...)
	if err != nil {
		return none, err
	}
	domain, remainder := oci.SplitIGDomain(out.Image)
	if err := store.Tag(ctx, index, domain+"/"+remainder); err != nil {
		return none, fmt.Errorf("tag %s: %w", out.Image, err)
	}
	out.IndexDigest = index.Digest.String()
	return out, nil
}

// ErrSharedProductImageMismatch reports a built product image whose
// manifest or index digest differs from its pin: the metadata, packaging,
// emitter switch, profile or a dependency that encodes the metadata (viper,
// yaml.v3, oras, image-spec as resolved by the building module) changed.
var ErrSharedProductImageMismatch = errors.New("product image digest differs from its pin")

// BuildSharedProductImage builds the product image of profile from objects,
// the pinned product object of each architecture keyed by arch (amd64 and
// arm64, both required), into store, tagged with its local reference
// (SharedProductImagePin.Image, normalized under the IG default domain), and
// checks it against SharedProductImagePins. It refuses an object whose
// sha256 is not its architecture's pin. When a built manifest or the index
// digest differs from the pin it returns the built image (with its digests)
// and an error wrapping ErrSharedProductImageMismatch; the image is still in
// store, so the caller must not ship it.
func BuildSharedProductImage(ctx context.Context, store oras.Target, objects map[string][]byte, profile string) (SharedProductImagePin, error) {
	var pin *sharedProductImagePin
	for i, p := range sharedProductImagePins {
		if p.Profile == profile {
			pin = &sharedProductImagePins[i]
		}
	}
	if pin == nil {
		return SharedProductImagePin{}, fmt.Errorf("unknown product profile %q", profile)
	}
	for arch, elf := range objects {
		sum := sha256.Sum256(elf)
		object := hex.EncodeToString(sum[:])
		if !slices.ContainsFunc(pin.Platforms, func(p SharedProductImagePlatform) bool { return p.Arch == arch && p.ObjectSHA256 == object }) {
			return SharedProductImagePin{}, fmt.Errorf("object sha256 %s is not the pinned %s %s object", object, arch, profile)
		}
	}
	built, err := buildSharedProductImage(ctx, store, objects, profile)
	if err != nil {
		return SharedProductImagePin{}, err
	}
	if !slices.Equal(built.Platforms, pin.Platforms) || built.IndexDigest != pin.Index {
		return built, fmt.Errorf("%s: built %v index %s, pinned %v %s: %w", built.Image, built.Platforms, built.IndexDigest, pin.Platforms, pin.Index, ErrSharedProductImageMismatch)
	}
	return built, nil
}
