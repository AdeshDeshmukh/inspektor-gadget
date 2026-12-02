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
	merged, err = sharedPackagingForObject(merged, sharedObjectShapeOf(spec))
	if err != nil {
		return nil, err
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
	{Profile: "g19pkg64", Index: "sha256:89af0117121f4a22beebe22853c86e388ea7cdbec0c734d04c69de3f41fea29e", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "63a5dc3d342afafacca95ffab5519685e7777b2dc7f28e4df47df042bfc38b86", ManifestDigest: "sha256:2708b1fa60b12119eaf16e4675abadb6d64fdc844c47b9690ee370f24425c378"},
		{Arch: "arm64", ObjectSHA256: "2875605eb2b652b5f303f80d4c0ee8a56b3761b42e54ee932ebf91f627a1828a", ManifestDigest: "sha256:4b2714fedd1dd592d2731ea7d0547287893861d41a0846e7cba810eecc991eb1"},
	}},
	{Profile: "g19pkg128", Index: "sha256:44a7a61fb33d7314e65e8bbf6303cd16c21acf2003272977da48301398e8d493", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "8e1967981f22d8f93810a4330255db275b34738c6b72c78dcf4cd68e1f57a0e8", ManifestDigest: "sha256:3c85621cb37662501c3b6de185f2007b7346d0419b7dfae497e3983a0ea73d35"},
		{Arch: "arm64", ObjectSHA256: "1192ec8fb3097e9604829c381a7aa45d1ea88bbb2d1d3bbeaed4cecad493896b", ManifestDigest: "sha256:ddad48fddfe7c5d54bc4f62c8e38adefb146968794740512e518370699b48804"},
	}},
	{Profile: "g19pkg256", Index: "sha256:1bdfb6d328b613905c6c6999a4bf8e63751be4c2cc18e8fc17a6967da74b4d48", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "869e94fba6b6e936c12c2c88a567bfb1f541d3d6af6e23dd9fa560966397419e", ManifestDigest: "sha256:a9c8da4d58e1546f85ae9a1bff808e4d0e57dd3bffece7db3e2724ef62e968d0"},
		{Arch: "arm64", ObjectSHA256: "4585add552a74fff8aef89afee3b19341800381094d9e291e2319940af9f6dbd", ManifestDigest: "sha256:29d4e0f5b1be440d45260404de4df389071f17294dbfa5dd5c3f526142eb6da6"},
	}},
	{Profile: "g19pkg512", Index: "sha256:9f51e23ca99799c4b298a32d626263e878db3e9f7dd77164726210e3c39a2f25", Platforms: []SharedProductImagePlatform{
		{Arch: "amd64", ObjectSHA256: "45c093eb91a3b676fa27666db309c2e67beb76c4f2cc3a3f1628e3fd5e6d4441", ManifestDigest: "sha256:448065180123dac5a3d6e78384d73d67d4cdc4c7d706cf1d3b6fa8043833e39e"},
		{Arch: "arm64", ObjectSHA256: "592fa609ae936a9db018bd9a38abaeb1d887ccc40270128ad1c2a20387010a02", ManifestDigest: "sha256:50d7e31a6675d2430fc3129fa67ab7df17735173899a2a5e1d2d7291efaf62bd"},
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
