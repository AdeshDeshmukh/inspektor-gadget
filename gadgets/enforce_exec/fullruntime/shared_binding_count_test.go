// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/spf13/viper"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// TestSharedProductProfileWithBindings: a count from 1 to
// SharedProductMaxBindings scales every pool to whole per-binding shares;
// any other count is refused, never clamped.
func TestSharedProductProfileWithBindings(t *testing.T) {
	image := SharedProductImages()[0]
	for _, n := range []int{-1, 0, SharedProductMaxBindings + 1, 64} {
		if p, err := image.ProfileWithBindings(n); err == nil || !strings.Contains(err.Error(), "allows 1 to 32") {
			t.Errorf("%d bindings: profile %+v, err %v; want a refusal naming 1 to 32", n, p, err)
		}
	}
	if p, err := image.ProfileWithBindings(SharedProductMaxBindings); err != nil || !reflect.DeepEqual(p, image.SharedProfile) {
		t.Fatalf("the maximum is not the image's own profile: %+v, %v", p, err)
	}
	p, err := image.ProfileWithBindings(4)
	if err != nil {
		t.Fatal(err)
	}
	want := image.SharedProfile
	want.Bindings, want.PolicySlots = 4, [4]uint64{8, 0, 0, 0}
	want.Tasks, want.Scratch, want.InodeFacts, want.AcceptedUIDs, want.Images, want.ExitTombstones = 4*512, 4*32, 4, 16, 4*sharedImageLayersMax, 4*4096
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("4 bindings:\n got %+v\nwant %+v", p, want)
	}
	if _, err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= SharedProductMaxBindings; n++ {
		p, err := image.ProfileWithBindings(n)
		if err != nil {
			t.Fatalf("%d bindings: %v", n, err)
		}
		if _, err := p.Validate(); err != nil {
			t.Fatalf("%d bindings: %v", n, err)
		}
		if back, err := p.withBindings(SharedProductMaxBindings); err != nil || !reflect.DeepEqual(back, image.SharedProfile) {
			t.Fatalf("%d bindings does not scale back to the image's profile: %v", n, err)
		}
	}
	uneven := image.SharedProfile
	uneven.Tasks++
	if _, err := uneven.withBindings(4); err == nil {
		t.Fatal("a pool that is not a whole share per binding was scaled")
	}
}

// TestSharedBindingMapEntries: the maps sized by the binding count are
// product maps, and at 4 bindings each holds 4 shares.
func TestSharedBindingMapEntries(t *testing.T) {
	p, err := SharedProductImages()[0].ProfileWithBindings(4)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := sharedBindingMapEntries(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 36 {
		t.Fatalf("%d maps sized by the binding count, want 36", len(entries))
	}
	for name := range entries {
		if !slices.Contains(sharedProductManifestMaps, name) {
			t.Errorf("%s is not a product map", name)
		}
	}
	for name, want := range map[string]uint32{
		"se_routes": 4, "se_bindings": 4, "se_opaque_payload": 4 * 512, "se_opaque_work_payload": 4 * 32,
		"opaque_birth_receipts": 4 * (512 + 32), "se_failure_outer_frames": 4 * (512 + 1), "se_exit_tombstones": 4 * 4096,
		"se_objects": 8, "se_arena": 8 * 256, "se_epoch_bank": 16, sharedImageKeysMap: 4 * sharedImageLayersMax,
		SharedVerdictRingMap: 1 << 20,
	} {
		if entries[name] != want {
			t.Errorf("%s: %d entries at 4 bindings, want %d", name, entries[name], want)
		}
	}
}

// TestSharedBindingMapEntriesEqualPools: two pools of the same size still
// size every map of both groups (a map keyed by the pool size dropped one).
func TestSharedBindingMapEntriesEqualPools(t *testing.T) {
	p, err := SharedProductImages()[0].ProfileWithBindings(4)
	if err != nil {
		t.Fatal(err)
	}
	p.AcceptedUIDs = p.Scratch
	if _, err := p.Validate(); err != nil {
		t.Fatalf("profile with AcceptedUIDs == Scratch: %v", err)
	}
	entries, err := sharedBindingMapEntries(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 36 {
		t.Fatalf("%d maps sized by the binding count, want 36", len(entries))
	}
	for _, name := range []string{"se_opaque_work_payload", "se_owk_visit_claims", "se_epoch_bank", "se_epoch_index"} {
		if entries[name] != uint32(p.Scratch) {
			t.Errorf("%s: %d entries, want %d", name, entries[name], p.Scratch)
		}
	}
}

// sharedBindingCountNode starts a fake product node with the given profile
// over the exact manifest loaded for manifestProfile.
func sharedBindingCountNode(t *testing.T, profile, manifestProfile SharedProfile, edit func(*operators.NativeResources)) (*NodeEnforcer, *sharedFakeNativeHost, error) {
	t.Helper()
	sharedEnableTestStart(t)
	sharedStubFsmountSettle(t, nil)
	manifest := sharedProductExactManifestFor(manifestProfile)
	if edit != nil {
		edit(manifest)
	}
	host := &sharedFakeNativeHost{manifest: manifest}
	config := sharedTestConfig()
	config.Profile = profile
	n, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(nil)), config)
	return n, host, err
}

// TestSharedStartNodeBindingCount: a product node started with 4 bindings
// installs the count and the map sizes for 4 before load, reports 4, and
// refuses the fifth Bind. An object whose maps or count do not agree with
// the profile never starts.
func TestSharedStartNodeBindingCount(t *testing.T) {
	four, err := sharedProductTestProfile().withBindings(4)
	if err != nil {
		t.Fatal(err)
	}
	n, host, err := sharedBindingCountNode(t, four, four, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.StopNode(t.Context()) }()
	if n.BindingSlots() != 4 {
		t.Fatalf("BindingSlots %d, want 4", n.BindingSlots())
	}
	value, _ := host.gc.GetVar(operators.NativeConstantsKey)
	if constants, _ := value.(map[string]any); constants[SharedBindingCountConstant] != uint32(4) {
		t.Fatalf("installed constants %v, want %s = 4", value, SharedBindingCountConstant)
	}
	value, _ = host.gc.GetVar(operators.NativeMapEntriesKey)
	if entries, _ := value.(map[string]uint32); entries["se_routes"] != 4 || entries["se_opaque_payload"] != 4*512 || len(entries) != 36 {
		t.Fatalf("installed map entries %v, want the 36 maps sized for 4 bindings", value)
	}
	installSharedPinTest(n)
	lease := func(context.Context) (BindingLease, error) { return &sharedTestLease{}, nil }
	for i := uint64(0); i < 4; i++ {
		if _, err := n.Bind(t.Context(), SharedBindingConfig{CgroupID: 21 + i, InitHostPID: 1, Acquire: lease}); err != nil {
			t.Fatalf("bind %d of 4: %v", i+1, err)
		}
	}
	if s, err := n.Bind(t.Context(), SharedBindingConfig{CgroupID: 99, InitHostPID: 1, Acquire: lease}); s != nil || !errors.Is(err, ErrSharedBindingCapacity) {
		t.Fatalf("fifth Bind: session=%v err=%v, want ErrSharedBindingCapacity", s, err)
	}
}

func TestSharedStartNodeBindingCountRefusals(t *testing.T) {
	full := sharedProductTestProfile()
	four, err := full.withBindings(4)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		profile, manifest SharedProfile
		edit              func(*operators.NativeResources)
		want              string
	}{
		"maps for 32, profile 4": {four, full, nil, "bindings 4) requires"},
		"maps for 4, profile 32": {full, four, nil, "bindings 32) requires"},
		// A map no other geometry check covers, left at its compiled size.
		"one map left at 32": {four, four, func(r *operators.NativeResources) {
			m := r.Maps["se_exit_held_watch"]
			m.MaxEntries = 32 * 512
			r.Maps["se_exit_held_watch"] = m
		}, "se_exit_held_watch has 16384 entries, 4 bindings need 2048"},
		"no count constant": {four, four, func(r *operators.NativeResources) { delete(r.Constants, SharedBindingCountConstant) }, SharedBindingCountConstant + " not set"},
		// Right width, wrong value: the maps are for 4, the programs would use 8 slots.
		"count 8, maps for 4":      {four, four, func(r *operators.NativeResources) { r.ConstantValues[SharedBindingCountConstant] = 8 }, "is 8 (reported true), the profile has 4 bindings"},
		"count value not reported": {four, four, func(r *operators.NativeResources) { r.ConstantValues = nil }, "is 0 (reported false), the profile has 4 bindings"},
		"8-byte count constant":    {four, four, func(r *operators.NativeResources) { r.Constants[SharedBindingCountConstant] = 8 }, SharedBindingCountConstant + " not set"},
	} {
		t.Run(name, func(t *testing.T) {
			n, _, err := sharedBindingCountNode(t, tc.profile, tc.manifest, tc.edit)
			if n != nil || !errors.Is(err, ErrSharedNativeUnavailable) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("node=%v err=%v, want a refusal with %q", n, err, tc.want)
			}
		})
	}
}

// TestSharedProductImageGeometryBindingCount: the image annotates the
// geometry compiled into its object. A product node may ask for fewer
// bindings, never for more; any other node needs the exact geometry.
func TestSharedProductImageGeometryBindingCount(t *testing.T) {
	full := sharedProductTestProfile()
	instantiate := func(product bool, bindings uint64) error {
		profile, err := full.withBindings(bindings)
		if err != nil {
			t.Fatal(err)
		}
		cfg := SharedNodeConfig{Profile: profile, ABI3Development: true, Image: "local/shared:abi3-development"}
		n, err := NewNodeEnforcer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		n.host.product = product
		metadata := viper.New()
		metadata.Set("annotations.enforce-exec-owner-abi", "3")
		metadata.Set("annotations.enforce-exec-owner-development", true)
		metadata.Set("annotations.enforce-exec-shared-profile", "1")
		metadata.Set("annotations."+SharedEventABIAnnotation, SharedEventABIVersion)
		for key, value := range sharedGeometryAnnotations(full) {
			metadata.Set(key, value)
		}
		_, err = instantiateSharedNode(&sharedHostContext{vars: map[string]any{}, image: cfg.Image}, metadata, n)
		return err
	}
	geometry := func(err error) bool { return err != nil && strings.Contains(err.Error(), "geometry mismatch") }
	// The later admission steps still refuse this bare context: only the
	// geometry step is under test.
	for _, n := range []uint64{1, 4, sharedProductBindings} {
		if err := instantiate(true, n); geometry(err) || strings.Contains(err.Error(), "allows 1 to") {
			t.Errorf("product node with %d bindings refused for its geometry: %v", n, err)
		}
	}
	if err := instantiate(true, sharedProductBindings+1); err == nil || !strings.Contains(err.Error(), "asks for 33 bindings, the product object allows 1 to "+strconv.Itoa(sharedProductBindings)) {
		t.Errorf("product node with 33 bindings: %v", err)
	}
	if err := instantiate(false, 4); !geometry(err) {
		t.Errorf("a node that is not the product took 4 bindings of a 32-binding object: %v", err)
	}
}

// TestSetSharedBindingCount: a spec takes any count up to the one it was
// compiled for; a larger one is refused and nothing in the spec changes.
func TestSetSharedBindingCount(t *testing.T) {
	full := sharedProductTestProfile()
	profile := func(n uint64) SharedProfile {
		p, err := full.withBindings(n)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A synthetic object compiled for 4 bindings, its count unset.
	compiled, err := sharedBindingMapEntries(profile(4))
	if err != nil {
		t.Fatal(err)
	}
	src := &ebpf.CollectionSpec{
		Maps:      map[string]*ebpf.MapSpec{},
		Variables: map[string]*ebpf.VariableSpec{SharedBindingCountConstant: {Name: SharedBindingCountConstant, SectionName: ".rodata", Value: make([]byte, 4)}},
	}
	for name, n := range compiled {
		src.Maps[name] = &ebpf.MapSpec{Name: name, Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: n}
	}
	state := func(spec *ebpf.CollectionSpec) (uint32, map[string]uint32) {
		var count uint32
		if err := spec.Variables[SharedBindingCountConstant].Get(&count); err != nil {
			t.Fatal(err)
		}
		entries := map[string]uint32{}
		for name := range compiled {
			entries[name] = spec.Maps[name].MaxEntries
		}
		return count, entries
	}

	spec := src.Copy()
	if err := SetSharedBindingCount(spec, profile(8)); err == nil || !strings.Contains(err.Error(), "asks for 8 bindings, the object was compiled for 4") {
		t.Fatalf("8 bindings on a 4-binding object: %v", err)
	}
	if count, entries := state(spec); count != 0 || !reflect.DeepEqual(entries, compiled) {
		t.Fatalf("the refused call changed the spec: count %d, maps %v", count, entries)
	}
	if err := SetSharedBindingCount(spec, profile(2)); err != nil {
		t.Fatal(err)
	}
	want, _ := sharedBindingMapEntries(profile(2))
	if count, entries := state(spec); count != 2 || !reflect.DeepEqual(entries, want) {
		t.Fatalf("2 bindings: count %d, maps %v", count, entries)
	}
	// Sized once: a second call on the same spec is refused unchanged (its
	// se_routes shows 2, not the compiled 4); a fresh copy takes 4.
	if err := SetSharedBindingCount(spec, profile(4)); err == nil || !strings.Contains(err.Error(), "already sized for 2 bindings") {
		t.Fatalf("second sizing of one spec: %v", err)
	}
	if count, entries := state(spec); count != 2 || !reflect.DeepEqual(entries, want) {
		t.Fatalf("the refused second call changed the spec: count %d, maps %v", count, entries)
	}
	if err := SetSharedBindingCount(src.Copy(), profile(4)); err != nil {
		t.Fatalf("4 bindings on a fresh copy of the 4-binding object: %v", err)
	}
}
