//go:build linux && (amd64 || arm64)

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/cilium/ebpf"
)

func TestEnrolledV3ProfilesRemainDisjoint(t *testing.T) {
	if fencePinFormat != 3 || fenceDirectory != "fence-v3" ||
		InstallRoot != "/sys/fs/bpf/kubescape/fence-v3" ||
		enrolledFenceDirectory != "fence-v3-enrolled-v1" {
		t.Fatal("v3 kernel ABI or distinct enrollment directory changed")
	}
	for _, profile := range []pinProfile{legacyPinProfile, enrolledPinProfile} {
		t.Run(profile.directory(), func(t *testing.T) {
			root := "/sys/fs/bpf/kubescape/" + profile.directory()
			if _, err := profile.validateRoot(root); err != nil {
				t.Fatalf("own absolute profile root refused: %v", err)
			}
			for _, name := range []string{"fence-v1", "fence-v2", "fence-v1-enrolled-v1", "fence-v2-enrolled-v1", "fence-v3", "fence-v3-enrolled-v1"} {
				if name == profile.directory() {
					continue
				}
				if _, err := profile.validateRoot("/sys/fs/bpf/kubescape/" + name); err == nil {
					t.Fatalf("profile %q accepted foreign directory %q", profile.directory(), name)
				}
			}
		})
	}
}

func TestEnrolledV3UsesEmbeddedV3ObjectAndRejectsV1Geometry(t *testing.T) {
	object, err := Object()
	if err != nil {
		t.Fatalf("qualified embedded object missing: %v", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		t.Fatalf("parse embedded v3 ELF: %v", err)
	}
	if err := validateFenceSpec(spec); err != nil {
		t.Fatalf("embedded v3 object rejected: %v", err)
	}
	row := spec.Maps["fence_cgroups"]
	if row == nil || row.ValueSize != 8256 {
		t.Fatalf("embedded object is not the v3 pod layout: %+v", row)
	}
	if err := validateFencePodSchema(row.Key, row.Value); err != nil {
		t.Fatalf("embedded v3 semantic schema rejected: %v", err)
	}
	for _, geometry := range []struct {
		name  string
		value uint32
	}{
		{"v1 per-cgroup binding", 32},
		{"truncated v3 pod binding", 8192},
	} {
		t.Run(geometry.name, func(t *testing.T) {
			bad := spec.Copy()
			bad.Maps["fence_cgroups"].ValueSize = geometry.value
			if err := validateFenceSpec(bad); err == nil {
				t.Fatalf("v3 validator accepted %d-byte binding", geometry.value)
			}
		})
	}
}

func TestEnrolledV3EnvelopePreservesKernelManifestAndRejectsOldVersions(t *testing.T) {
	spec := pinTestSpec()
	original := pinTestManifest(spec)
	value, generation, err := enrolledPinProfile.encodeFreshManifest(original)
	if err != nil {
		t.Fatal(err)
	}
	decoded, reopenedGeneration, err := enrolledPinProfile.decodeManifest(value)
	if err != nil || generation == (graphGeneration{}) || reopenedGeneration != generation {
		t.Fatalf("enrolled v3 birth changed on decode: %v", err)
	}
	if err := decoded.check(spec, original.BootID, original.ObjectSHA256); err != nil {
		t.Fatalf("enrolled v3 nested graph rejected: %v", err)
	}
	before, err := original.encode()
	if err != nil {
		t.Fatal(err)
	}
	after, err := decoded.encode()
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("enrollment altered the nested v3 graph manifest: %v", err)
	}
	if _, _, err := legacyPinProfile.decodeManifest(value); err == nil {
		t.Fatal("legacy v3 reader silently accepted enrolled manifest")
	}
	if _, _, err := enrolledPinProfile.decodeManifest(before); err == nil {
		t.Fatal("enrolled v3 reader silently adopted legacy manifest")
	}
	envelope, err := decodeGraphManifest(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []int{1, 2} {
		t.Run(fmt.Sprintf("nested-v%d", format), func(t *testing.T) {
			bad := envelope
			bad.Fence.Format = format
			// Marshal directly, deliberately bypassing the writer's own
			// check, so this proves refusal of externally supplied bytes.
			raw, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			wire := make([]byte, fenceManifestSize)
			copy(wire, raw)
			if _, _, err := enrolledPinProfile.decodeManifest(wire); err == nil {
				t.Fatalf("enrolled v3 decoder accepted nested v%d", format)
			}
		})
	}
}

func TestEnrolledV3NestedGraphStillRequiresExactMapGeometry(t *testing.T) {
	spec := pinTestSpec()
	bad := pinTestManifest(spec)
	found := false
	for i := range bad.Maps {
		if bad.Maps[i].Name == "fence_cgroups" {
			bad.Maps[i].ValueSize = 32
			found = true
		}
	}
	if !found {
		t.Fatal("fixture lacks pod binding map")
	}
	wire, _, err := enrolledPinProfile.encodeFreshManifest(bad)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := enrolledPinProfile.decodeManifest(wire)
	if err != nil {
		t.Fatal(err)
	}
	// The envelope is structurally valid, but the ordinary graph check must
	// still reject an old layout before any pins could be adopted.
	if err := got.check(spec, bad.BootID, bad.ObjectSHA256); err == nil {
		t.Fatal("valid enrollment envelope bypassed v3 nested map geometry")
	}
}
