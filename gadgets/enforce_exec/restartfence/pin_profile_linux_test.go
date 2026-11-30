// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinProfilesPathSeparation(t *testing.T) {
	for _, tc := range []struct {
		profile pinProfile
		root    string
		ok      bool
	}{
		{legacyPinProfile, "/sys/fs/bpf/kubescape/" + fenceDirectory, true},
		{enrolledPinProfile, "/sys/fs/bpf/kubescape/" + enrolledFenceDirectory, true},
		{legacyPinProfile, "/sys/fs/bpf/kubescape/" + enrolledFenceDirectory, false},
		{enrolledPinProfile, "/sys/fs/bpf/kubescape/" + fenceDirectory, false},
		{enrolledPinProfile, "/sys/fs/bpf/kubescape/" + enrolledFenceDirectory + "_tmp", false},
		{enrolledPinProfile, "/sys/fs/bpf/kubescape/../kubescape/" + enrolledFenceDirectory, false},
		{enrolledPinProfile, "relative/" + enrolledFenceDirectory, false},
		{pinProfile(99), "/sys/fs/bpf/kubescape/" + fenceDirectory, false},
	} {
		got, err := tc.profile.validateRoot(tc.root)
		if (err == nil) != tc.ok || tc.ok && got != filepath.Base(tc.root) || !tc.ok && got != "" {
			t.Errorf("profile %d root %q got %q %v", tc.profile, tc.root, got, err)
		}
	}
	// v3 legacy select occurs at its existing locker (after ELF parsing).
	root := "/sys/fs/bpf/kubescape/" + enrolledFenceDirectory
	if parent, err := lockPinRoot(root); parent != nil || err == nil || !strings.Contains(err.Error(), "ending in "+fenceDirectory) {
		t.Fatalf("legacy locker did not refuse the enrolled root at profile validation: %v", err)
	}
}

func TestPinProfilesStrictSiblingRefusal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile pinProfile
		child   string
		ok      bool
	}{
		{"legacy own", legacyPinProfile, fenceDirectory, true},
		{"enrolled own", enrolledPinProfile, enrolledFenceDirectory, true},
		{"legacy refuses enrolled", legacyPinProfile, enrolledFenceDirectory, false},
		{"enrolled refuses legacy", enrolledPinProfile, fenceDirectory, false},
		{"legacy pending", legacyPinProfile, fenceDirectory + "_tmp", false},
		{"enrolled pending", enrolledPinProfile, enrolledFenceDirectory + "_tmp", false},
		{"unknown sibling", enrolledPinProfile, "fence-v999", false},
		{"non-fence entry ignored", enrolledPinProfile, "existing-other-feature", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			target := filepath.Join(root, tc.child)
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			parent, err := os.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer parent.Close()
			err = checkFenceSiblingsForDirectory(parent, tc.profile.directory())
			if (err == nil) != tc.ok {
				t.Fatalf("sibling result %v, accepted=%v", err, tc.ok)
			}
			if _, err := os.Stat(target); err != nil {
				t.Fatalf("sibling not retained: %v", err)
			}
		})
	}
}

func TestPinProfilesFreshAndReopenManifest(t *testing.T) {
	spec := pinTestSpec()
	m := pinTestManifest(spec)
	old, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	legacy, legacyBirth, err := legacyPinProfile.encodeFreshManifest(m)
	if err != nil || legacyBirth != (graphGeneration{}) || !bytes.Equal(old, legacy) {
		t.Fatalf("legacy artifact changed: %v", err)
	}
	newWire, birth, err := enrolledPinProfile.encodeFreshManifest(m)
	if err != nil || birth == (graphGeneration{}) {
		t.Fatalf("fresh enrolled wire missing birth: %v", err)
	}
	m2, observed, err := enrolledPinProfile.decodeManifest(newWire)
	if err != nil || observed != birth || m2.check(spec, m.BootID, m.ObjectSHA256) != nil {
		t.Fatalf("reopen lost original birth or graph attestations: %v", err)
	}
	if _, again, err := enrolledPinProfile.decodeManifest(newWire); err != nil || again != birth {
		t.Fatalf("read-only manifest decode regenerated identity: %v", err)
	}
	if _, nextBirth, err := enrolledPinProfile.encodeFreshManifest(m); err != nil || nextBirth == birth {
		t.Fatalf("pristine same-object creation did not get distinct birth: %v", err)
	}
	for _, tc := range []struct {
		profile pinProfile
		wire    []byte
	}{
		{enrolledPinProfile, legacy},
		{legacyPinProfile, newWire},
		{pinProfile(99), newWire},
	} {
		if _, id, err := tc.profile.decodeManifest(tc.wire); err == nil || id != (graphGeneration{}) {
			t.Fatalf("decoded wrong manifest under profile %d", tc.profile)
		}
	}
}

func TestHeldEnrolledProfileRefusesMissingBirthOrSibling(t *testing.T) {
	root := t.TempDir()
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	p := &pinnedFence{dir: parent, profile: enrolledPinProfile}
	if err := checkPublishedFence(parent, p); err == nil || !strings.Contains(err.Error(), "invalid held fence pin profile or graph identity") {
		t.Fatalf("accepted unbound enrolled handle: %v", err)
	}
	p.receipt = retireTestReceipt()
	p.birth = p.receipt.birth
	if err := os.Mkdir(filepath.Join(root, fenceDirectory), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkPublishedFence(parent, p); err == nil || !strings.Contains(err.Error(), "unreconciled fence ABI") {
		t.Fatalf("attempted to use a held graph with a conflicting sibling: %v", err)
	}
}
