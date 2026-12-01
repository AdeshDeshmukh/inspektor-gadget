//go:build linux && amd64

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestEnrolledGraphPathsAreExported(t *testing.T) {
	if EnrolledGraphRoot != "/sys/fs/bpf/kubescape/fence-v3-enrolled-v1" || filepath.Dir(EnrolledGraphRoot) != EnrolledGraphParent {
		t.Fatalf("enrolled graph paths changed: %s %s", EnrolledGraphParent, EnrolledGraphRoot)
	}
	if _, err := enrolledPinProfile.validateRoot(EnrolledGraphRoot); err != nil {
		t.Fatalf("exported root is not the enrolled profile's: %v", err)
	}
}

func TestMissingEnrolledParentIsGraphAbsent(t *testing.T) {
	object, err := Object()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("/", "nonexistent-restartfence-"+t.Name(), "kubescape", enrolledFenceDirectory)
	p, parent, err := lockExistingEnrolledGraph(root, object, false)
	if p != nil || parent != nil || !errors.Is(err, ErrGraphAbsent) || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing parent = %v (want ErrGraphAbsent wrapping ENOENT)", err)
	}
	if errors.Is(err, ErrUnsupportedNode) || errors.Is(err, ErrRetired) {
		t.Fatalf("absent graph misclassified: %v", err)
	}
}
