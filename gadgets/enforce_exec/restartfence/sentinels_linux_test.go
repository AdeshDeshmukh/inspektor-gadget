//go:build linux && (amd64 || arm64)

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"errors"
	"os"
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

func TestMissingEnrolledParentOutsideBPFFSIsNotGraphAbsent(t *testing.T) {
	object, err := Object()
	if err != nil {
		t.Fatal(err)
	}
	// A missing parent whose deepest existing ancestor is not bpffs (here /;
	// on a host, an unmounted /sys/fs/bpf) proves nothing about the host's
	// graph.
	root := filepath.Join("/", "nonexistent-restartfence-"+t.Name(), "kubescape", enrolledFenceDirectory)
	p, parent, err := lockExistingEnrolledGraph(root, object, false)
	if p != nil || parent != nil || err == nil || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing parent = %v (want an error wrapping ENOENT)", err)
	}
	if errors.Is(err, ErrGraphAbsent) || errors.Is(err, ErrUnsupportedNode) || errors.Is(err, ErrRetired) {
		t.Fatalf("missing parent outside bpffs misclassified: %v", err)
	}
}

func TestDeepestAncestorOnBPFFS(t *testing.T) {
	dir := t.TempDir()
	if on, err := deepestAncestorOnBPFFS(filepath.Join(dir, "a", "b")); err != nil || on {
		t.Fatalf("temp directory = %v, %v", on, err)
	}
	var fs unix.Statfs_t
	if os.Geteuid() != 0 || unix.Statfs("/sys/fs/bpf", &fs) != nil || fs.Type != unix.BPF_FS_MAGIC {
		t.Skip("needs root and bpffs at /sys/fs/bpf")
	}
	if on, err := deepestAncestorOnBPFFS("/sys/fs/bpf/nonexistent-restartfence-" + t.Name() + "/kubescape"); err != nil || !on {
		t.Fatalf("missing path below bpffs = %v, %v", on, err)
	}
}
