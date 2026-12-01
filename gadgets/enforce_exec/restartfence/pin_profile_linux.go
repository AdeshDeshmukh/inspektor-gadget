// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The suffix names a userspace enrollment manifest for this same fence
// object. The legacy profile and its filesystem/manifest ABI are unchanged.
const enrolledFenceDirectory = fenceDirectory + "-enrolled-v1"

// EnrolledGraphParent is the host bpffs directory that holds the enrolled
// graph and every other fence-* entry; its flock serializes every graph
// operation. EnrolledGraphRoot is the designated build's graph. Both are fixed
// host paths (the host bpffs mounted at /sys/fs/bpf), not configuration.
const (
	EnrolledGraphParent = "/sys/fs/bpf/kubescape"
	EnrolledGraphRoot   = EnrolledGraphParent + "/" + enrolledFenceDirectory
)

type pinProfile uint8

const (
	legacyPinProfile pinProfile = iota
	enrolledPinProfile
)

func (p pinProfile) directory() string {
	switch p {
	case legacyPinProfile:
		return fenceDirectory
	case enrolledPinProfile:
		return enrolledFenceDirectory
	default:
		return ""
	}
}

func (p pinProfile) validateRoot(root string) (string, error) {
	name := p.directory()
	if name == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || filepath.Base(root) != name {
		return "", fmt.Errorf("fence root must match the selected absolute clean pin profile")
	}
	return name, nil
}

// checkFenceSiblings is called under the existing shared parent lock. Never
// infer ownership from a pending or alternate directory or clean it up.
func checkFenceSiblingsForDirectory(parent *os.File, directory string) error {
	entries, err := os.ReadDir(procDirectory(parent))
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "fence-") && e.Name() != directory {
			return fmt.Errorf("unreconciled fence ABI or pending set %q (retained)", e.Name())
		}
	}
	return nil
}

func (p pinProfile) encodeFreshManifest(m fencePinManifest) ([]byte, graphGeneration, error) {
	switch p {
	case legacyPinProfile:
		value, err := m.encode()
		return value, graphGeneration{}, err
	case enrolledPinProfile:
		birth, err := newGraphManifest(m)
		if err != nil {
			return nil, graphGeneration{}, err
		}
		value, err := birth.encode()
		if err != nil {
			return nil, graphGeneration{}, err
		}
		id, err := birth.birthID()
		return value, id, err
	default:
		return nil, graphGeneration{}, fmt.Errorf("invalid fence pin profile")
	}
}

func (p pinProfile) decodeManifest(value []byte) (fencePinManifest, graphGeneration, error) {
	switch p {
	case legacyPinProfile:
		m, err := decodeFenceManifest(value)
		return m, graphGeneration{}, err
	case enrolledPinProfile:
		m, err := decodeGraphManifest(value)
		if err != nil {
			return fencePinManifest{}, graphGeneration{}, err
		}
		id, err := m.birthID()
		return m.Fence, id, err
	default:
		return fencePinManifest{}, graphGeneration{}, fmt.Errorf("invalid fence pin profile")
	}
}
