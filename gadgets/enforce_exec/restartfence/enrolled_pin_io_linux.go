// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

type fenceInput struct {
	spec   *ebpf.CollectionSpec
	bootID string
	object [32]byte
}

func prepareFenceInput(object []byte) (fenceInput, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return fenceInput{}, fmt.Errorf("fence ELF: %w", err)
	}
	if err := validateFenceSpec(spec); err != nil {
		return fenceInput{}, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fenceInput{}, fmt.Errorf("fence boot id: %w", err)
	}
	bootID := strings.TrimSpace(string(boot))
	if bootID == "" {
		return fenceInput{}, fmt.Errorf("empty fence boot id")
	}
	return fenceInput{spec: spec, bootID: bootID, object: sha256.Sum256(object)}, nil
}

// openPublishedFence runs under the caller's already-held parent lock. Only
// ENOENT locating the directory itself means absent; errors in a present
// graph (including a missing expected pin) never permit fresh creation.
func openPublishedFence(parent *os.File, root string, input fenceInput, profile pinProfile) (*pinnedFence, bool, error) {
	return openPublishedFenceMode(parent, root, input, profile, nil)
}

// openPublishedFenceMode is openPublishedFence with the map open options of
// reopenFencePinsMode. It performs the same checks; only the access mode of
// the map descriptors differs.
func openPublishedFenceMode(parent *os.File, root string, input fenceInput, profile pinProfile, mapOpts *ebpf.LoadPinOptions) (*pinnedFence, bool, error) {
	fd, err := unix.Openat(int(parent.Fd()), profile.directory(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("open fence directory: %w", err)
	}
	dir := os.NewFile(uintptr(fd), root)
	if err := validateFenceDirectory(fd, true); err != nil {
		return nil, true, errors.Join(err, dir.Close())
	}
	p, err := reopenFencePinsMode(dir, input.spec, input.bootID, hex.EncodeToString(input.object[:]), profile, mapOpts)
	return p, true, err
}

// The caller must hold the parent lock and have proved the graph absent.
func createPublishedFence(parent *os.File, root string, input fenceInput, profile pinProfile) (_ *pinnedFence, retErr error) {
	directory := profile.directory()
	// A fixed pending basename makes interrupted creation visible to the next
	// process. Never remove it or silently load a second graph over unknown pins.
	pending := directory + "_tmp"
	if err := unix.Mkdirat(int(parent.Fd()), pending, 0o700); err != nil {
		return nil, fmt.Errorf("create pending fence: %w", err)
	}
	fd, err := unix.Openat(int(parent.Fd()), pending, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open pending fence (retained): %w", err)
	}
	dir := os.NewFile(uintptr(fd), root+"_tmp")
	if err := validateFenceDirectory(fd, true); err != nil {
		dir.Close()
		return nil, err
	}
	p, err := createFencePinsForProfile(dir, input.spec, input.bootID, hex.EncodeToString(input.object[:]), profile)
	if err != nil {
		return nil, fmt.Errorf("create fence (pending pins retained): %w", err)
	}
	defer func() {
		if retErr != nil {
			_ = p.Close()
		}
	}()
	if err := unix.Renameat2(int(parent.Fd()), pending, int(parent.Fd()), directory, unix.RENAME_NOREPLACE); err != nil {
		return nil, fmt.Errorf("publish fence (pending pins retained): %w", err)
	}
	// Verify from independent opens before returning a usable collection.
	checked, present, err := openPublishedFence(parent, root, input, profile)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("published fence disappeared after create")
	}
	if checked.birth != p.birth {
		return nil, errors.Join(fmt.Errorf("published fence graph generation changed during create"), checked.Close())
	}
	if err := p.Close(); err != nil {
		_ = checked.Close()
		return nil, err
	}
	return checked, nil
}
