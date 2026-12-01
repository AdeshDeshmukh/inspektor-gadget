//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
	"golang.org/x/sys/unix"
)

// SelectorBootstrapWitness independently authorizes one original bootstrap,
// including original directory custody, measured namespace UID, absence of any
// enrolled-agent launch, and exact enrollment/graph authority. It must reserve
// this operation once in independent non-rollback process state, then confirm
// durable completion. Selector bytes are not authorization. Methods run under
// the graph lock, must not reacquire it, and may not reconstruct a lost witness
// from filesystem state. No DaemonSet identity is inferred before its creation.
type SelectorBootstrapWitness interface {
	ReserveOriginal(expected [32]byte) error
	ConfirmOriginal(expected [32]byte) error
}

// InitializeDesignatedSelector initializes only an absent original selector for
// the fixed, already-provisioned, independently enrolled, never-registered graph.
// namespaceUID must be independently measured by the authorized fixture owner.
// Even an identical preexisting selector is refused; no adoption or retry path
// is supplied. No BPF object, pin, directory, authority or enrollment is created.
func InitializeDesignatedSelector(ctx context.Context, originalEnrollment []byte, namespaceUID string, witness SelectorBootstrapWitness) (out SelectorPublication, err error) {
	if ctx == nil || witness == nil || namespaceUID == "" {
		return out, errRetirementConfirmation
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledRetirementTimeout)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return out, err
	}
	enrollment := bytes.Clone(originalEnrollment)
	object, err := Object()
	if err != nil {
		return out, err
	}
	p, parent, err := lockExistingEnrolledGraph(enrolledHelperRoot, object, true)
	if err != nil {
		return out, err
	}
	defer func() {
		err = errors.Join(err, p.Close(), unlockPinRoot(parent))
		if err != nil {
			out = SelectorPublication{}
		}
	}()
	d, err := openSelectorHostDirectory()
	if err != nil {
		return out, err
	}
	defer func() {
		err = errors.Join(err, unix.Close(d.fd))
		if err != nil {
			out = SelectorPublication{}
		}
	}()
	check := func() error {
		if err := checkPublishedFence(parent, p); err != nil {
			return err
		}
		state, err := readState(p)
		if err != nil {
			return err
		}
		owner, err := readOwner(p)
		if err != nil {
			return err
		}
		return requireSelectorBootstrapPristine(state, owner)
	}
	return initializeSelectorUnderLock(ctx, d, p.receipt, enrollment, namespaceUID, witness, check)
}

func requireSelectorBootstrapPristine(state uint64, owner identity) error {
	if state != 0 || owner != (identity{}) {
		return errRetirementConfirmation
	}
	return nil
}

func selectorMustBeAbsent(d *selectorHostDirectory) error {
	if err := d.check(); err != nil {
		return err
	}
	var st unix.Stat_t
	err := unix.Fstatat(d.fd, "retirement-selector.json", &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return errors.Join(err, errRetirementConfirmation)
}

// Called only inside the actual graph lock; seams allow rootless filesystem
// fault tests without opening the production authority or BPF paths.
func initializeSelectorUnderLock(ctx context.Context, d *selectorHostDirectory, measured enrolledGraphReceipt, enrollment []byte, namespaceUID string, witness SelectorBootstrapWitness, check func() error) (out SelectorPublication, err error) {
	if ctx == nil || d == nil || witness == nil || check == nil {
		return out, errRetirementConfirmation
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = check(); err != nil {
		return out, err
	}
	if err = selectorMustBeAbsent(d); err != nil {
		return out, err
	}
	anchor, err := d.read("authority.json", 4096)
	if err != nil {
		return out, err
	}
	bound, err := fenceretire.OriginalSelectorEnrollment(anchor, enrollment)
	if err != nil {
		return out, err
	}
	want := enrolledGraphReceipt{birth: graphGeneration(bound.Birth), bootID: bound.BootID, objectSHA256: bound.ObjectSHA256, manifestSHA256: bound.ManifestSHA256}
	if err = requireEnrolledReceipt(want, measured); err != nil {
		return out, err
	}
	next, err := PrepareOriginalSelector(anchor, enrollment, namespaceUID)
	if err != nil {
		return out, err
	}
	digest := sha256.Sum256(next)
	if err = witness.ReserveOriginal(digest); err != nil {
		return out, err
	}
	precommit := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
		if err := selectorMustBeAbsent(d); err != nil {
			return err
		}
		got, err := d.read("authority.json", 4096)
		if err != nil || !bytes.Equal(got, anchor) {
			return errors.Join(err, errRetirementConfirmation)
		}
		return nil
	}
	if err = precommit(); err != nil {
		return out, err
	}
	const temp = ".retirement-selector.bootstrap.pending"
	fd, err := unix.Openat(d.fd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return out, err
	}
	file := os.NewFile(uintptr(fd), temp)
	_, writeErr := file.Write(next)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
		return out, err
	}
	if err = precommit(); err != nil {
		return out, err
	}
	// No fallback to overwriting rename or unlink, even on unsupported kernels.
	renameErr := unix.Renameat2(d.fd, temp, d.fd, "retirement-selector.json", unix.RENAME_NOREPLACE)
	// Once publication was attempted, always settle and read back. Never remove
	// residue or roll back on failure; uncertain outcomes cannot attest success.
	settleErr := settleSelectorFile(d)
	got, readErr := d.read("retirement-selector.json", 8192)
	currentAnchor, anchorErr := d.read("authority.json", 4096)
	checkErr := check()
	if renameErr != nil || settleErr != nil || readErr != nil || anchorErr != nil || checkErr != nil || !bytes.Equal(next, got) || !bytes.Equal(anchor, currentAnchor) {
		return out, errors.Join(errSelectorCommitUnknown, renameErr, settleErr, readErr, anchorErr, checkErr)
	}
	if err = witness.ConfirmOriginal(digest); err != nil {
		return out, errors.Join(errSelectorCommitUnknown, err)
	}
	// Witness completion itself must not substitute for fresh physical checks.
	got, readErr = d.read("retirement-selector.json", 8192)
	currentAnchor, anchorErr = d.read("authority.json", 4096)
	if err = errors.Join(readErr, anchorErr, check(), ctx.Err()); err != nil || !bytes.Equal(next, got) || !bytes.Equal(anchor, currentAnchor) {
		return out, errors.Join(errSelectorCommitUnknown, err)
	}
	return SelectorPublication{Verified: true, Digest: digest}, nil
}
