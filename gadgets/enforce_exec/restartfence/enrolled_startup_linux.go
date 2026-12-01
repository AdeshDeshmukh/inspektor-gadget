// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type startupEnrollment struct {
	graph           enrolledGraphReceipt
	authoritySHA256 [32]byte
}

type startupConfirm func(context.Context) (startupEnrollment, error)

func confirmStartupEnrollment(ctx context.Context, measured enrolledGraphReceipt, priorAuthority [32]byte, confirm startupConfirm) (startupEnrollment, error) {
	if ctx == nil || confirm == nil || !measured.complete() {
		return startupEnrollment{}, errEnrolledGraphIdentity
	}
	if err := ctx.Err(); err != nil {
		return startupEnrollment{}, err
	}
	got, err := confirm(ctx)
	if err != nil {
		return startupEnrollment{}, err
	}
	if err := ctx.Err(); err != nil {
		return startupEnrollment{}, err
	}
	if got.authoritySHA256 == ([32]byte{}) || priorAuthority != ([32]byte{}) && priorAuthority != got.authoritySHA256 {
		return startupEnrollment{}, errEnrolledGraphIdentity
	}
	if err := requireEnrolledReceipt(got.graph, measured); err != nil {
		return startupEnrollment{}, err
	}
	return got, nil
}

// The authorized provisioner must supply the independently selected boot and
// qualified ELF. These values bind the creation target; they are not credentials.
type enrolledProvisionTarget struct {
	bootID       string
	objectSHA256 [32]byte
}

// This private bootstrap entry never adopts any existing pins and never
// registers an owner. A successful receipt still needs independent enrollment
// before ordinary startup; a partial creation is retained, never retried over.
func provisionPristineEnrolledGraph(ctx context.Context, root string, object []byte, want enrolledProvisionTarget, confirm func() error) (receipt enrolledGraphReceipt, err error) {
	if ctx == nil || confirm == nil || want.bootID == "" || want.objectSHA256 == ([32]byte{}) {
		return enrolledGraphReceipt{}, errEnrolledGraphIdentity
	}
	if err := ctx.Err(); err != nil {
		return enrolledGraphReceipt{}, err
	}
	if _, err := enrolledPinProfile.validateRoot(root); err != nil {
		return enrolledGraphReceipt{}, err
	}
	input, err := prepareFenceInput(object)
	if err != nil {
		return enrolledGraphReceipt{}, err
	}
	if want.bootID != input.bootID || want.objectSHA256 != input.object {
		return enrolledGraphReceipt{}, errEnrolledGraphIdentity
	}
	if err := checkCgroupV2(); err != nil {
		return enrolledGraphReceipt{}, err
	}
	// Require a preexisting protected parent and fail closed on contention.
	parent, err := lockPinRootMode(root, false, enrolledPinProfile, true)
	if err != nil {
		return enrolledGraphReceipt{}, err
	}
	defer func() {
		err = errors.Join(err, unlockPinRoot(parent))
		if err != nil {
			receipt = enrolledGraphReceipt{}
		}
	}()
	return createPristineEnrolledGraphLocked(ctx, parent, root, input, confirm)
}

// The caller holds the parent lock and has checked the target boot and
// object against input. Absence is checked before and after confirm; the new
// graph's descriptors are closed before returning, its pins stay.
func createPristineEnrolledGraphLocked(ctx context.Context, parent *os.File, root string, input fenceInput, confirm func() error) (receipt enrolledGraphReceipt, err error) {
	if ctx == nil || parent == nil || confirm == nil {
		return enrolledGraphReceipt{}, errEnrolledGraphIdentity
	}
	var p *pinnedFence
	defer func() {
		err = errors.Join(err, p.Close())
		if err != nil {
			receipt = enrolledGraphReceipt{}
		}
	}()
	if err := requirePristineEnrolled(parent); err != nil {
		return enrolledGraphReceipt{}, err
	}
	if err := ctx.Err(); err != nil {
		return enrolledGraphReceipt{}, err
	}
	if err := confirm(); err != nil {
		return enrolledGraphReceipt{}, err
	}
	if err := requirePristineEnrolled(parent); err != nil {
		return enrolledGraphReceipt{}, err
	}
	if err := ctx.Err(); err != nil {
		return enrolledGraphReceipt{}, err
	}
	p, err = createPublishedFence(parent, root, input, enrolledPinProfile)
	if err != nil {
		return enrolledGraphReceipt{}, err
	}
	if !p.hasEnrolledReceipt() {
		return enrolledGraphReceipt{}, errEnrolledGraphIdentity
	}
	if err := checkPublishedFence(parent, p); err != nil {
		return enrolledGraphReceipt{}, err
	}
	return p.receipt, nil
}

// Called with the shared parent lock held. Only absence of the selected
// basename and every competing fence basename qualifies as pristine.
func requirePristineEnrolled(parent *os.File) error {
	if err := checkFenceSiblingsForDirectory(parent, enrolledFenceDirectory); err != nil {
		return err
	}
	var st unix.Stat_t
	switch err := unix.Fstatat(int(parent.Fd()), enrolledFenceDirectory, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case errors.Is(err, unix.ENOENT):
		return nil
	case err != nil:
		return fmt.Errorf("check pristine enrolled fence: %w", err)
	default:
		return fmt.Errorf("enrolled fence already exists (retained)")
	}
}

// This private ordinary-start entry cannot create or self-enroll a graph.
// The same lock covers exact enrollment comparison and state initialization.
// Register remains a separate process-incarnation proof.
func openEnrolledStartup(ctx context.Context, root string, object []byte, confirm startupConfirm) (out *Fence, err error) {
	if ctx == nil || confirm == nil {
		return nil, errEnrolledGraphIdentity
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := enrolledPinProfile.validateRoot(root); err != nil {
		return nil, err
	}
	if err := checkCgroupV2(); err != nil {
		return nil, err
	}
	p, parent, err := lockExistingEnrolledGraph(root, object, false)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, unlockPinRoot(parent))
		if out == nil || err != nil {
			err = errors.Join(err, p.Close())
			out = nil
		}
	}()
	// A retired tombstone denies nothing whichever enrollment names it, and
	// its enrollment record may already be gone (reclaim removes the record
	// before the graph). Report it as retired before the enrollment check.
	if state, err := readState(p); err != nil {
		return nil, err
	} else if state == retired {
		return nil, ErrRetired
	}
	binding, err := confirmStartupEnrollment(ctx, p.receipt, [32]byte{}, confirm)
	if err != nil {
		return nil, err
	}
	if err := checkPublishedFence(parent, p); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := initializeEnrolledStartup(binding.graph, p.receipt,
		func() (uint64, error) { return readState(p) },
		func() error { return initTotals(p, 0) }); err != nil {
		return nil, err
	}
	return &Fence{pins: p, root: root, expectedEnrollment: binding.graph, startupAuthority: binding.authoritySHA256, confirmStartup: confirm}, nil
}

func initializeEnrolledStartup(want, measured enrolledGraphReceipt, read func() (uint64, error), init func() error) error {
	if requireEnrolledReceipt(want, measured) != nil || read == nil || init == nil {
		return errEnrolledGraphIdentity
	}
	state, err := read()
	if err != nil {
		return err
	}
	if state == retired {
		return ErrRetired
	}
	return init()
}
