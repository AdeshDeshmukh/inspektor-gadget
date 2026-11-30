//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
	"golang.org/x/sys/unix"
)

// CheckOriginalDesignatedSelector verifies physical ORIGIN_ACTIVE continuity
// on the initial graph, before and after the first owner joins. It cannot
// initialize the record, authorize retirement, or accept a later phase.
func CheckOriginalDesignatedSelector(ctx context.Context, enrollment []byte, namespaceUID string, expected [32]byte) (err error) {
	if ctx == nil || expected == ([32]byte{}) || namespaceUID == "" {
		return errRetirementConfirmation
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledRetirementTimeout)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return err
	}
	enrollment = bytes.Clone(enrollment)
	object, err := Object()
	if err != nil {
		return err
	}
	p, parent, err := lockExistingEnrolledGraph(enrolledHelperRoot, object, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.Close(), unlockPinRoot(parent)) }()
	dir, err := openSelectorHostDirectory()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(dir.fd)) }()
	anchor, err := dir.read("authority.json", 4096)
	if err != nil {
		return err
	}
	bound, err := fenceretire.OriginalSelectorEnrollment(anchor, enrollment)
	if err != nil {
		return err
	}
	if err = requireEnrolledReceipt(enrolledGraphReceipt{birth: graphGeneration(bound.Birth), bootID: bound.BootID,
		objectSHA256: bound.ObjectSHA256, manifestSHA256: bound.ManifestSHA256}, p.receipt); err != nil {
		return err
	}
	want, err := PrepareOriginalSelector(anchor, enrollment, namespaceUID)
	if err != nil || sha256.Sum256(want) != expected {
		return errors.Join(err, errRetirementConfirmation)
	}
	check := func() error {
		got, readErr := dir.read("retirement-selector.json", 8192)
		now, anchorErr := dir.read("authority.json", 4096)
		if readErr != nil || anchorErr != nil || !bytes.Equal(got, want) || !bytes.Equal(now, anchor) {
			return errors.Join(readErr, anchorErr, errRetirementConfirmation)
		}
		return nil
	}
	if err = check(); err != nil {
		return err
	}
	if err = checkPublishedFence(parent, p); err != nil {
		return err
	}
	state, err := readState(p)
	if err != nil {
		return err
	}
	if state == retired {
		return ErrRetired
	}
	return errors.Join(check(), ctx.Err())
}
