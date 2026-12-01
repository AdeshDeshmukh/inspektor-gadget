//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

var errSelectorCommitUnknown = errors.New("selector persistence attempted but not confirmed")

// These are private orchestration seams, not a custody implementation. No
// executable calls this adapter. A future authorized custodian must prove the
// launch/writer barrier and provide no-follow protected reads and a synchronous
// durable atomic replacement in the same held authority directory.
type selectorTransitionInput struct {
	anchor, enrollment, current []byte
}

func (v selectorTransitionInput) clone() selectorTransitionInput {
	return selectorTransitionInput{bytes.Clone(v.anchor), bytes.Clone(v.enrollment), bytes.Clone(v.current)}
}

func (v selectorTransitionInput) equal(w selectorTransitionInput) bool {
	return bytes.Equal(v.anchor, w.anchor) && bytes.Equal(v.enrollment, w.enrollment) && bytes.Equal(v.current, w.current)
}

type selectorTransitionResult struct {
	attempted, verified, already bool
	digest                       [32]byte
}

// transitionEnrolledSelector reuses retirement's exact existing graph lock.
// It creates no pins, writes no BPF state, supplies no publisher CLI, and does
// not claim a callback or an accepted hash establishes independent custody.
func transitionEnrolledSelector(ctx context.Context, root string, object, next []byte, accepted [32]byte,
	read func() (selectorTransitionInput, error), persist func([]byte) error, settle func() error,
) (out selectorTransitionResult, err error) {
	if ctx == nil || read == nil || persist == nil || settle == nil {
		return out, errRetirementConfirmation
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledRetirementTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	p, parent, err := lockExistingEnrolledGraph(root, object, true)
	if err != nil {
		return out, err
	}
	defer func() {
		err = errors.Join(err, p.Close(), unlockPinRoot(parent))
		if err != nil {
			if out.attempted || out.already {
				err = errors.Join(errSelectorCommitUnknown, err)
			}
			out.verified = false
			out.digest = [32]byte{}
		}
	}()
	return executeSelectorTransition(ctx, p.receipt, next, accepted, read, persist, settle,
		func() error { return checkPublishedFence(parent, p) },
		func() (uint64, error) { return readState(p) })
}

// executeSelectorTransition runs only inside the held graph-lock boundary.
// After persist is invoked it always tries readback, including on cancellation
// or persistence errors; any indeterminate result is never reported as success.
func executeSelectorTransition(ctx context.Context, measured enrolledGraphReceipt, next []byte, accepted [32]byte,
	read func() (selectorTransitionInput, error), persist func([]byte) error, settle func() error,
	recheck func() error, state func() (uint64, error),
) (out selectorTransitionResult, err error) {
	if ctx == nil || read == nil || persist == nil || settle == nil || recheck == nil || state == nil {
		return out, errRetirementConfirmation
	}
	if !measured.complete() {
		return out, errEnrolledGraphIdentity
	}
	next = bytes.Clone(next)
	if accepted == ([32]byte{}) || sha256.Sum256(next) != accepted {
		return out, errRetirementConfirmation
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := recheck(); err != nil {
			return err
		}
		value, err := state()
		if err != nil {
			return err
		}
		if value == retired {
			return ErrRetired
		}
		return nil
	}
	if err := check(); err != nil {
		return out, err
	}
	input, err := read()
	if err != nil {
		return out, err
	}
	input = input.clone()
	bound, err := fenceretire.OriginalSelectorEnrollment(input.anchor, input.enrollment)
	if err != nil {
		return out, err
	}
	want := enrolledGraphReceipt{birth: graphGeneration(bound.Birth), bootID: bound.BootID,
		objectSHA256: bound.ObjectSHA256, manifestSHA256: bound.ManifestSHA256}
	if err := requireEnrolledReceipt(want, measured); err != nil {
		return out, err
	}
	already, err := fenceretire.ValidateSelectorTransition(input.anchor, input.enrollment, input.current, next, accepted)
	if err != nil {
		return out, err
	}
	if err := check(); err != nil {
		return out, err
	}
	last, err := read()
	if err != nil || !input.equal(last) {
		return out, errors.Join(err, fmt.Errorf("selector custody changed before commit"))
	}
	if err := check(); err != nil {
		return out, err
	}
	out.already = already
	var persistErr error
	if !already {
		out.attempted = true
		persistErr = persist(bytes.Clone(next))
	}
	// Idempotence cannot convert an earlier unknown fsync into success by
	// looking at bytes. Settle must confirm durability without rewriting.
	settleErr := settle()
	got, readErr := read()
	pathErr := recheck()
	if persistErr != nil || settleErr != nil || readErr != nil || pathErr != nil ||
		!bytes.Equal(input.anchor, got.anchor) || !bytes.Equal(input.enrollment, got.enrollment) ||
		!bytes.Equal(next, got.current) {
		return out, errors.Join(errSelectorCommitUnknown, persistErr, settleErr, readErr, pathErr)
	}
	// The custody adapter is responsible for durability, including recovery
	// after an earlier uncertain sync. Matching bytes alone do not supply it.
	out.verified, out.digest = true, accepted
	return out, nil
}
