//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

// ErrGraphLocked reports that another operation held the enrolled graph's
// parent lock. Nothing was confirmed or written. The caller bounds retries;
// this package never waits for or retries the lock.
var ErrGraphLocked = errors.New("enrolled fence graph is locked by another operation")

// RetirementReceipt identifies the enrolled graph whose sticky retirement was
// written and read back. It is never returned for a partial or unknown result.
type RetirementReceipt struct {
	Birth          [32]byte
	BootID         string
	ObjectSHA256   [32]byte
	ManifestSHA256 [32]byte
}

// RetireDesignatedByOwner retires the independently enrolled graph for an
// authorized uninstall request. recheck runs under the graph lock immediately
// before the write; any error refuses. Errors never attest retirement.
//
// The retirement write is not rolled back. An error before the write leaves
// the fence armed; an error after it (readback, close, unlock) leaves the
// state unknown: the fence may already have stopped enforcing. An error
// therefore never proves that protection is still armed; callers must read
// the state back.
//
// It checks only the local enrollment: that the graph is the one this node's
// designated enrollment (the node-local record, or else the fleet-wide one)
// names. It does not authorize the uninstall itself; that
// authorization is entirely the caller's recheck.
func RetireDesignatedByOwner(ctx context.Context, recheck func(context.Context) error) (RetirementReceipt, error) {
	object, err := Object()
	if err != nil {
		return RetirementReceipt{}, err
	}
	return retireDesignatedByOwner(ctx, func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
		return retireEnrolledGraph(ctx, enrolledHelperRoot, object, confirm, recheck)
	}, fenceretire.ReadDesignatedEnrollment, recheck)
}

// The seam stays private and is bound to the fixed root and reader above.
func retireDesignatedByOwner(ctx context.Context,
	apply func(context.Context, func(context.Context) (enrolledGraphReceipt, error), func(context.Context) error) error,
	read func(context.Context) (fenceretire.StartupEnrollment, error),
	recheck func(context.Context) error,
) (RetirementReceipt, error) {
	if ctx == nil || apply == nil || read == nil || recheck == nil {
		return RetirementReceipt{}, errRetirementConfirmation
	}
	if err := ctx.Err(); err != nil {
		return RetirementReceipt{}, err
	}
	var confirmed enrolledGraphReceipt
	confirming, checked := false, false
	err := apply(ctx, func(held context.Context) (enrolledGraphReceipt, error) {
		confirming = true
		if held == nil {
			return enrolledGraphReceipt{}, errRetirementConfirmation
		}
		got, err := read(held)
		if err != nil {
			return enrolledGraphReceipt{}, err
		}
		confirmed = enrolledGraphReceipt{birth: graphGeneration(got.Birth), bootID: got.BootID,
			objectSHA256: got.ObjectSHA256, manifestSHA256: got.ManifestSHA256}
		return confirmed, nil
	}, func(held context.Context) error {
		err := recheck(held)
		checked = err == nil
		return err
	})
	if err != nil {
		// Confirmation runs only under the held lock, so contention can be
		// reported only before it; nothing was written at that point.
		if !confirming && errors.Is(err, unix.EWOULDBLOCK) {
			return RetirementReceipt{}, fmt.Errorf("%w: %w", ErrGraphLocked, err)
		}
		return RetirementReceipt{}, err
	}
	if !checked || !confirmed.complete() {
		return RetirementReceipt{}, errRetirementConfirmation
	}
	return RetirementReceipt{Birth: confirmed.birth, BootID: confirmed.bootID,
		ObjectSHA256: confirmed.objectSHA256, ManifestSHA256: confirmed.manifestSHA256}, nil
}
