//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"context"
	"crypto/sha256"
	"fmt"
)

type selectedRetirement struct {
	observation designatedObservation
	recheck     func(context.Context) error
}

func observeRetirementWithSelector(ctx context.Context, anchorRead, selectorRead func() ([]byte, error),
	projectedRead func(string, int64) ([]byte, error), observe enrollmentObserver,
) (selectedRetirement, error) {
	if selectorRead == nil || observe == nil {
		return selectedRetirement{}, errEnrollment
	}
	return withProtectedScope(ctx, anchorRead, projectedRead, func(ctx context.Context, origin designatedScope) (selectedRetirement, error) {
		raw, err := selectorRead()
		if err != nil {
			return selectedRetirement{}, fmt.Errorf("%w: retirement selector unavailable", errEnrollment)
		}
		selectorHash := sha256.Sum256(raw)
		scope, err := selectRetirementScope(raw, origin)
		if err != nil {
			return selectedRetirement{}, err
		}
		got, err := observeBoundScope(ctx, scope, observe)
		if err != nil {
			return selectedRetirement{}, err
		}
		if r, expected := got.intent, scope.local; r.namespace != expected.namespace ||
			r.release != expected.release || r.releaseUID != expected.releaseUID || r.revision != expected.revision {
			return selectedRetirement{}, fmt.Errorf("%w: observed release does not match retirement selector", errEnrollment)
		}
		recheck := func(ctx context.Context) error {
			if ctx == nil {
				return errEnrollment
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			anchor, err := anchorRead()
			if err != nil || sha256.Sum256(anchor) != origin.authoritySHA256 {
				return fmt.Errorf("%w: original retirement authority changed", errEnrollment)
			}
			document, err := projectedRead(projectedEnrollmentPath, maxEnrollmentRecord)
			if err != nil || sha256.Sum256(document) != origin.enrollmentSHA256 {
				return fmt.Errorf("%w: original retirement enrollment changed", errEnrollment)
			}
			last, err := selectorRead()
			if err != nil || sha256.Sum256(last) != selectorHash {
				return fmt.Errorf("%w: retirement selector changed", errEnrollment)
			}
			return ctx.Err()
		}
		return selectedRetirement{observation: got, recheck: recheck}, nil
	})
}
