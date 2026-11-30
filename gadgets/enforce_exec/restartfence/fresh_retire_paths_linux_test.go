// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestTryPinParentRefusesContendedOrdinaryDirectory(t *testing.T) {
	base := t.TempDir()
	holder, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	waiter, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = waiter.Close() })

	if err := flockPinParent(holder, false); err != nil {
		t.Fatal(err)
	}
	if err := flockPinParent(waiter, true); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("second open must refuse held lock without waiting: %v", err)
	}
	if err := unlockPinRoot(holder); err != nil {
		t.Fatal(err)
	}
	if err := flockPinParent(waiter, true); err != nil {
		t.Fatalf("a released lock must allow the next independent open: %v", err)
	}
	if err := unlockPinRoot(waiter); err != nil {
		t.Fatal(err)
	}
}

func TestRetireEnrolledEntryDoesNotConfirmOnCancellationOrLegacyPath(t *testing.T) {
	calls := 0
	confirm := func(context.Context) (enrolledGraphReceipt, error) {
		calls++
		return retireTestReceipt(), nil
	}
	base := t.TempDir()
	legacy := filepath.Join(base, fenceDirectory)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := retireEnrolledGraph(ctx, legacy, nil, confirm, func(context.Context) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled entry attempted setup: %v", err)
	}
	if err := retireEnrolledGraph(t.Context(), legacy, nil, confirm, func(context.Context) error { return nil }); err == nil || !strings.Contains(err.Error(), "pin profile") {
		t.Fatalf("legacy pin path was not rejected: %v", err)
	}
	if calls != 0 {
		t.Fatalf("confirmed %d times without an attested existing graph", calls)
	}
	if _, err := os.Lstat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected legacy path state: %v", err)
	}
}
