//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"runtime"
	"testing"
)

func TestOpenDesignatedCanceledBeforeFixedHostIO(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := OpenDesignated(ctx)
	if got != nil || err == nil || (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") && !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled or unsupported startup returned a handle: %v %v", got, err)
	}
}
