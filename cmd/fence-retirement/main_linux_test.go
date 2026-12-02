//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"runtime"
	"testing"
)

func TestCommandRejectsAllArgumentsBeforeOperation(t *testing.T) {
	for _, args := range [][]string{{""}, {"--help"}, {"--root=/elsewhere"}, {"another", "graph"}} {
		var out, errOut bytes.Buffer
		if code := run(t.Context(), args, &out, &errOut); code != 2 || out.Len() != 0 ||
			errOut.String() != "fence-retirement accepts no arguments\n" {
			t.Fatalf("arguments accepted or reported effect: args=%q stdout=%q stderr=%q status=%d", args, &out, &errOut, code)
		}
	}
}

func TestCommandCancellationDoesNotAttest(t *testing.T) {
	// An unsupported architecture also refuses here. On amd64 and arm64 this exercises
	// cancellation before the real graph and API path may be opened.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, errOut bytes.Buffer
	if code := run(ctx, nil, &out, &errOut); code != 1 || out.Len() != 0 ||
		errOut.String() != "fence retirement not attested\n" {
		t.Fatalf("%s refused run must not report success: stdout=%q stderr=%q status=%d", runtime.GOARCH, &out, &errOut, code)
	}
}
