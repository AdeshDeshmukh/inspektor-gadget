//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"testing"
)

func TestProvisionCommandRefusesArgsAndCanceledOperation(t *testing.T) {
	var out, diagnostic bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if code := run(ctx, []string{"--root=fixture"}, &out, &diagnostic); code != 2 ||
		out.Len() != 0 || diagnostic.String() != "fence-provision accepts no arguments\n" {
		t.Fatalf("argument refusal: %d %q %q", code, &out, &diagnostic)
	}
	diagnostic.Reset()
	if code := run(ctx, nil, &out, &diagnostic); code != 1 ||
		out.Len() != 0 || diagnostic.String() != "pristine fence provisioning not attested\n" {
		t.Fatalf("cancellation refusal: %d %q %q", code, &out, &diagnostic)
	}
}
