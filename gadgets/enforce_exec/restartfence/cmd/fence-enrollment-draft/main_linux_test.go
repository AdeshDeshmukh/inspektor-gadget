//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestDraftCommandRefusesUnpinnedOrAmbiguousInput(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name     string
		args     []string
		raw      string
		exitCode int
	}{
		{"missing pin", nil, "", 2},
		{"extra parameter", []string{validSHA, "extra"}, "", 2},
		{"uppercase pin", []string{strings.ToUpper(validSHA)}, "", 2},
		{"nonhex pin", []string{strings.Repeat("g", 64)}, "", 2},
		{"zero pin", []string{strings.Repeat("0", 64)}, "", 2},
		{"duplicate wrapper member", []string{validSHA}, `{"plan":"YQ==","plan":"Yg==","captures":[]}`, 1},
		{"extra wrapper member", []string{validSHA}, `{"plan":"YQ==","captures":[],"extra":true}`, 1},
		{"oversize", []string{validSHA}, strings.Repeat(" ", maxDraftInput+1), 1},
		{"accepted pin differs from input", []string{validSHA}, `{"plan":"YQ==","captures":[]}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			got := run(tc.args, strings.NewReader(tc.raw), &out, &diag)
			if got != tc.exitCode || out.Len() != 0 || diag.Len() == 0 {
				t.Fatalf("unexpected status/output/diag: %d %q %q", got, &out, &diag)
			}
		})
	}
}
