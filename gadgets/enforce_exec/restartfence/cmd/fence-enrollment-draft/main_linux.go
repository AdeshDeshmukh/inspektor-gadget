//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

const maxDraftInput = 8 << 20

type inputBundle struct {
	Plan     []byte   `json:"plan"`
	Captures [][]byte `json:"captures"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, input io.Reader, out, diag io.Writer) int {
	var digest [32]byte
	if len(args) != 1 || len(args[0]) != hex.EncodedLen(len(digest)) || strings.ToLower(args[0]) != args[0] {
		fmt.Fprintln(diag, "fence-enrollment-draft requires the separately accepted plan SHA256")
		return 2
	}
	if _, err := hex.Decode(digest[:], []byte(args[0])); err != nil || digest == ([32]byte{}) {
		fmt.Fprintln(diag, "fence-enrollment-draft requires the separately accepted plan SHA256")
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxDraftInput+1))
	var bundle inputBundle
	if err != nil || len(raw) > maxDraftInput || json.Unmarshal(raw, &bundle) != nil {
		fmt.Fprintln(diag, "invalid enrollment draft input bundle")
		return 1
	}
	canonical, err := json.Marshal(bundle)
	if err != nil || !bytes.Equal(raw, canonical) {
		fmt.Fprintln(diag, "invalid enrollment draft input bundle")
		return 1
	}
	draft, err := fenceretire.BuildEnrollmentDraft(digest, bundle.Plan, bundle.Captures)
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	// Never write files or call cluster APIs; only emit a staging artifact.
	if err := json.NewEncoder(out).Encode(draft); err != nil {
		fmt.Fprintln(diag, "could not record draft")
		return 1
	}
	return 0
}
