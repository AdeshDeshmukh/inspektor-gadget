//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

// Command fence-provision is the node-local, per-boot fence provisioner.
// node-agent runs it as a child process before opening the designated fence.
// It prints the outcome as one JSON line and exits 0 for every printed
// outcome, including a refusal: the caller decides. It exits 2 for a usage
// error and 3 when the outcome could not be printed.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

// Loading and attaching the fence takes well under this on supported kernels.
const provisionTimeout = 60 * time.Second

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, restartfence.ProvisionNodeLocal))
}

func run(args []string, out, diag io.Writer, provision func(context.Context, restartfence.NodeProvisionRequest) restartfence.NodeProvisionOutcome) int {
	flags := flag.NewFlagSet("fence-provision", flag.ContinueOnError)
	flags.SetOutput(diag)
	var req restartfence.NodeProvisionRequest
	flags.StringVar(&req.Node, "node", os.Getenv("NODE_NAME"), "node name (diagnostics only; default $NODE_NAME)")
	flags.StringVar(&req.Namespace, "namespace", "", "release namespace (diagnostics only)")
	flags.StringVar(&req.Release, "release", "", "release name (diagnostics only)")
	flags.BoolVar(&req.ReclaimRetired, "reclaim-retired", false,
		"remove a retired tombstone of this boot before creating a fresh graph. Pass only when no FenceRetirement "+
			"request exists for this namespace/release (API unreachable: do not pass), this agent's DaemonSet has no "+
			"deletionTimestamp, and the retirement consumer retires any adopted graph whenever a request for the release exists")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(diag, "fence-provision takes no arguments")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), provisionTimeout)
	defer cancel()
	outcome := provision(ctx, req)
	if err := json.NewEncoder(out).Encode(outcome); err != nil {
		fmt.Fprintln(diag, "could not print the provisioning outcome:", err)
		return 3
	}
	return 0
}
