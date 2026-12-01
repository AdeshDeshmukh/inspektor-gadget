//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, diagnostic io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(diagnostic, "fence-provision accepts no arguments")
		return 2
	}
	got, err := restartfence.RunPristineProvision(ctx)
	if err != nil {
		fmt.Fprintln(diagnostic, "pristine fence provisioning not attested")
		return 1
	}
	if err := json.NewEncoder(out).Encode(got); err != nil {
		fmt.Fprintln(diagnostic, "fence provisioning evidence could not be recorded")
		return 1
	}
	return 0
}
