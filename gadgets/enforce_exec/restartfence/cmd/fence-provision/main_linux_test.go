//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"syscall"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence"
)

func TestRefusalExitsZeroWithOutcome(t *testing.T) {
	var got restartfence.NodeProvisionRequest
	provision := func(ctx context.Context, req restartfence.NodeProvisionRequest) restartfence.NodeProvisionOutcome {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("provisioning without a deadline")
		}
		got = req
		return restartfence.NodeProvisionOutcome{Format: 1, Outcome: restartfence.NodeProvisionRefused,
			Reason: restartfence.ReasonBPFLSMInactive, Recorded: true}
	}
	var out, diag bytes.Buffer
	code := run([]string{"-node", "node-a", "-namespace", "kubescape", "-release", "kubescape", "-reclaim-retired"}, &out, &diag, provision)
	if code != 0 {
		t.Fatalf("refusal exit code %d (%s)", code, diag.String())
	}
	if got != (restartfence.NodeProvisionRequest{Node: "node-a", Namespace: "kubescape", Release: "kubescape", ReclaimRetired: true}) {
		t.Fatalf("request = %+v", got)
	}
	var outcome restartfence.NodeProvisionOutcome
	if err := json.Unmarshal(out.Bytes(), &outcome); err != nil || outcome.Reason != restartfence.ReasonBPFLSMInactive {
		t.Fatalf("printed outcome %q: %v", out.String(), err)
	}
}

func TestReclaimIsOffByDefault(t *testing.T) {
	t.Setenv("NODE_NAME", "node-b")
	var got restartfence.NodeProvisionRequest
	code := run(nil, &bytes.Buffer{}, &bytes.Buffer{}, func(_ context.Context, req restartfence.NodeProvisionRequest) restartfence.NodeProvisionOutcome {
		got = req
		return restartfence.NodeProvisionOutcome{Outcome: restartfence.NodeProvisionCreated}
	})
	if code != 0 || got.ReclaimRetired || got.Node != "node-b" {
		t.Fatalf("code %d request %+v", code, got)
	}
}

func TestUsageErrorsExitTwo(t *testing.T) {
	never := func(context.Context, restartfence.NodeProvisionRequest) restartfence.NodeProvisionOutcome {
		t.Fatal("provisioned on a usage error")
		return restartfence.NodeProvisionOutcome{}
	}
	for _, args := range [][]string{{"extra"}, {"-unknown"}} {
		if code := run(args, &bytes.Buffer{}, &bytes.Buffer{}, never); code != 2 {
			t.Fatalf("%v: exit code %d", args, code)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

func TestUnprintableOutcomeExitsThree(t *testing.T) {
	var diag bytes.Buffer
	code := run(nil, failingWriter{}, &diag, func(context.Context, restartfence.NodeProvisionRequest) restartfence.NodeProvisionOutcome {
		return restartfence.NodeProvisionOutcome{Outcome: restartfence.NodeProvisionRefused, Reason: restartfence.ReasonNotRoot}
	})
	if code != 3 || !strings.Contains(diag.String(), "could not print") {
		t.Fatalf("unprintable outcome: exit code %d (%s)", code, diag.String())
	}
}
