// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenPublishedFenceDoesNotConflateGraphRefusalWithAbsence(t *testing.T) {
	base := t.TempDir()
	parent, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	target := filepath.Join(base, enrolledFenceDirectory)
	p, present, err := openPublishedFence(parent, target, fenceInput{}, enrolledPinProfile)
	if p != nil || present || err != nil {
		t.Fatalf("missing basename must be unambiguously absent: %v %t %v", p, present, err)
	}
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	p, present, err = openPublishedFence(parent, target, fenceInput{}, enrolledPinProfile)
	if p != nil || !present || err == nil || !strings.Contains(err.Error(), "bpffs") {
		t.Fatalf("an invalid existing directory must not look absent: %v %t %v", p, present, err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("present invalid graph must be retained: %v", err)
	}
}

func TestEnrolledOperationsRefuseUnboundInputs(t *testing.T) {
	if err := retireEnrolledGraph(t.Context(), "invalid", nil, nil, nil); !errors.Is(err, errRetirementConfirmation) {
		t.Fatalf("not refused before any graph path operations: %v", err)
	}
	called := false
	wrongProfile := "/sys/fs/bpf/kubescape/" + fenceDirectory
	if err := withHeldEnrolledGraph(wrongProfile, nil, func(*pinnedFence) error {
		called = true
		return nil
	}); err == nil || !strings.Contains(err.Error(), "pin profile") || called {
		t.Fatalf("legacy path was not rejected before any operation: %v", err)
	}
	if got, err := inspectEnrolledGraph(wrongProfile, nil); got != (enrolledGraphReceipt{}) || err == nil {
		t.Fatalf("legacy path returned a receipt or success: %+v %v", got, err)
	}
}
