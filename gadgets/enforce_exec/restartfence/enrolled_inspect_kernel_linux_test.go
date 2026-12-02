//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func (k *kernelProvision) inspect(t *testing.T) (NodeGraphState, error) {
	t.Helper()
	return k.inspectWith(t, Object)
}

func (k *kernelProvision) inspectWith(t *testing.T, object func() ([]byte, error)) (NodeGraphState, error) {
	t.Helper()
	return inspectNodeGraph(t.Context(), func() (nodeGraphReader, bool, error) {
		return openKernelNodeGraphReader(k.root, object)
	})
}

func (k *kernelProvision) wantInspect(t *testing.T, want NodeGraphState) {
	t.Helper()
	got, err := k.inspect(t)
	if got != want || (err != nil) != (want == NodeGraphUnknown) {
		t.Fatalf("inspect = %v, %v; want %v", got, err, want)
	}
	if err != nil {
		t.Logf("inspect = %v: %v", got, err)
	}
}

func (k *kernelProvision) wantState(t *testing.T, want uint64) {
	t.Helper()
	if err := withHeldEnrolledGraph(k.root, k.object, func(p *pinnedFence) error {
		state, err := readState(p)
		if err == nil && state != want {
			t.Errorf("state %d, want %d", state, want)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// dirEntries lists the parent, so a test can prove the inspector added
// nothing.
func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	all, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range all {
		names = append(names, e.Name())
	}
	return names
}

func TestKernelInspectNodeGraph(t *testing.T) {
	k := newKernelProvision(t)
	ctx := context.Background()

	// No parent yet, below bpffs: absent, and the parent is not created.
	k.wantInspect(t, NodeGraphAbsent)
	if _, err := os.Lstat(k.parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspection created the parent: %v", err)
	}

	// An empty parent is absent too.
	if err := os.Mkdir(k.parent, 0o700); err != nil {
		t.Fatal(err)
	}
	k.wantInspect(t, NodeGraphAbsent)
	if names := dirEntries(t, k.parent); len(names) != 0 {
		t.Fatalf("inspection created %v", names)
	}

	// A never-registered graph may deny exec.
	if out := k.provision(t, NodeProvisionRequest{Node: "node-a"}); out.Outcome != NodeProvisionCreated {
		t.Fatalf("provision = %+v", out)
	}
	first := k.receipt(t)
	k.wantInspect(t, NodeGraphArmed)

	// Registered (state is the live incarnation): armed, and the inspection
	// leaves the state word as it was. Arm then clears the word: still armed.
	f, err := k.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	incarnation, err := f.Register()
	if err != nil {
		t.Fatal(err)
	}
	k.wantState(t, incarnation)
	k.wantInspect(t, NodeGraphArmed)
	k.wantState(t, incarnation)
	if err := f.Arm(); err != nil {
		t.Fatal(err)
	}
	k.wantInspect(t, NodeGraphArmed)
	k.wantState(t, 0)

	// A different object (same ELF, other digest) cannot vouch for the graph.
	foreign := func() ([]byte, error) { return append(append([]byte(nil), k.object...), 0), nil }
	if got, err := k.inspectWith(t, foreign); got != NodeGraphUnknown || err == nil {
		t.Fatalf("foreign object = %v, %v", got, err)
	} else {
		t.Logf("foreign object = %v: %v", got, err)
	}

	// Retire through the uninstall path's retirement.
	if err := retireEnrolledGraph(ctx, k.root, k.object,
		func(context.Context) (enrolledGraphReceipt, error) { return first, nil },
		func(context.Context) error { return nil }); err != nil {
		t.Fatalf("retire: %v", err)
	}
	before := dirEntries(t, k.root)
	k.wantInspect(t, NodeGraphRetired)

	// The inspector takes no lock: it neither waits for nor refuses on an
	// exclusive holder.
	held, err := lockPinRootMode(k.root, false, enrolledPinProfile, true)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	k.wantInspect(t, NodeGraphRetired)
	if waited := time.Since(start); waited > 5*time.Second {
		t.Fatalf("inspection waited %v on the held lock", waited)
	}
	if err := unlockPinRoot(held); err != nil {
		t.Fatal(err)
	}
	if after := dirEntries(t, k.root); len(after) != len(before) {
		t.Fatalf("pins changed: %v -> %v", before, after)
	}

	// A pending set next to the retired graph proves nothing.
	pending := filepath.Join(k.parent, enrolledFenceDirectory+"_tmp")
	if err := os.Mkdir(pending, 0o700); err != nil {
		t.Fatal(err)
	}
	k.wantInspect(t, NodeGraphUnknown)
	if err := os.Remove(pending); err != nil {
		t.Fatal(err)
	}

	// So does a legacy graph name.
	legacy := filepath.Join(k.parent, fenceDirectory)
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	k.wantInspect(t, NodeGraphUnknown)
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	k.wantInspect(t, NodeGraphRetired)

	// A retired graph with a missing pin is not provably the retired graph.
	if err := os.Rename(filepath.Join(k.root, fenceMapPin("fence_cgroups")), filepath.Join(k.parent, "stash")); err != nil {
		t.Fatal(err)
	}
	k.wantInspect(t, NodeGraphUnknown)
	if err := os.Rename(filepath.Join(k.parent, "stash"), filepath.Join(k.root, fenceMapPin("fence_cgroups"))); err != nil {
		t.Fatal(err)
	}
	k.wantInspect(t, NodeGraphRetired)
}
