//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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

// pinSet is each entry of dir with its identity (device, inode), so a test
// can prove the inspector neither added, removed nor replaced a pin.
func pinSet(t *testing.T, dir string) map[string][2]uint64 {
	t.Helper()
	set := map[string][2]uint64{}
	for _, name := range dirEntries(t, dir) {
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(dir, name), &st); err != nil {
			t.Fatal(err)
		}
		set[name] = [2]uint64{uint64(st.Dev), st.Ino}
	}
	return set
}

// racingNodeGraphReader is the kernel reader with a hook between state()
// and recheck(): a real writer changes the graph after it was read.
type racingNodeGraphReader struct {
	nodeGraphReader
	afterState func()
}

func (r *racingNodeGraphReader) state() (uint64, error) {
	word, err := r.nodeGraphReader.state()
	if err == nil && r.afterState != nil {
		r.afterState()
	}
	return word, err
}

func (k *kernelProvision) inspectRacing(t *testing.T, afterState func()) (NodeGraphState, error) {
	t.Helper()
	return inspectNodeGraph(t.Context(), func() (nodeGraphReader, bool, error) {
		r, absent, err := openKernelNodeGraphReader(k.root, Object)
		if err != nil || absent {
			return r, absent, err
		}
		return &racingNodeGraphReader{nodeGraphReader: r, afterState: afterState}, false, nil
	})
}

// retiredKernelGraph provisions a graph and retires it through the uninstall
// path's retirement.
func retiredKernelGraph(t *testing.T) *kernelProvision {
	t.Helper()
	k := newKernelProvision(t)
	if out := k.provision(t, NodeProvisionRequest{Node: "node-a"}); out.Outcome != NodeProvisionCreated {
		t.Fatalf("provision = %+v", out)
	}
	first := k.receipt(t)
	if err := retireEnrolledGraph(context.Background(), k.root, k.object,
		func(context.Context) (enrolledGraphReceipt, error) { return first, nil },
		func(context.Context) error { return nil }); err != nil {
		t.Fatalf("retire: %v", err)
	}
	k.wantInspect(t, NodeGraphRetired)
	return k
}

// Alon on #60: the recheck race was covered by the fake reader only. Here a
// real writer reclaims the retired graph read by state(), and either
// republishes a fresh one or leaves none, before recheck(): never Retired.
func TestKernelInspectNodeGraphRecheckRace(t *testing.T) {
	t.Run("reclaimed and republished", func(t *testing.T) {
		k := retiredKernelGraph(t)
		before := k.receipt(t)
		raced := false
		got, err := k.inspectRacing(t, func() {
			raced = true
			out := k.provision(t, NodeProvisionRequest{ReclaimRetired: true})
			if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Kind != reclaimRetired {
				t.Fatalf("retired reclaim during the inspection = %+v", out)
			}
		})
		if !raced || got != NodeGraphUnknown || err == nil {
			t.Fatalf("inspection across a reclaim and republish = %v, %v (raced %v); want Unknown", got, err, raced)
		}
		t.Logf("inspection across a reclaim and republish = %v: %v", got, err)
		if after := k.receipt(t); after.birth == before.birth {
			t.Fatal("no fresh graph was published")
		}
		// The fresh graph is never registered: armed, not retired.
		k.wantInspect(t, NodeGraphArmed)
	})
	t.Run("reclaimed only", func(t *testing.T) {
		k := retiredKernelGraph(t)
		boot, err := k.env.bootID()
		if err != nil {
			t.Fatal(err)
		}
		raced := false
		got, err := k.inspectRacing(t, func() {
			raced = true
			g, err := openKernelNodeGraph(k.root, k.object, boot)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := g.close(); err != nil {
					t.Error(err)
				}
			}()
			view, err := g.inspectGraph()
			if err != nil || !view.retired() {
				t.Fatalf("graph before the reclaim = %+v, %v; want retired", view, err)
			}
			if err := g.reclaim(context.Background(), enrolledFenceDirectory); err != nil {
				t.Fatalf("reclaim: %v", err)
			}
		})
		if !raced || got != NodeGraphUnknown || err == nil {
			t.Fatalf("inspection across a reclaim = %v, %v (raced %v); want Unknown", got, err, raced)
		}
		t.Logf("inspection across a reclaim = %v: %v", got, err)
		k.wantInspect(t, NodeGraphAbsent)
	})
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
	before := pinSet(t, k.root)
	k.wantInspect(t, NodeGraphRetired)
	k.wantState(t, retired)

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
	k.wantState(t, retired)
	if after := pinSet(t, k.root); !reflect.DeepEqual(after, before) {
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
