//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

// These tests load and attach the real fence below a private bpffs parent.
// A graph they create has an empty census and denies nothing.
func requireFenceKernel(t *testing.T) {
	t.Helper()
	if os.Getenv("IG_RESTARTFENCE_KERNEL_TEST") != "1" {
		t.Skip("set IG_RESTARTFENCE_KERNEL_TEST=1 and run as root (go test -exec sudo) on a BPF LSM host")
	}
	if os.Geteuid() != 0 {
		t.Fatal("IG_RESTARTFENCE_KERNEL_TEST needs root")
	}
	if err := hostBPFLSMActive(); err != nil {
		t.Fatalf("kernel test host: %v", err)
	}
}

type kernelProvision struct {
	*provisionFixture
	parent, root string
	object       []byte
	closedKernel bool
}

func newKernelProvision(t *testing.T) *kernelProvision {
	t.Helper()
	requireFenceKernel(t)
	object, err := Object()
	if err != nil {
		t.Fatal(err)
	}
	boot, err := fenceretire.LocalBootID()
	if err != nil {
		t.Fatal(err)
	}
	// A directory of this test's own, so a fixture left by an earlier run
	// that stopped before its cleanup is never reused or removed here.
	base, err := os.MkdirTemp("/sys/fs/bpf", "ig-restartfence-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	parent := filepath.Join(base, "kubescape")
	k := &kernelProvision{provisionFixture: newProvisionFixture(), parent: parent,
		root: filepath.Join(parent, enrolledFenceDirectory), object: object}
	k.env.bootID = func() (string, error) { return boot, nil }
	k.env.object = Object
	k.env.bpfLSM = hostBPFLSMActive
	k.env.cgroupV2 = checkCgroupV2
	k.env.open = func(object []byte, boot string) (nodeGraphSession, error) {
		g, err := openKernelNodeGraph(k.root, object, boot)
		if err != nil {
			return nil, err
		}
		k.opened = true
		return closeTracker{g, k}, nil
	}
	k.records.bootOverride = boot
	return k
}

// closeTracker lets the fixture check that every run released the lock.
type closeTracker struct {
	nodeGraphSession
	k *kernelProvision
}

func (c closeTracker) close() error {
	c.k.closedKernel = true
	return c.nodeGraphSession.close()
}

func (k *kernelProvision) provision(t *testing.T, req NodeProvisionRequest) NodeProvisionOutcome {
	t.Helper()
	k.records.outcomes, k.log, k.opened, k.closedKernel = nil, nil, false, false
	out := runNodeProvision(context.Background(), req, k.env)
	if k.opened && !k.closedKernel {
		t.Fatal("graph lock not released")
	}
	if !out.Recorded {
		t.Fatalf("outcome not recorded: %+v", out)
	}
	return out
}

func (k *kernelProvision) receipt(t *testing.T) enrolledGraphReceipt {
	t.Helper()
	got, err := inspectEnrolledGraph(k.root, k.object)
	if err != nil {
		t.Fatalf("inspect enrolled graph: %v", err)
	}
	return got
}

func (k *kernelProvision) open(ctx context.Context) (*Fence, error) {
	return openEnrolledStartup(ctx, k.root, k.object, func(context.Context) (startupEnrollment, error) {
		rec := k.records.enrollment
		if rec == nil {
			return startupEnrollment{}, fenceretire.ErrNodeEnrollmentAbsent
		}
		return startupEnrollment{graph: enrolledGraphReceipt{birth: rec.Birth, bootID: rec.BootID,
			objectSHA256: rec.ObjectSHA256, manifestSHA256: rec.ManifestSHA256}, authoritySHA256: [32]byte{1}}, nil
	})
}

func TestKernelNodeProvisionLifecycle(t *testing.T) {
	k := newKernelProvision(t)
	ctx := context.Background()

	// Fresh boot: the parent is created 0700 on bpffs, then the graph.
	out := k.provision(t, NodeProvisionRequest{Node: "node-a"})
	if out.Outcome != NodeProvisionCreated {
		t.Fatalf("first run = %+v", out)
	}
	var st unix.Stat_t
	if err := unix.Stat(k.parent, &st); err != nil || st.Mode&0o7777 != 0o700 || st.Uid != 0 {
		t.Fatalf("parent mode %o uid %d: %v", st.Mode&0o7777, st.Uid, err)
	}
	first := k.receipt(t)
	if !nodeRecordMatches(*k.records.enrollment, first) {
		t.Fatalf("record %+v does not name the created graph %+v", k.records.enrollment, first)
	}
	if out := k.provision(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionNoOp {
		t.Fatalf("second run = %+v", out)
	}

	// The designated start adopts it; a second incarnation is ErrLiveIncarnation.
	f, err := k.open(ctx)
	if err != nil {
		t.Fatalf("open provisioned graph: %v", err)
	}
	defer f.Close()
	if _, err := f.Register(); err != nil {
		t.Fatalf("register: %v", err)
	}
	other, err := k.open(ctx)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	if _, err := other.Register(); !errors.Is(err, ErrLiveIncarnation) {
		t.Fatalf("second incarnation = %v, want ErrLiveIncarnation", err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if out := k.provision(t, NodeProvisionRequest{ReclaimRetired: true}); out.Outcome != NodeProvisionNoOp {
		t.Fatalf("provisioning touched a live graph: %+v", out)
	}
	if err := f.Arm(); err != nil {
		t.Fatalf("arm: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// A registered graph without its record is never reclaimed.
	record := k.records.enrollment
	k.records.enrollment = nil
	out = k.provision(t, NodeProvisionRequest{ReclaimRetired: true})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonGraphNoRecord {
		t.Fatalf("registered record-less graph = %+v", out)
	}
	if k.receipt(t) != first {
		t.Fatal("registered graph changed")
	}
	k.records.enrollment = record

	// Retire it: refused without the reclaim flag, and the designated start
	// reports ErrRetired with or without the record.
	if err := withHeldEnrolledGraph(k.root, k.object, func(p *pinnedFence) error {
		return p.maps["fence_state"].Put(uint32(0), uint64(retired))
	}); err != nil {
		t.Fatal(err)
	}
	out = k.provision(t, NodeProvisionRequest{})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonRetired || !errors.Is(out.Err(), ErrRetired) {
		t.Fatalf("retired without reclaim = %+v", out)
	}
	if _, err := k.open(ctx); !errors.Is(err, ErrRetired) {
		t.Fatalf("designated start on a retired graph = %v", err)
	}
	k.records.enrollment = nil
	if _, err := k.open(ctx); !errors.Is(err, ErrRetired) {
		t.Fatalf("designated start on a record-less retired graph = %v", err)
	}
	k.records.enrollment = record

	out = k.provision(t, NodeProvisionRequest{ReclaimRetired: true})
	if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Kind != reclaimRetired ||
		out.Reclaimed.LastIncarnation != 1 || len(k.records.reclaims) != 1 {
		t.Fatalf("retired reclaim = %+v", out)
	}
	second := k.receipt(t)
	if second.birth == first.birth || !nodeRecordMatches(*k.records.enrollment, second) {
		t.Fatalf("reclaim did not create and enroll a fresh graph: %+v", second)
	}

	// A never-registered graph without a record is reclaimed and recreated;
	// after this boot's retired reclaim, only with a fresh opt-in.
	k.records.enrollment = nil
	out = k.provision(t, NodeProvisionRequest{})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonRetired || k.receipt(t) != second {
		t.Fatalf("never-registered reclaim after a retired reclaim, no opt-in = %+v", out)
	}
	out = k.provision(t, NodeProvisionRequest{ReclaimRetired: true})
	if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Kind != reclaimNeverRegistered ||
		out.Reclaimed.Set != enrolledFenceDirectory {
		t.Fatalf("never-registered reclaim = %+v", out)
	}
	if third := k.receipt(t); third.birth == second.birth {
		t.Fatal("never-registered graph not replaced")
	}
}

func TestKernelNodeProvisionPendingSets(t *testing.T) {
	k := newKernelProvision(t)
	if err := os.MkdirAll(k.parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(k.parent, 0o700); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(k.parent, enrolledFenceDirectory+"_tmp")

	// An interrupted creation that pinned only maps.
	if err := os.Mkdir(pending, 0o700); err != nil {
		t.Fatal(err)
	}
	input, err := prepareFenceInput(k.object)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range nodeProofMaps {
		m, err := ebpf.NewMap(input.spec.Maps[name])
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Pin(filepath.Join(pending, fenceMapPin(name))); err != nil {
			t.Fatal(err)
		}
		m.Close()
	}
	out := k.provision(t, NodeProvisionRequest{})
	if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Kind != reclaimNeverRegistered ||
		out.Reclaimed.Set != enrolledFenceDirectory+"_tmp" {
		t.Fatalf("pending maps-only set = %+v", out)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Fatalf("pending set left: %v", err)
	}
	k.receipt(t)

	// A pending set whose state was written is not proven never-registered.
	k.records.enrollment = nil
	if err := os.Rename(k.root, pending); err != nil {
		t.Fatal(err)
	}
	state, err := ebpf.LoadPinnedMap(filepath.Join(pending, fenceMapPin("fence_state")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Put(uint32(0), uint64(5)); err != nil {
		t.Fatal(err)
	}
	state.Close()
	out = k.provision(t, NodeProvisionRequest{ReclaimRetired: true})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonPendingSet {
		t.Fatalf("pending set with a live state = %+v", out)
	}
	if _, err := os.Lstat(filepath.Join(pending, fenceLinkPin("fence_exec"))); err != nil {
		t.Fatalf("refused pending set was changed: %v", err)
	}

	// Foreign entries are retained and refused.
	if err := os.RemoveAll(pending); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(k.parent, "fence-v3"), 0o700); err != nil {
		t.Fatal(err)
	}
	out = k.provision(t, NodeProvisionRequest{})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonForeignEntry {
		t.Fatalf("legacy sibling = %+v", out)
	}
}

func TestKernelNodeProvisionRefusesUntrustedParent(t *testing.T) {
	k := newKernelProvision(t)
	if err := os.MkdirAll(k.parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(k.parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if out := k.provision(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionRefused || out.Reason != ReasonGraphParent {
		t.Fatalf("0755 parent = %+v", out)
	}
	if entries, err := os.ReadDir(k.parent); err != nil || len(entries) != 0 {
		t.Fatalf("created below an untrusted parent: %v %v", entries, err)
	}

	outside := filepath.Join(t.TempDir(), "kubescape", enrolledFenceDirectory)
	k.root = outside
	if out := k.provision(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionRefused || out.Reason != ReasonGraphParent {
		t.Fatalf("parent outside bpffs = %+v", out)
	}
	if _, err := os.Lstat(filepath.Dir(outside)); !os.IsNotExist(err) {
		t.Fatalf("parent created outside bpffs: %v", err)
	}
}

// swapOnReclaim replaces the inspected set's directory just before reclaim.
type swapOnReclaim struct {
	nodeGraphSession
	swap func() error
}

func (s swapOnReclaim) reclaim(ctx context.Context, set string) error {
	if err := s.swap(); err != nil {
		return err
	}
	return s.nodeGraphSession.reclaim(ctx, set)
}

// A missing parent below bpffs is ErrGraphAbsent. A graph swapped for another
// directory between inspection and reclaim is refused and both are retained.
func TestKernelNodeProvisionReclaimRefusesSwappedSet(t *testing.T) {
	k := newKernelProvision(t)
	if _, _, err := lockExistingEnrolledGraph(k.root, k.object, false); !errors.Is(err, ErrGraphAbsent) {
		t.Fatalf("missing parent below bpffs = %v, want ErrGraphAbsent", err)
	}
	if out := k.provision(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionCreated {
		t.Fatalf("create = %+v", out)
	}
	original := k.receipt(t)
	k.records.enrollment = nil // record-less and never registered: reclaimable

	moved := filepath.Join(k.parent, "swapped-original")
	open := k.env.open
	k.env.open = func(object []byte, boot string) (nodeGraphSession, error) {
		s, err := open(object, boot)
		if err != nil {
			return nil, err
		}
		return swapOnReclaim{s, func() error {
			if err := os.Rename(k.root, moved); err != nil {
				return err
			}
			return os.Mkdir(k.root, 0o700)
		}}, nil
	}
	out := k.provision(t, NodeProvisionRequest{})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonReclaimFailed || !strings.Contains(out.Detail, "changed since inspection") {
		t.Fatalf("reclaim of a swapped set = %+v", out)
	}
	if entries, err := os.ReadDir(k.root); err != nil || len(entries) != 0 {
		t.Fatalf("swapped-in directory changed: %v %v", entries, err)
	}
	if _, err := os.Lstat(filepath.Join(k.parent, enrolledFenceDirectory+"_tmp")); !os.IsNotExist(err) {
		t.Fatalf("swapped-in directory moved to pending: %v", err)
	}
	if err := os.Remove(k.root); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, k.root); err != nil {
		t.Fatal(err)
	}
	if k.receipt(t) != original {
		t.Fatal("inspected graph changed by a refused reclaim")
	}
}

// A set swapped in between inspection and recording its identity must not
// take the inspected set's place: the identity is read from the inspected
// directory's descriptor, so the reclaim refuses the replacement.
func TestKernelNodeProvisionReclaimRefusesSetSwappedBeforeRemember(t *testing.T) {
	k := newKernelProvision(t)
	if out := k.provision(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionCreated {
		t.Fatalf("create = %+v", out)
	}
	original := k.receipt(t)
	k.records.enrollment = nil // record-less and never registered: reclaimable

	moved := filepath.Join(k.parent, "swapped-original")
	open := k.env.open
	k.env.open = func(object []byte, boot string) (nodeGraphSession, error) {
		s, err := open(object, boot)
		if err != nil {
			return nil, err
		}
		s.(closeTracker).nodeGraphSession.(*kernelNodeGraph).beforeRemember = func(string) error {
			if err := os.Rename(k.root, moved); err != nil {
				return err
			}
			return os.Mkdir(k.root, 0o700)
		}
		return s, nil
	}
	out := k.provision(t, NodeProvisionRequest{})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonReclaimFailed || !strings.Contains(out.Detail, "changed since inspection") {
		t.Fatalf("reclaim of a set swapped before remember = %+v", out)
	}
	if entries, err := os.ReadDir(k.root); err != nil || len(entries) != 0 {
		t.Fatalf("swapped-in directory changed: %v %v", entries, err)
	}
	if err := os.Remove(k.root); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, k.root); err != nil {
		t.Fatal(err)
	}
	if k.receipt(t) != original {
		t.Fatal("inspected graph changed by a refused reclaim")
	}
}
