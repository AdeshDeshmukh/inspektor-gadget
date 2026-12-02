//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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

// pendingLinkIDs returns the link ID behind each link pin in dir.
func pendingLinkIDs(t *testing.T, dir string, programs []string) map[string]link.ID {
	t.Helper()
	ids := map[string]link.ID{}
	for _, prog := range programs {
		l, err := link.LoadPinnedLink(filepath.Join(dir, fenceLinkPin(prog)), nil)
		if err != nil {
			t.Fatal(err)
		}
		info, err := l.Info()
		l.Close()
		if err != nil {
			t.Fatal(err)
		}
		ids[prog] = info.ID
	}
	return ids
}

// linkAlive reports whether the kernel still holds the link.
func linkAlive(id link.ID) bool {
	l, err := link.NewFromID(id)
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// A root-planted pending set holding another graph's link pins (here its last
// ones) next to zeroed maps of the right shape reads as never registered by
// name. The link check refuses it and the other graph stays attached.
func TestKernelNodeProvisionRefusesPendingSetWithForeignLinks(t *testing.T) {
	k := newKernelProvision(t)
	if out := k.provision(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionCreated {
		t.Fatalf("create = %+v", out)
	}
	original := k.receipt(t)
	k.records.enrollment = nil // without the link check, the planted set would be reclaimable
	other := filepath.Join(k.parent, "other-graph")
	if err := os.Rename(k.root, other); err != nil {
		t.Fatal(err)
	}
	input, err := prepareFenceInput(k.object)
	if err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(k.parent, enrolledFenceDirectory+"_tmp")
	if err := os.Mkdir(pending, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range sortedKeys(input.spec.Maps) {
		m, err := ebpf.NewMap(input.spec.Maps[name])
		if err != nil {
			t.Fatal(err)
		}
		err = m.Pin(filepath.Join(pending, fenceMapPin(name)))
		m.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	programs := sortedKeys(input.spec.Programs)
	ids := pendingLinkIDs(t, other, programs)
	for _, prog := range programs {
		if err := os.Rename(filepath.Join(other, fenceLinkPin(prog)), filepath.Join(pending, fenceLinkPin(prog))); err != nil {
			t.Fatal(err)
		}
	}

	out := k.provision(t, NodeProvisionRequest{ReclaimRetired: true})
	if out.Outcome != NodeProvisionRefused || out.Reason != ReasonPendingSet || out.Reclaimed != nil ||
		!strings.Contains(out.Detail, "not bound to the set's own maps") {
		t.Fatalf("pending set with foreign links = %+v", out)
	}
	if len(k.records.reclaims) != 0 {
		t.Fatalf("reclaim evidence written for a refused set: %v", k.records.reclaims)
	}
	for _, prog := range programs {
		if _, err := os.Lstat(filepath.Join(pending, fenceLinkPin(prog))); err != nil {
			t.Fatalf("refused pending set lost %s: %v", prog, err)
		}
		if !linkAlive(ids[prog]) {
			t.Fatalf("other graph's %s link was detached", prog)
		}
	}

	// Moving the pins back restores the other graph unchanged.
	for _, prog := range programs {
		if err := os.Rename(filepath.Join(pending, fenceLinkPin(prog)), filepath.Join(other, fenceLinkPin(prog))); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(pending); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, k.root); err != nil {
		t.Fatal(err)
	}
	if k.receipt(t) != original {
		t.Fatal("other graph changed by a refused reclaim")
	}
}

// A genuine half-built set (its creator killed after some link pins, or just
// before publishing) runs this set's own programs on this set's maps: it is
// still proven never registered and reclaimed, detaching its links.
func TestKernelNodeProvisionReclaimsHalfBuiltPendingSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		keep int // link pins kept, in creation (sorted) order; -1 keeps all and the manifest
	}{{"killed after the first link", 1}, {"killed after two links", 2}, {"killed before publish", -1}} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKernelProvision(t)
			if out := k.provision(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionCreated {
				t.Fatalf("create = %+v", out)
			}
			// A creator killed before publishing leaves no record.
			k.records.enrollment = nil
			pending := filepath.Join(k.parent, enrolledFenceDirectory+"_tmp")
			if err := os.Rename(k.root, pending); err != nil {
				t.Fatal(err)
			}
			input, err := prepareFenceInput(k.object)
			if err != nil {
				t.Fatal(err)
			}
			programs := sortedKeys(input.spec.Programs)
			kept := programs
			if tc.keep >= 0 {
				kept = programs[:tc.keep]
				for _, name := range append([]string{"manifest"}, fenceLinkPins(programs[tc.keep:])...) {
					if err := os.Remove(filepath.Join(pending, name)); err != nil {
						t.Fatal(err)
					}
				}
			}
			ids := pendingLinkIDs(t, pending, kept)

			out := k.provision(t, NodeProvisionRequest{})
			if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Kind != reclaimNeverRegistered ||
				out.Reclaimed.Set != enrolledFenceDirectory+"_tmp" {
				t.Fatalf("half-built pending set = %+v", out)
			}
			if _, err := os.Lstat(pending); !os.IsNotExist(err) {
				t.Fatalf("pending set left: %v", err)
			}
			for prog, id := range ids {
				if linkAlive(id) {
					t.Fatalf("reclaimed %s link still attached", prog)
				}
			}
			k.receipt(t)
		})
	}
}

func fenceLinkPins(programs []string) []string {
	var pins []string
	for _, prog := range programs {
		pins = append(pins, fenceLinkPin(prog))
	}
	return pins
}

// The link decision on its own: each pending link must run this object's
// program bound to exactly the set's own pinned maps it references. The
// expected references are read from the fence ELF's relocations, not from
// the code under test.
func TestCheckPendingLinks(t *testing.T) {
	object, err := Object()
	if errors.Is(err, ErrUnsupportedNode) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	input, err := prepareFenceInput(object)
	if err != nil {
		t.Fatal(err)
	}
	spec := input.spec
	refs := map[string][]string{
		"fence_exec":     {"fence_cgroups", "fence_counts", "fence_events", "fence_owner", "fence_state"},
		"fence_exit":     {"fence_owner", "fence_state"},
		"fence_reg":      {"fence_nonce", "fence_owner", "fence_state"},
		"fence_selfexec": {"fence_owner", "fence_state"},
	}
	if got := sortedKeys(spec.Programs); !slices.Equal(got, sortedKeys(refs)) {
		t.Fatalf("fence programs = %v; update the expected references", got)
	}
	own := map[string]ebpf.MapID{}
	for i, name := range sortedKeys(spec.Maps) {
		own[name] = ebpf.MapID(100 + i)
	}
	rowsFor := func(ids map[string]ebpf.MapID) []fencePinnedLink {
		var rows []fencePinnedLink
		for i, prog := range sortedKeys(refs) {
			row := fencePinnedLink{Name: prog, ID: link.ID(10 + i), ProgramID: ebpf.ProgramID(20 + i), ProgramType: spec.Programs[prog].Type}
			for _, m := range refs[prog] {
				row.MapIDs = append(row.MapIDs, ids[m])
			}
			slices.Sort(row.MapIDs)
			rows = append(rows, row)
		}
		return rows
	}
	foreign := map[string]ebpf.MapID{}
	for name, id := range own {
		foreign[name] = id + 1000
	}
	if err := checkPendingLinks(spec, own, rowsFor(own)); err != nil {
		t.Fatalf("own links refused: %v", err)
	}
	if err := checkPendingLinks(spec, own, nil); err != nil {
		t.Fatalf("no links refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mapIDs map[string]ebpf.MapID
		mutate func([]fencePinnedLink) []fencePinnedLink
	}{
		{"another graph's links", own, func([]fencePinnedLink) []fencePinnedLink { return rowsFor(foreign) }},
		{"one link of another graph", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[1] = rowsFor(foreign)[1]
			return r
		}},
		{"program bound to a foreign state map", own, func(r []fencePinnedLink) []fencePinnedLink {
			mixed := maps.Clone(own)
			mixed["fence_state"] = foreign["fence_state"]
			return rowsFor(mixed)
		}},
		{"program with an extra map", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[0].MapIDs = append(r[0].MapIDs, 999)
			return r
		}},
		{"program missing a map", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[0].MapIDs = r[0].MapIDs[1:]
			return r
		}},
		{"referenced map not pinned in the set", func() map[string]ebpf.MapID {
			m := maps.Clone(own)
			delete(m, "fence_counts")
			return m
		}(), func(r []fencePinnedLink) []fencePinnedLink { return r }},
		{"two links of one program", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[1].ProgramID = r[0].ProgramID
			return r
		}},
		{"one link pinned twice", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[1].ID = r[0].ID
			return r
		}},
		{"duplicate program name", own, func(r []fencePinnedLink) []fencePinnedLink {
			return append(r, r[0])
		}},
		{"wrong program type", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[0].ProgramType = ebpf.Kprobe
			return r
		}},
		{"unknown program", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[0].Name = "fence_other"
			return r
		}},
		{"zero link ID", own, func(r []fencePinnedLink) []fencePinnedLink {
			r[0].ID = 0
			return r
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkPendingLinks(spec, tc.mapIDs, tc.mutate(rowsFor(own))); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
