//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// errNodeBootMismatch: the boot ID read when the fence input is prepared is
// not the one the run started with (both are read at run time).
var errNodeBootMismatch = errors.New("boot ID changed during provisioning")

// kernelNodeGraph holds the enrolled graph's parent lock for one provisioning
// run. Every graph mutation (Register, census, retirement) takes the same
// lock, so what it inspects cannot change before it acts.
type kernelNodeGraph struct {
	root      string
	input     fenceInput
	parent    *os.File
	inspected map[string]unix.Stat_t
	// beforeRemember is a test seam run between inspecting a set and
	// recording its identity; nil in production.
	beforeRemember func(name string) error
}

// The parent is created on bpffs if missing (0700, the fenceParentMode create
// rules) and locked without waiting: contention is a refusal, never a wait.
func openKernelNodeGraph(root string, object []byte, boot string) (nodeGraphSession, error) {
	if _, err := enrolledPinProfile.validateRoot(root); err != nil {
		return nil, err
	}
	input, err := prepareFenceInput(object)
	if err != nil {
		return nil, err
	}
	if input.bootID != boot {
		return nil, fmt.Errorf("%w: fence input boot %s, provisioning boot %s", errNodeBootMismatch, input.bootID, boot)
	}
	parent, err := lockPinRootMode(root, true, enrolledPinProfile, true)
	if err != nil {
		return nil, err
	}
	return &kernelNodeGraph{root: root, input: input, parent: parent, inspected: map[string]unix.Stat_t{}}, nil
}

func (g *kernelNodeGraph) close() error {
	err := unlockPinRoot(g.parent)
	g.parent = nil
	return err
}

func (g *kernelNodeGraph) entries() ([]string, error) {
	all, err := os.ReadDir(procDirectory(g.parent))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range all {
		if strings.HasPrefix(e.Name(), "fence-") {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// remember records the identity of the directory that was inspected, read
// from its open descriptor, never by name: a set swapped in after inspection
// must not take the inspected set's place in the reclaim checks.
func (g *kernelNodeGraph) remember(name string, inspected *os.File) error {
	if g.beforeRemember != nil {
		if err := g.beforeRemember(name); err != nil {
			return err
		}
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(inspected.Fd()), &st); err != nil {
		return err
	}
	g.inspected[name] = st
	return nil
}

// inspectGraph opens the published graph with the full manifest, object and
// boot checks of a designated start, and reads what reclaim relies on.
func (g *kernelNodeGraph) inspectGraph() (nodeGraphView, error) {
	p, present, err := openPublishedFence(g.parent, g.root, g.input, enrolledPinProfile)
	if err != nil {
		return nodeGraphView{}, err
	}
	defer p.Close()
	if !present {
		return nodeGraphView{}, fmt.Errorf("%w: enrolled fence disappeared under the lock", ErrGraphAbsent)
	}
	if !p.hasEnrolledReceipt() {
		return nodeGraphView{}, errEnrolledGraphIdentity
	}
	if err := checkPublishedFence(g.parent, p); err != nil {
		return nodeGraphView{}, err
	}
	view, err := readNodeGraphView(p, true)
	if err != nil {
		return nodeGraphView{}, err
	}
	view.receipt = p.receipt
	view.links, view.complete = true, true
	if p.dir == nil {
		return nodeGraphView{}, errors.New("inspected fence has no directory")
	}
	return view, g.remember(enrolledFenceDirectory, p.dir)
}

// nodeProofMaps are the maps the reclaim proof reads.
var nodeProofMaps = []string{"fence_state", "fence_owner", "fence_cgroups"}

// inspectPending reads a pending set without a manifest. Only pins named for
// this object's maps and programs are accepted, and each proof map must have
// the object's shape. A link pin is pinned only after every map pin, so a
// set with a link but a missing proof map is not provable.
func (g *kernelNodeGraph) inspectPending() (view nodeGraphView, err error) {
	name := enrolledFenceDirectory + "_tmp"
	fd, err := unix.Openat(int(g.parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nodeGraphView{}, fmt.Errorf("open pending fence: %w", err)
	}
	dir := os.NewFile(uintptr(fd), g.root+"_tmp")
	defer dir.Close()
	if err := validateFenceDirectory(fd, true); err != nil {
		return nodeGraphView{}, err
	}
	expected := map[string]bool{"manifest": true}
	for m := range g.input.spec.Maps {
		expected[fenceMapPin(m)] = true
	}
	for prog := range g.input.spec.Programs {
		expected[fenceLinkPin(prog)] = true
	}
	all, err := os.ReadDir(procDirectory(dir))
	if err != nil {
		return nodeGraphView{}, err
	}
	present := map[string]bool{}
	for _, e := range all {
		if !expected[e.Name()] || e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			return nodeGraphView{}, fmt.Errorf("unexpected pending fence pin %q", e.Name())
		}
		present[e.Name()] = true
		if strings.HasPrefix(e.Name(), "link_") {
			view.links = true
		}
	}
	p := &pinnedFence{maps: map[string]*ebpf.Map{}}
	defer p.Close()
	view.complete = true
	for _, m := range nodeProofMaps {
		if !present[fenceMapPin(m)] {
			view.complete = false
			continue
		}
		loaded, err := ebpf.LoadPinnedMap(fencePinPath(dir, fenceMapPin(m)), nil)
		if err != nil {
			return nodeGraphView{}, err
		}
		p.maps[m] = loaded
		info, err := loaded.Info()
		if err != nil {
			return nodeGraphView{}, err
		}
		spec := g.input.spec.Maps[m]
		if info.Type != spec.Type || info.KeySize != spec.KeySize || info.ValueSize != spec.ValueSize ||
			info.MaxEntries != spec.MaxEntries || info.Flags != spec.Flags {
			return nodeGraphView{}, fmt.Errorf("pending fence map %q has a foreign shape", m)
		}
	}
	got, err := readNodeGraphView(p, false)
	if err != nil {
		return nodeGraphView{}, err
	}
	got.links, got.complete = view.links, view.complete
	return got, g.remember(name, dir)
}

// readNodeGraphView reads state, last issued incarnation, census rows and
// (for a published graph) counters. A missing proof map reads as zero; the
// caller decides whether its absence is acceptable.
func readNodeGraphView(p *pinnedFence, counters bool) (nodeGraphView, error) {
	var view nodeGraphView
	var err error
	if p.maps["fence_state"] != nil {
		if view.state, err = readState(p); err != nil {
			return nodeGraphView{}, err
		}
	}
	if p.maps["fence_owner"] != nil {
		owner, err := readOwner(p)
		if err != nil {
			return nodeGraphView{}, err
		}
		view.lastIncarnation = owner.Incarnation
	}
	if p.maps["fence_cgroups"] != nil {
		var id uint64
		var row podRow
		it := p.maps["fence_cgroups"].Iterate()
		for it.Next(&id, &row) {
			view.census++
			if view.census > 4096 {
				return nodeGraphView{}, fmt.Errorf("unstable fence pod inventory")
			}
		}
		if err := it.Err(); err != nil {
			return nodeGraphView{}, err
		}
	}
	if counters {
		view.counts = map[uint64]Totals{}
		if err := readFenceCounts(p, view.counts); err != nil {
			return nodeGraphView{}, err
		}
	}
	return view, nil
}

// reclaim removes the set last inspected. A published graph is first renamed
// to the pending name, so an interrupted removal leaves a pending set that the
// same proof covers, never an incomplete published graph. Link pins go first,
// map pins last, so a partial removal never leaves a link without its maps.
func (g *kernelNodeGraph) reclaim(ctx context.Context, set string) error {
	pending := enrolledFenceDirectory + "_tmp"
	want, ok := g.inspected[set]
	if !ok || set != enrolledFenceDirectory && set != pending {
		return fmt.Errorf("reclaim of an uninspected set %q", set)
	}
	parent := int(g.parent.Fd())
	var st unix.Stat_t
	if err := unix.Fstatat(parent, set, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Dev != want.Dev || st.Ino != want.Ino {
		return fmt.Errorf("fence set %q changed since inspection", set)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if set == enrolledFenceDirectory {
		if err := unix.Renameat2(parent, set, parent, pending, unix.RENAME_NOREPLACE); err != nil {
			return fmt.Errorf("move enrolled fence to pending: %w", err)
		}
	}
	fd, err := unix.Openat(parent, pending, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), g.root+"_tmp")
	defer dir.Close()
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Dev != want.Dev || st.Ino != want.Ino {
		return fmt.Errorf("pending fence set changed during reclaim")
	}
	all, err := os.ReadDir(procDirectory(dir))
	if err != nil {
		return err
	}
	var links, rest, mapPins []string
	for _, e := range all {
		switch {
		case e.IsDir() || e.Type()&os.ModeSymlink != 0:
			return fmt.Errorf("unexpected fence entry %q", e.Name())
		case strings.HasPrefix(e.Name(), "link_"):
			links = append(links, e.Name())
		case strings.HasPrefix(e.Name(), "map_"):
			mapPins = append(mapPins, e.Name())
		case e.Name() == "manifest":
			rest = append(rest, e.Name())
		default:
			return fmt.Errorf("unexpected fence entry %q", e.Name())
		}
	}
	// A stop between groups leaves a pending set the next run can prove:
	// no link without its maps.
	for _, group := range [][]string{links, rest, mapPins} {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, name := range group {
			if err := unix.Unlinkat(fd, name, 0); err != nil {
				return fmt.Errorf("remove fence pin %q: %w", name, err)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Unlinkat(parent, pending, unix.AT_REMOVEDIR); err != nil {
		return fmt.Errorf("remove pending fence directory: %w", err)
	}
	delete(g.inspected, set)
	return nil
}

func (g *kernelNodeGraph) create(ctx context.Context, confirm func() error) (enrolledGraphReceipt, error) {
	if len(g.inspected) != 0 {
		return enrolledGraphReceipt{}, errors.New("create after an incomplete reclaim")
	}
	return createPristineEnrolledGraphLocked(ctx, g.parent, g.root, g.input, confirm)
}
