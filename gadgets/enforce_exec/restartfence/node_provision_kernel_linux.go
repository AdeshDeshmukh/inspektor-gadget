//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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

// errPendingLinks: a pending set's link pins are not provably its own.
var errPendingLinks = errors.New("pending fence links are not bound to the set's own maps (retained; reboot required)")

// inspectPending reads a pending set without a manifest. Only pins named for
// this object's maps and programs are accepted, and each proof map must have
// the object's shape. A link pin is pinned only after every map pin, so a
// set with a link but a missing proof map is not provable. A link pin's name
// proves nothing: each must be a link of this object's program whose kernel
// map IDs are exactly the set's own pinned maps that the ELF program
// references, so a set holding another graph's link pins next to zeroed
// proof maps is refused, never unlinked.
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
	p := &pinnedFence{maps: map[string]*ebpf.Map{}, programs: map[string]*ebpf.Program{}, links: map[string]link.Link{}}
	defer p.Close()
	view.complete = true
	for _, m := range nodeProofMaps {
		if !present[fenceMapPin(m)] {
			view.complete = false
		}
	}
	// Every pinned map is opened once: the proof reads, and the link check
	// compares, the same kernel objects.
	mapIDs, seen := map[string]ebpf.MapID{}, map[ebpf.MapID]bool{}
	for _, m := range sortedKeys(g.input.spec.Maps) {
		if !present[fenceMapPin(m)] {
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
		id, ok := info.ID()
		if !ok || id == 0 || seen[id] {
			return nodeGraphView{}, fmt.Errorf("pending fence map %q has no distinct ID", m)
		}
		mapIDs[m], seen[id] = id, true
		if !slices.Contains(nodeProofMaps, m) {
			continue
		}
		spec := g.input.spec.Maps[m]
		if info.Type != spec.Type || info.KeySize != spec.KeySize || info.ValueSize != spec.ValueSize ||
			info.MaxEntries != spec.MaxEntries || info.Flags != spec.Flags {
			return nodeGraphView{}, fmt.Errorf("pending fence map %q has a foreign shape", m)
		}
	}
	var rows []fencePinnedLink
	for _, prog := range sortedKeys(g.input.spec.Programs) {
		if !present[fenceLinkPin(prog)] {
			continue
		}
		row, err := inspectPendingLink(dir, p, prog, g.input.spec.Programs[prog])
		if err != nil {
			return nodeGraphView{}, fmt.Errorf("%w: link %q: %w", errPendingLinks, prog, err)
		}
		rows = append(rows, row)
	}
	if err := checkPendingLinks(g.input.spec, mapIDs, rows); err != nil {
		return nodeGraphView{}, fmt.Errorf("%w: %w", errPendingLinks, err)
	}
	got, err := readNodeGraphView(p, false)
	if err != nil {
		return nodeGraphView{}, err
	}
	got.links, got.complete = view.links, view.complete
	return got, g.remember(name, dir)
}

// inspectPendingLink reads a pending link pin's kernel identity: its link,
// the program the link holds, and that program's map IDs. A pin that is not
// a link, or a link of an unexpected type or target, is an error.
func inspectPendingLink(dir *os.File, p *pinnedFence, name string, ps *ebpf.ProgramSpec) (fencePinnedLink, error) {
	l, err := link.LoadPinnedLink(fencePinPath(dir, fenceLinkPin(name)), nil)
	if err != nil {
		return fencePinnedLink{}, err
	}
	p.links[name] = l
	li, err := l.Info()
	if err != nil {
		return fencePinnedLink{}, err
	}
	// The link holds its program, so the ID cannot be reused while l is open.
	prog, err := ebpf.NewProgramFromID(li.Program)
	if err != nil {
		return fencePinnedLink{}, err
	}
	p.programs[name] = prog
	return inspectFenceLink(name, l, prog, ps)
}

// checkPendingLinks proves each pending link is this set's own: a link of
// this object's program whose kernel map IDs are exactly the IDs of the maps
// pinned in the set that the ELF program references, including at least one
// proof map. Kernel programs are bound to their maps at load, so another
// graph's link cannot pass next to this set's (zeroed) maps.
func checkPendingLinks(spec *ebpf.CollectionSpec, mapIDs map[string]ebpf.MapID, rows []fencePinnedLink) error {
	names, linkIDs, progIDs := map[string]bool{}, map[link.ID]bool{}, map[ebpf.ProgramID]bool{}
	for _, row := range rows {
		ps := spec.Programs[row.Name]
		if ps == nil || names[row.Name] || row.ID == 0 || linkIDs[row.ID] || row.ProgramID == 0 || progIDs[row.ProgramID] || row.ProgramType != ps.Type {
			return fmt.Errorf("link %q is not a distinct link of this object's program", row.Name)
		}
		var want []ebpf.MapID
		referenced, proof := map[string]bool{}, false
		for _, ins := range ps.Instructions {
			if !ins.IsLoadFromMap() || referenced[ins.Reference()] {
				continue
			}
			ref := ins.Reference()
			if spec.Maps[ref] == nil {
				return fmt.Errorf("program %q has unresolved map reference %q", row.Name, ref)
			}
			id, ok := mapIDs[ref]
			if !ok || id == 0 {
				return fmt.Errorf("program %q references map %q, which the set does not pin", row.Name, ref)
			}
			referenced[ref] = true
			want = append(want, id)
			proof = proof || slices.Contains(nodeProofMaps, ref)
		}
		if !proof {
			return fmt.Errorf("program %q references no proof map", row.Name)
		}
		slices.Sort(want)
		if !slices.Equal(want, row.MapIDs) {
			return fmt.Errorf("link %q runs program %d bound to maps %v, not the set's %v", row.Name, row.ProgramID, row.MapIDs, want)
		}
		names[row.Name], linkIDs[row.ID], progIDs[row.ProgramID] = true, true, true
	}
	return nil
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
