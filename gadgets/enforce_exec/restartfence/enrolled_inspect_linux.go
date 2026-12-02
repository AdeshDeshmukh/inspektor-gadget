//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// NodeGraphState is what InspectNodeGraph proved about the node's fence
// graph.
type NodeGraphState uint8

const (
	// NodeGraphUnknown: nothing was proved. Always returned with an error.
	// A caller must treat it like a graph that may still deny exec.
	NodeGraphUnknown NodeGraphState = iota
	// NodeGraphAbsent: the parent below bpffs is missing, or it holds no
	// fence-* entry at all.
	NodeGraphAbsent
	// NodeGraphRetired: the only fence-* entry is the enrolled graph of this
	// binary's object and this boot, and it is retired (a tombstone that
	// denies nothing; only a reboot or a reclaim removes it).
	NodeGraphRetired
	// NodeGraphArmed: the only fence-* entry is the enrolled graph of this
	// binary's object and this boot, and it is not retired, so it may deny
	// exec in Strict pods.
	NodeGraphArmed
)

func (s NodeGraphState) String() string {
	switch s {
	case NodeGraphAbsent:
		return "absent"
	case NodeGraphRetired:
		return "retired"
	case NodeGraphArmed:
		return "armed"
	default:
		return "unknown"
	}
}

// InspectNodeGraph reports, strictly read-only, whether the node's enrolled
// graph at EnrolledGraphRoot is absent, retired or armed. It is meant for an
// agent that runs without the fence (dormant) and must tell a retired
// tombstone, which denies nothing, from a graph that may still deny exec.
//
// It never creates the parent or any pin, never writes a map, never
// registers, arms or retires, and takes no lock: the parent's flock is
// exclusive and a writer that finds it held refuses, so even a short hold
// here could make a concurrent provisioner or retirement fail. Instead the
// graph is read without the lock and the published directory and its
// siblings are checked again after the read. Retirement is terminal (no
// writer replaces the retired state, and a new graph can only be published
// after the retired one is reclaimed), so a graph that was retired when
// read and is still the only published entry afterwards was retired for
// that whole interval.
//
// NodeGraphRetired requires all of: the only fence-* entry under
// EnrolledGraphParent is the enrolled graph directory (before and after the
// read); the graph passes the identity checks of OpenDesignated (frozen
// manifest, this binary's Object(), this boot, every pin of the object and
// nothing else, pod accounting); and its state is retired. Any other
// fence-* entry (a pending _tmp set, a legacy or foreign graph), any check
// that fails, or a race with a writer gives NodeGraphUnknown and an error.
// A missing parent below bpffs is NodeGraphAbsent; a missing parent whose
// nearest existing ancestor is not bpffs is NodeGraphUnknown, as in
// OpenDesignated.
func InspectNodeGraph(ctx context.Context) (NodeGraphState, error) {
	return inspectNodeGraph(ctx, func() (nodeGraphReader, bool, error) {
		return openKernelNodeGraphReader(EnrolledGraphRoot, Object)
	})
}

// nodeGraphReader is the seam between the decision and the kernel; every
// method only reads.
type nodeGraphReader interface {
	// entries lists the fence-* names under the parent.
	entries() ([]string, error)
	// state opens the enrolled graph with the identity checks and reads
	// its state word.
	state() (uint64, error)
	// recheck confirms, after state, that the directory read is still the
	// published graph and that it is still the only fence-* entry.
	recheck() error
	close() error
}

// inspectNodeGraph is the decision. open returns absent=true only when the
// parent is proven missing below bpffs.
func inspectNodeGraph(ctx context.Context, open func() (nodeGraphReader, bool, error)) (state NodeGraphState, err error) {
	if ctx == nil || open == nil {
		return NodeGraphUnknown, errors.New("incomplete fence graph inspection")
	}
	if err := ctx.Err(); err != nil {
		return NodeGraphUnknown, err
	}
	r, absent, err := open()
	if err != nil {
		return NodeGraphUnknown, err
	}
	if absent {
		// Every successful result is checked against ctx: a canceled
		// inspection is Unknown, whatever it read.
		if err := ctx.Err(); err != nil {
			return NodeGraphUnknown, err
		}
		return NodeGraphAbsent, nil
	}
	// A result is returned only with every descriptor closed; a failed
	// close is reported as Unknown so Unknown and only Unknown carries an
	// error.
	defer func() {
		if cerr := r.close(); cerr != nil && err == nil {
			state, err = NodeGraphUnknown, fmt.Errorf("close fence graph inspection: %w", cerr)
		}
	}()
	names, err := r.entries()
	if err != nil {
		return NodeGraphUnknown, err
	}
	if len(names) == 0 {
		if err := ctx.Err(); err != nil {
			return NodeGraphUnknown, err
		}
		return NodeGraphAbsent, nil
	}
	if len(names) != 1 || names[0] != enrolledFenceDirectory {
		slices.Sort(names)
		return NodeGraphUnknown, fmt.Errorf("fence entries other than the enrolled graph: %s", strings.Join(names, ", "))
	}
	word, err := r.state()
	if err != nil {
		return NodeGraphUnknown, err
	}
	if err := r.recheck(); err != nil {
		return NodeGraphUnknown, fmt.Errorf("fence graph changed during inspection: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return NodeGraphUnknown, err
	}
	if word == retired {
		return NodeGraphRetired, nil
	}
	return NodeGraphArmed, nil
}

type kernelNodeGraphReader struct {
	root   string
	object func() ([]byte, error)
	parent *os.File
	pins   *pinnedFence
}

// openKernelNodeGraphReader opens the existing parent without creating it
// (fenceParentMode with allowCreate=false walks openat O_NOFOLLOW and
// fstat/fstatfs only) and takes no lock.
func openKernelNodeGraphReader(root string, object func() ([]byte, error)) (nodeGraphReader, bool, error) {
	if _, err := enrolledPinProfile.validateRoot(root); err != nil {
		return nil, false, err
	}
	parent, err := fenceParentMode(root, false, enrolledPinProfile)
	if errors.Is(err, unix.ENOENT) {
		// Only a missing path below bpffs is absence: under an unmounted
		// /sys/fs/bpf the host's graph may exist and merely be invisible.
		// statfs only.
		if onBPFFS, statErr := deepestAncestorOnBPFFS(filepath.Dir(root)); statErr != nil || !onBPFFS {
			return nil, false, errors.Join(fmt.Errorf("enrolled fence parent is missing outside bpffs: %w", err), statErr)
		}
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &kernelNodeGraphReader{root: root, object: object, parent: parent}, false, nil
}

// entries: getdents on the parent descriptor only.
func (r *kernelNodeGraphReader) entries() ([]string, error) {
	all, err := os.ReadDir(procDirectory(r.parent))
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

// state: openat O_NOFOLLOW of the graph directory, BPF_OBJ_GET of the
// manifest and map pins with BPF_F_RDONLY (the descriptors cannot write),
// BPF_OBJ_GET of the link pins (read-write: the kernel refuses read-only
// link descriptors; a link descriptor is only inspected and closed),
// BPF_PROG_GET_FD_BY_ID and BPF_OBJ_GET_INFO_BY_FD for the identity checks,
// and BPF_MAP_LOOKUP_ELEM / GET_NEXT_KEY reads. The boot ID comes from
// /proc/sys/kernel/random/boot_id.
func (r *kernelNodeGraphReader) state() (uint64, error) {
	object, err := r.object()
	if err != nil {
		return 0, err
	}
	input, err := prepareFenceInput(object)
	if err != nil {
		return 0, err
	}
	p, present, err := openPublishedFenceMode(r.parent, r.root, input, enrolledPinProfile, &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return 0, err
	}
	if !present {
		return 0, fmt.Errorf("enrolled fence disappeared during inspection: %w", unix.ENOENT)
	}
	r.pins = p
	if !p.hasEnrolledReceipt() {
		return 0, errEnrolledGraphIdentity
	}
	return readState(p)
}

// recheck: getdents of the parent, fstat of the held directory and
// fstatat(AT_SYMLINK_NOFOLLOW) of the published name (checkPublishedFence).
func (r *kernelNodeGraphReader) recheck() error {
	if r.pins == nil {
		return errors.New("fence graph was not read")
	}
	return checkPublishedFence(r.parent, r.pins)
}

// close only closes descriptors; it unpins and detaches nothing.
func (r *kernelNodeGraphReader) close() error {
	err := r.pins.Close()
	r.pins = nil
	if r.parent != nil {
		err = errors.Join(err, r.parent.Close())
		r.parent = nil
	}
	return err
}
