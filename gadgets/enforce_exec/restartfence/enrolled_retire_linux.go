// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// This identifies an authenticated, frozen graph; it is not a release
// credential. An expected receipt must be independently enrolled by the
// authorized caller, never obtained from the retire operation's target.
type enrolledGraphReceipt struct {
	birth                        graphGeneration
	bootID                       string
	objectSHA256, manifestSHA256 [32]byte
}

func (r enrolledGraphReceipt) complete() bool {
	return r.birth != (graphGeneration{}) && r.bootID != "" &&
		r.objectSHA256 != ([32]byte{}) && r.manifestSHA256 != ([32]byte{})
}

var errEnrolledGraphIdentity = errors.New("fence graph does not match independent enrollment")

var errRetirementConfirmation = errors.New("enrolled fence retirement requires fresh confirmation under the graph lock")

// Bound the cooperative confirmation's lock hold. This is not a distributed
// lease over the authorization source.
const enrolledRetirementTimeout = 10 * time.Second

func requireEnrolledReceipt(want, measured enrolledGraphReceipt) error {
	if !want.complete() || measured != want {
		return errEnrolledGraphIdentity
	}
	return nil
}

// One lock covers opening the exact existing graph, the operation, and any
// readback. Never run the operation on absent or unattested pins.
func withHeldEnrolledGraph(root string, object []byte, use func(*pinnedFence) error) (err error) {
	if use == nil {
		return errEnrolledGraphIdentity
	}
	p, parent, err := lockExistingEnrolledGraph(root, object, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.Close(), unlockPinRoot(parent)) }()
	return use(p)
}

// Returns both the validated graph and its held parent lock, or neither.
func lockExistingEnrolledGraph(root string, object []byte, nonblocking bool) (_ *pinnedFence, _ *os.File, retErr error) {
	directory, err := enrolledPinProfile.validateRoot(root)
	if err != nil {
		return nil, nil, err
	}
	input, err := prepareFenceInput(object)
	if err != nil {
		return nil, nil, err
	}
	parent, err := lockPinRootMode(root, false, enrolledPinProfile, nonblocking)
	if errors.Is(err, unix.ENOENT) {
		// Without the parent there is no fence-* entry at all, but only if
		// the missing path is below bpffs: under an unmounted /sys/fs/bpf
		// the host's graph may exist and is merely invisible.
		if onBPFFS, statErr := deepestAncestorOnBPFFS(filepath.Dir(root)); statErr != nil || !onBPFFS {
			return nil, nil, errors.Join(fmt.Errorf("enrolled fence parent is missing outside bpffs: %w", err), statErr)
		}
		return nil, nil, fmt.Errorf("%w: enrolled fence parent is absent: %w", ErrGraphAbsent, err)
	}
	if err != nil {
		return nil, nil, err
	}
	var p *pinnedFence
	keep := false
	defer func() {
		if !keep {
			retErr = errors.Join(retErr, p.Close(), unlockPinRoot(parent))
		}
	}()
	if err := checkFenceSiblingsForDirectory(parent, directory); err != nil {
		return nil, nil, err
	}
	var present bool
	p, present, err = openPublishedFence(parent, root, input, enrolledPinProfile)
	if err != nil {
		return nil, nil, err
	}
	if !present {
		// The sibling check above already refused any other fence-* entry.
		return nil, nil, fmt.Errorf("%w: existing enrolled fence is absent: %w", ErrGraphAbsent, unix.ENOENT)
	}
	if !p.hasEnrolledReceipt() {
		return nil, nil, errEnrolledGraphIdentity
	}
	if err := checkPublishedFence(parent, p); err != nil {
		return nil, nil, err
	}
	keep = true
	return p, parent, nil
}

func (p *pinnedFence) hasEnrolledReceipt() bool {
	return p != nil && p.profile == enrolledPinProfile && p.receipt.complete() && p.receipt.birth == p.birth
}

// This private observation is only a candidate for a separate authorized
// provisioning flow. It neither starts a graph nor enrolls it by itself.
func inspectEnrolledGraph(root string, object []byte) (enrolledGraphReceipt, error) {
	var receipt enrolledGraphReceipt
	err := withHeldEnrolledGraph(root, object, func(p *pinnedFence) error {
		receipt = p.receipt
		return nil
	})
	if err != nil {
		return enrolledGraphReceipt{}, err
	}
	return receipt, nil
}

// This private entry accepts a verifier, not a precomputed receipt. The
// trusted caller must perform the authenticated lifecycle/enrollment reads
// afresh on this context, without access to the observed graph and without
// re-entering pin operations. There is no ordinary startup/rollout caller.
func retireEnrolledGraph(ctx context.Context, root string, object []byte, confirm func(context.Context) (enrolledGraphReceipt, error), recheckAuthority func(context.Context) error) (err error) {
	if ctx == nil || confirm == nil || recheckAuthority == nil {
		return errRetirementConfirmation
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledRetirementTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Refuse contention rather than waiting indefinitely ahead of a verifier.
	p, parent, err := lockExistingEnrolledGraph(root, object, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.Close(), unlockPinRoot(parent)) }()
	state := p.maps["fence_state"]
	if state == nil {
		return errEnrolledGraphIdentity
	}
	return executeConfirmedRetirement(ctx, p.receipt, confirm,
		func() error {
			if err := checkPublishedFence(parent, p); err != nil {
				return err
			}
			return recheckAuthority(ctx)
		},
		func() error { return state.Put(uint32(0), uint64(retired)) },
		func() (uint64, error) { return readState(p) })
}

func executeConfirmedRetirement(ctx context.Context, measured enrolledGraphReceipt, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func() error, write func() error, read func() (uint64, error)) error {
	if ctx == nil || confirm == nil || recheck == nil || write == nil || read == nil {
		return errRetirementConfirmation
	}
	if !measured.complete() {
		return errEnrolledGraphIdentity
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	want, err := confirm(ctx)
	if err != nil {
		return fmt.Errorf("confirm enrolled fence retirement: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := requireEnrolledReceipt(want, measured); err != nil {
		return err
	}
	if err := recheck(); err != nil {
		return err
	}
	// After the commit point, readback must still run even if the budget
	// expires; errors never attest success, and we never roll a write back.
	return retireMatchingGraph(want, measured, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return write()
	}, read)
}

func retireMatchingGraph(want, observed enrolledGraphReceipt, write func() error, read func() (uint64, error)) error {
	if requireEnrolledReceipt(want, observed) != nil || write == nil || read == nil {
		return errEnrolledGraphIdentity
	}
	if err := write(); err != nil {
		return fmt.Errorf("write enrolled fence retirement: %w", err)
	}
	value, err := read()
	if err != nil {
		return fmt.Errorf("read enrolled fence retirement: %w", err)
	}
	if value != retired {
		return fmt.Errorf("enrolled fence retirement was not attested")
	}
	return nil
}

// deepestAncestorOnBPFFS reports whether the deepest existing ancestor of
// path (path itself included) is on bpffs.
func deepestAncestorOnBPFFS(path string) (bool, error) {
	for {
		var fs unix.Statfs_t
		err := unix.Statfs(path, &fs)
		if err == nil {
			return fs.Type == unix.BPF_FS_MAGIC, nil
		}
		if !errors.Is(err, unix.ENOENT) || path == filepath.Dir(path) {
			return false, fmt.Errorf("statfs %s: %w", path, err)
		}
		path = filepath.Dir(path)
	}
}
