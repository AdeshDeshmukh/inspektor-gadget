//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
	"golang.org/x/sys/unix"
)

// SelectorPublicationWitness is independent of the selector filesystem. Reserve
// must prove current live phase authority, original mount custody and closed,
// drained dispatch, and monotonically reserve current -> next (including retries).
// Confirm must durably complete that reservation, rejecting stale or unknown
// process history. A hash comparison or an fsync is NOT such a witness. Methods
// run under the existing graph lock and must not reacquire it. Losing the witness
// requires independent recovery, not reconstruction from selector bytes.
type SelectorPublicationWitness interface {
	Reserve(current, next [32]byte) error
	Confirm(next [32]byte) error
}

type SelectorPublication struct {
	Verified bool
	Already  bool
	Digest   [32]byte
}

// PublishDesignatedSelector replaces only the existing designated selector. It
// neither initializes authority nor opens dispatch nor creates any BPF pins.
// originalEnrollment is the exact independently retained original projection.
// This tagged body is for the independently authorized native fixture owner;
// it is not a helper CLI or a substitute for signed/live phase authorization.
func PublishDesignatedSelector(ctx context.Context, next []byte, accepted [32]byte, originalEnrollment []byte, witness SelectorPublicationWitness) (result SelectorPublication, err error) {
	if ctx == nil || witness == nil || len(next) == 0 || len(next) > 8192 || sha256.Sum256(next) != accepted {
		return result, errRetirementConfirmation
	}
	next, originalEnrollment = bytes.Clone(next), bytes.Clone(originalEnrollment)
	object, err := Object()
	if err != nil {
		return result, err
	}
	dir, err := openSelectorHostDirectory()
	if err != nil {
		return result, err
	}
	defer func() {
		err = errors.Join(err, unix.Close(dir.fd))
		if err != nil {
			result = SelectorPublication{}
		}
	}()
	read, persist, settle := selectorPublisherCallbacks(dir, originalEnrollment, next, witness)
	out, err := transitionEnrolledSelector(ctx, enrolledHelperRoot, object, next, accepted, read, persist, settle)
	if err != nil {
		return result, err
	}
	return SelectorPublication{out.verified, out.already, out.digest}, nil
}

type selectorHostDirectory struct {
	fd       int
	uid      uint32
	identity unix.Statx_t
	reopen   func() (int, error)
}

func openSelectorHostDirectory() (*selectorHostDirectory, error) {
	reopen := func() (int, error) {
		parent := unix.AT_FDCWD
		for _, name := range []string{"/", "etc", "kubescape", "fence-retirement"} {
			fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if parent != unix.AT_FDCWD {
				err = errors.Join(err, unix.Close(parent))
			}
			if err != nil {
				if fd >= 0 {
					unix.Close(fd)
				}
				return -1, err
			}
			var st unix.Stat_t
			if err = unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Mode&0022 != 0 {
				unix.Close(fd)
				return -1, errors.Join(err, errRetirementConfirmation)
			}
			parent = fd
		}
		return parent, nil
	}
	fd, err := reopen()
	if err != nil {
		return nil, err
	}
	d := &selectorHostDirectory{fd: fd, reopen: reopen}
	if err = d.stat(fd, &d.identity); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return d, nil
}

func (d *selectorHostDirectory) stat(fd int, st *unix.Statx_t) error {
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, st); err != nil {
		return err
	}
	if st.Mask&unix.STATX_MNT_ID == 0 || st.Uid != d.uid || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 {
		return errRetirementConfirmation
	}
	return nil
}
func (d *selectorHostDirectory) check() (err error) {
	fd, err := d.reopen()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	var st unix.Statx_t
	if err = d.stat(fd, &st); err != nil {
		return err
	}
	if st.Ino != d.identity.Ino || st.Mnt_id != d.identity.Mnt_id || st.Dev_major != d.identity.Dev_major || st.Dev_minor != d.identity.Dev_minor {
		return errRetirementConfirmation
	}
	return nil
}
func (d *selectorHostDirectory) read(name string, limit int) (value []byte, err error) {
	if err = d.check(); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	// A separately mounted leaf is not the retained directory's original record.
	var mount unix.Statx_t
	if err = unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &mount); err != nil || mount.Mask&unix.STATX_MNT_ID == 0 || mount.Mnt_id != d.identity.Mnt_id {
		return nil, errors.Join(err, file.Close(), errRetirementConfirmation)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	var before, after, named unix.Stat_t
	if err = unix.Fstat(fd, &before); err != nil {
		return nil, err
	}
	if before.Uid != d.uid || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&0022 != 0 || before.Nlink != 1 || before.Size < 1 || before.Size > int64(limit) {
		return nil, errRetirementConfirmation
	}
	value, err = io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if err = unix.Fstat(fd, &after); err != nil {
		return nil, err
	}
	if err = unix.Fstatat(d.fd, name, &named, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if len(value) > limit || int64(len(value)) != before.Size || !sameSelectorFile(before, after) || !sameSelectorFile(before, named) {
		return nil, errRetirementConfirmation
	}
	return value, d.check()
}

func selectorPublisherCallbacks(d *selectorHostDirectory, enrollment, next []byte, witness SelectorPublicationWitness) (func() (selectorTransitionInput, error), func([]byte) error, func() error) {
	var initial selectorTransitionInput
	reserved := false
	read := func() (selectorTransitionInput, error) {
		anchor, err := d.read("authority.json", 4096)
		if err != nil {
			return selectorTransitionInput{}, err
		}
		current, err := d.read("retirement-selector.json", 8192)
		if err != nil {
			return selectorTransitionInput{}, err
		}
		again, err := d.read("authority.json", 4096)
		if err != nil || !bytes.Equal(anchor, again) {
			return selectorTransitionInput{}, errors.Join(err, errRetirementConfirmation)
		}
		got := selectorTransitionInput{anchor, bytes.Clone(enrollment), current}
		if !reserved {
			if witness == nil {
				return selectorTransitionInput{}, errRetirementConfirmation
			}
			if err = witness.Reserve(sha256.Sum256(current), sha256.Sum256(next)); err != nil {
				return selectorTransitionInput{}, err
			}
			initial = got.clone()
			reserved = true
		}
		return got, nil
	}
	persist := func(value []byte) (err error) {
		got, err := read()
		if err != nil {
			return err
		}
		if !initial.equal(got) || !bytes.Equal(value, next) {
			return errRetirementConfirmation
		}
		// A residue means an earlier attempt is unresolved. Never overwrite/delete it.
		const temp = ".retirement-selector.pending"
		fd, err := unix.Openat(d.fd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), temp)
		_, writeErr := file.Write(value)
		syncErr := file.Sync()
		closeErr := file.Close()
		if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
			return err
		}
		if err = d.check(); err != nil {
			return err
		}
		got, err = read()
		if err != nil {
			return err
		}
		if !initial.equal(got) {
			return errRetirementConfirmation
		}
		if err = unix.Renameat(d.fd, temp, d.fd, "retirement-selector.json"); err != nil {
			return err
		}
		return unix.Fsync(d.fd)
	}
	settle := func() error {
		if !reserved {
			return errRetirementConfirmation
		}
		if err := settleSelectorFile(d); err != nil {
			return err
		}
		got, err := read()
		if err != nil {
			return err
		}
		if !bytes.Equal(got.anchor, initial.anchor) || !bytes.Equal(got.enrollment, initial.enrollment) || !bytes.Equal(got.current, next) {
			return fmt.Errorf("selector readback differs: %w", errSelectorCommitUnknown)
		}
		return witness.Confirm(sha256.Sum256(next))
	}
	return read, persist, settle
}

func settleSelectorFile(d *selectorHostDirectory) (err error) {
	if err = d.check(); err != nil {
		return err
	}
	fd, err := unix.Openat(d.fd, "retirement-selector.json", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	err = errors.Join(unix.Fsync(fd), unix.Close(fd), unix.Fsync(d.fd))
	return errors.Join(err, d.check())
}

func sameSelectorFile(a, b unix.Stat_t) bool { a.Atim = b.Atim; return a == b }

// CheckDesignatedSelector checks physical continuity and the exact enrolled live
// graph under retirement's graph lock. It proves no dispatch/phase authority.
func CheckDesignatedSelector(ctx context.Context, originalEnrollment []byte, expected [32]byte) (err error) {
	if ctx == nil || expected == ([32]byte{}) {
		return errRetirementConfirmation
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	enrollment := bytes.Clone(originalEnrollment)
	object, err := Object()
	if err != nil {
		return err
	}
	p, parent, err := lockExistingEnrolledGraph(enrolledHelperRoot, object, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, p.Close(), unlockPinRoot(parent)) }()
	d, err := openSelectorHostDirectory()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(d.fd)) }()
	anchor, err := d.read("authority.json", 4096)
	if err != nil {
		return err
	}
	bound, err := fenceretire.OriginalSelectorEnrollment(anchor, enrollment)
	if err != nil {
		return err
	}
	want := enrolledGraphReceipt{birth: graphGeneration(bound.Birth), bootID: bound.BootID, objectSHA256: bound.ObjectSHA256, manifestSHA256: bound.ManifestSHA256}
	if err = requireEnrolledReceipt(want, p.receipt); err != nil {
		return err
	}
	selector, err := d.read("retirement-selector.json", 8192)
	if err != nil {
		return err
	}
	if sha256.Sum256(selector) != expected {
		return errRetirementConfirmation
	}
	// Validate the exact record, including original authority and graph binding.
	if _, err = fenceretire.ValidateSelectorTransition(anchor, enrollment, selector, selector, expected); err != nil {
		return err
	}
	again, err := d.read("authority.json", 4096)
	if err != nil || !bytes.Equal(anchor, again) {
		return errors.Join(err, errRetirementConfirmation)
	}
	if err = checkPublishedFence(parent, p); err != nil {
		return err
	}
	state, err := readState(p)
	if err != nil {
		return err
	}
	if state == retired {
		return ErrRetired
	}
	return ctx.Err()
}
