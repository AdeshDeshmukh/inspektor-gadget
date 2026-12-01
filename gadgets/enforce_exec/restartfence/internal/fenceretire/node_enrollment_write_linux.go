//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

func nodeOutcomeName(boot string) string { return "outcome-" + boot + ".json" }

func nodeRetiredReclaimName(boot string) string { return "retired-reclaim-" + boot }

func nodeReclaimName(boot string, birth [32]byte) string {
	return "reclaimed-" + boot + "-" + hex.EncodeToString(birth[:]) + ".json"
}

// Prepare creates the record directory chain if it is missing (0700) and
// checks the ownership of every component. It writes no record.
func (r NodeRecords) Prepare() error {
	dir, err := r.openDir(true)
	if err != nil {
		return err
	}
	return unix.Close(dir)
}

// WriteEnrollment publishes this boot's record exclusively (mode 0400). An
// existing record for the boot is never replaced.
func (r NodeRecords) WriteEnrollment(e NodeEnrollment) error {
	raw, err := e.encode()
	if err != nil {
		return err
	}
	return r.publish(nodeEnrollmentName(e.BootID), raw, false)
}

// RemoveEnrollment removes this boot's record. A missing record is not an
// error: reclaim may be resumed after it already removed the record.
func (r NodeRecords) RemoveEnrollment(boot string) error {
	if !canonicalBootID(boot) {
		return errNode
	}
	dir, err := r.openDir(false)
	if errors.Is(err, ErrNodeEnrollmentAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	if err := unix.Unlinkat(dir, nodeEnrollmentName(boot), 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove node enrollment: %w", err)
	}
	return unix.Fsync(dir)
}

// WriteOutcome replaces this boot's last provisioning outcome. The outcome
// is a diagnostic, never an enrollment.
func (r NodeRecords) WriteOutcome(boot string, raw []byte) error {
	if !canonicalBootID(boot) {
		return errNode
	}
	return r.publish(nodeOutcomeName(boot), raw, true)
}

// WriteReclaim records the evidence of a graph about to be reclaimed
// (its identity and counters), exclusively, before anything is removed.
// Existing evidence with the same bytes is accepted, so a reclaim interrupted
// after this write can be resumed: a retired or never-registered graph counts
// nothing, so its evidence reads back the same.
func (r NodeRecords) WriteReclaim(boot string, birth [32]byte, raw []byte) error {
	if !canonicalBootID(boot) || birth == ([32]byte{}) {
		return errNode
	}
	name := nodeReclaimName(boot, birth)
	err := r.publish(name, raw, false)
	if !errors.Is(err, unix.EEXIST) {
		return err
	}
	same, readErr := r.sameFile(name, raw)
	if readErr != nil || !same {
		return errors.Join(err, readErr)
	}
	return nil
}

// MarkRetiredReclaim records, before a retired reclaim removes anything, that
// this boot had a retired graph reclaimed. The marker is never removed this
// boot: an interrupted reclaim can leave a set (or nothing) that no longer
// shows it was retired, and the marker keeps the caller's opt-in required.
// An existing trusted marker is accepted.
func (r NodeRecords) MarkRetiredReclaim(boot string) error {
	if !canonicalBootID(boot) {
		return errNode
	}
	name := nodeRetiredReclaimName(boot)
	err := r.publish(name, []byte(boot+"\n"), false)
	if !errors.Is(err, unix.EEXIST) {
		return err
	}
	if present, readErr := r.retiredReclaimMarker(name); readErr != nil || !present {
		return errors.Join(err, readErr)
	}
	return nil
}

// RetiredReclaimMarked reports whether MarkRetiredReclaim ran this boot.
func (r NodeRecords) RetiredReclaimMarked(boot string) (bool, error) {
	if !canonicalBootID(boot) {
		return false, errNode
	}
	return r.retiredReclaimMarker(nodeRetiredReclaimName(boot))
}

// retiredReclaimMarker reads the trusted marker; only a missing marker (or
// record directory) is absent.
func (r NodeRecords) retiredReclaimMarker(name string) (bool, error) {
	dir, err := r.openDir(false)
	if errors.Is(err, ErrNodeEnrollmentAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(dir)
	_, err = r.readFile(dir, name)
	if errors.Is(err, ErrNodeEnrollmentAbsent) {
		return false, nil
	}
	return err == nil, err
}

// sameFile reports whether the trusted file name holds exactly raw.
func (r NodeRecords) sameFile(name string, raw []byte) (bool, error) {
	dir, err := r.openDir(false)
	if err != nil {
		return false, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, fmt.Errorf("%w: stat node record %q: %w", errEnrollment, name, err)
	}
	if !r.trusted(st, unix.S_IFREG) {
		return false, fmt.Errorf("%w: untrusted node record %q", errEnrollment, name)
	}
	if st.Size != int64(len(raw)) {
		return false, nil
	}
	got := make([]byte, len(raw)+1)
	n := 0
	for n < len(got) {
		count, err := unix.Read(fd, got[n:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return false, err
		}
		if count == 0 {
			break
		}
		n += count
	}
	return bytes.Equal(got[:n], raw), nil
}

// publish writes a private temporary file and renames it into place, so a
// reader sees a whole record or none. Without replace the rename refuses an
// existing name (the O_EXCL semantics of the record).
func (r NodeRecords) publish(name string, raw []byte, replace bool) (err error) {
	if len(raw) == 0 || len(raw) > maxNodePublish {
		return fmt.Errorf("%w: node record size", errEnrollment)
	}
	dir, err := r.openDir(true)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := "." + name + "." + hex.EncodeToString(suffix[:]) + ".tmp"
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o400)
	if err != nil {
		return fmt.Errorf("create node record: %w", err)
	}
	published := false
	defer func() {
		if !published {
			err = errors.Join(err, unix.Unlinkat(dir, tmp, 0))
		}
	}()
	err = writeAll(fd, raw)
	if err == nil {
		err = unix.Fchmod(fd, 0o400)
	}
	if err == nil {
		err = unix.Fsync(fd)
	}
	err = errors.Join(err, unix.Close(fd))
	if err != nil {
		return fmt.Errorf("write node record: %w", err)
	}
	flags := uint(unix.RENAME_NOREPLACE)
	if replace {
		flags = 0
	}
	if err := unix.Renameat2(dir, tmp, dir, name, flags); err != nil {
		return fmt.Errorf("publish node record %q: %w", name, err)
	}
	published = true
	return unix.Fsync(dir)
}

// Outcome and reclaim evidence may carry per-cgroup counters.
const maxNodePublish = 4 << 20

func writeAll(fd int, raw []byte) error {
	for len(raw) > 0 {
		n, err := unix.Write(fd, raw)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n <= 0 {
			return unix.EIO
		}
		raw = raw[n:]
	}
	return nil
}
