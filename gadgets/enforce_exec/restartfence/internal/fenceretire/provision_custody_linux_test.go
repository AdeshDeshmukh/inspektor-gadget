//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProtectedProvisionRefusesInstalledAuthorityOrWritableDirectory(t *testing.T) {
	for _, tc := range []struct {
		name           string
		parentWritable bool
		statErr        error
	}{
		{name: "absence", statErr: unix.ENOENT},
		{name: "installed or dangling anchor"},
		{name: "unreachable anchor", statErr: unix.EACCES},
		{name: "read-only file on writable authority directory", parentWritable: true, statErr: unix.ENOENT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := []byte("synthetic protected request")
			f := fakeAnchor{t: t, payload: bytes.Clone(payload)}
			s := f.syscalls()
			open := s.openat
			s.openat = func(parent int, name string, flags int, mode uint32) (int, error) {
				if f.opened == 4 {
					if name != protectedProvisionRecord {
						t.Fatalf("unexpected bootstrap basename %q", name)
					}
					name = protectedAuthorityRecord
				}
				return open(parent, name, flags, mode)
			}
			fs := s.fstatfs
			s.fstatfs = func(fd int, st *unix.Statfs_t) error {
				if fd == 103 {
					*st = unix.Statfs_t{}
					if !tc.parentWritable {
						st.Flags = unix.ST_RDONLY
					}
					return nil
				}
				return fs(fd, st)
			}
			s.statat = func(fd int, name string, _ *unix.Stat_t, flags int) error {
				if fd != 103 || name != protectedAuthorityRecord || flags != unix.AT_SYMLINK_NOFOLLOW {
					t.Fatalf("wrong absence check: fd=%d name=%q flags=%d", fd, name, flags)
				}
				return tc.statErr
			}
			got, err := readProtectedRecordWith(s, protectedProvisionRecord)
			ok := !tc.parentWritable && errors.Is(tc.statErr, unix.ENOENT)
			if ok && (err != nil || !bytes.Equal(got, payload)) ||
				!ok && (!errors.Is(err, errEnrollment) || got != nil || f.reads != 0) || f.closed != 5 {
				t.Fatalf("bootstrap protection returned %q, %v after %d reads and %d closes", got, err, f.reads, f.closed)
			}
		})
	}
}
