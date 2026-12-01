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
)

func TestRequirePristineEnrolledRejectsAndRetainsEveryFenceEntry(t *testing.T) {
	for _, tc := range []struct {
		name, entry string
		symlink     bool
	}{
		{name: "no competing fence", entry: "unrelated"},
		{name: "published", entry: enrolledFenceDirectory},
		{name: "dangling published symlink", entry: enrolledFenceDirectory, symlink: true},
		{name: "pending", entry: enrolledFenceDirectory + "_tmp"},
		{name: "legacy", entry: fenceDirectory},
		{name: "unknown future profile", entry: "fence-future"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			parent, err := os.Open(base)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = parent.Close() })
			path := filepath.Join(base, tc.entry)
			if tc.symlink {
				err = os.Symlink("missing", path)
			} else {
				err = os.Mkdir(path, 0o700)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := requirePristineEnrolled(parent); (err == nil) != (tc.entry == "unrelated") {
				t.Fatalf("pristine check on %q = %v", tc.entry, err)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("fixture not retained: %v", err)
			}
		})
	}
}

func TestPrivateEnrolledEntriesRejectUnboundAndWrongProfile(t *testing.T) {
	zero := enrolledGraphReceipt{}
	if f, err := openEnrolledStartup(t.Context(), "invalid", nil, nil); f != nil || !errors.Is(err, errEnrolledGraphIdentity) {
		t.Fatalf("startup without enrollment must refuse before path validation: %v %v", f, err)
	}
	complete := retireTestReceipt()
	for _, target := range []enrolledProvisionTarget{
		{bootID: complete.bootID}, {objectSHA256: complete.objectSHA256},
	} {
		got, err := provisionPristineEnrolledGraph(t.Context(), "invalid", nil, target, func() error { return nil })
		if got != zero || !errors.Is(err, errEnrolledGraphIdentity) {
			t.Fatalf("provision without target must refuse before path validation: %+v %v", got, err)
		}
	}
	wrongRoot := filepath.Join(t.TempDir(), fenceDirectory)
	if f, err := openEnrolledStartup(t.Context(), wrongRoot, nil, func(context.Context) (startupEnrollment, error) {
		t.Fatal("not allowed to confirm against a legacy path")
		return startupEnrollment{}, nil
	}); f != nil || err == nil || !strings.Contains(err.Error(), "pin profile") {
		t.Fatalf("startup on wrong profile: %v %v", f, err)
	}
	want := enrolledProvisionTarget{bootID: complete.bootID, objectSHA256: complete.objectSHA256}
	if got, err := provisionPristineEnrolledGraph(t.Context(), wrongRoot, nil, want, func() error {
		t.Fatal("not allowed to provision against a legacy path")
		return nil
	}); got != zero || err == nil || !strings.Contains(err.Error(), "pin profile") {
		t.Fatalf("provision on wrong profile: %+v %v", got, err)
	}
	if _, err := os.Lstat(wrongRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrong graph root changed: %v", err)
	}
}
