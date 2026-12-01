// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRefuseUnverifiedCgroupID(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	for _, f := range []*os.File{nil, dir} {
		if _, err := PodCgroupID(f); err == nil {
			t.Fatalf("accepted unverified host pod cgroup %v", f)
		}
	}
	if !unifiedCgroupEntry("0::/system.slice/service\n") || !unifiedCgroupEntry("0::/\n") {
		t.Fatal("refused unified host membership")
	}
	for _, bad := range []string{"", "5:cpu:/", "0::/\n5:cpu:/legacy\n", "0::bogus"} {
		if unifiedCgroupEntry(bad) {
			t.Fatalf("accepted unsupported hierarchy %q", bad)
		}
	}
}

// Only v1/hybrid membership is an unsupported node; a hidden cgroup2 mount
// with unified membership is an ordinary error, so no caller runs unfenced.
func TestClassifyCgroupDecidesFromMembershipFirst(t *testing.T) {
	const tmpfs = 0x01021994
	mount := func(kind int64, err error) func() (int64, error) {
		return func() (int64, error) { return kind, err }
	}
	if err := classifyCgroup("0::/\n", mount(unix.CGROUP2_SUPER_MAGIC, nil)); err != nil {
		t.Fatalf("unified host refused: %v", err)
	}
	for _, m := range []func() (int64, error){mount(unix.CGROUP2_SUPER_MAGIC, nil), mount(tmpfs, nil), mount(0, unix.ENOENT)} {
		if err := classifyCgroup("0::/\n5:cpu:/legacy\n", m); !errors.Is(err, ErrUnsupportedNode) {
			t.Fatalf("hybrid membership = %v, want ErrUnsupportedNode", err)
		}
	}
	for _, m := range []func() (int64, error){mount(tmpfs, nil), mount(0, unix.ENOENT)} {
		if err := classifyCgroup("0::/kubepods\n", m); err == nil || errors.Is(err, ErrUnsupportedNode) {
			t.Fatalf("hidden or uninspectable cgroup2 mount = %v, want an ordinary error", err)
		}
	}
}
