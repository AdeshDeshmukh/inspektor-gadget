//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNodeRecordWriterPublishesExclusivePrivateRecords(t *testing.T) {
	records := NodeRecords{base: testRecordBase(t), owner: uint32(os.Geteuid())}
	if err := records.Prepare(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(records.base, NodeEnrollmentDir)
	for d := dir; d != records.base; d = filepath.Dir(d) {
		info, err := os.Lstat(d)
		if err != nil {
			t.Fatalf("created %s: %v", d, err)
		}
		if !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("created %s: %v", d, info.Mode())
		}
	}

	want := testNodeEnrollment()
	if err := records.WriteEnrollment(want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(dir, nodeEnrollmentName(testNodeBoot)))
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if info.Mode().Perm() != 0o400 || !info.Mode().IsRegular() {
		t.Fatalf("record mode %v", info.Mode())
	}
	got, raw, err := records.Enrollment(testNodeBoot)
	if err != nil || got != want {
		t.Fatalf("readback = %+v, %v", got, err)
	}
	replacement := want
	replacement.Birth = [32]byte{7}
	if err := records.WriteEnrollment(replacement); err == nil {
		t.Fatal("existing record replaced")
	}
	if _, again, err := records.Enrollment(testNodeBoot); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("record changed by a refused write: %v", err)
	}

	if err := records.WriteOutcome(testNodeBoot, []byte(`{"outcome":"no-op"}`)); err != nil {
		t.Fatal(err)
	}
	if err := records.WriteOutcome(testNodeBoot, []byte(`{"outcome":"refused"}`)); err != nil {
		t.Fatalf("outcome not replaced: %v", err)
	}
	if outcome, err := os.ReadFile(filepath.Join(dir, nodeOutcomeName(testNodeBoot))); err != nil || string(outcome) != `{"outcome":"refused"}` {
		t.Fatalf("outcome = %s, %v", outcome, err)
	}
	if err := records.WriteReclaim(testNodeBoot, want.Birth, []byte(`{"kind":"retired"}`)); err != nil {
		t.Fatal(err)
	}
	// A resumed reclaim writes the same evidence again: accepted, unchanged.
	if err := records.WriteReclaim(testNodeBoot, want.Birth, []byte(`{"kind":"retired"}`)); err != nil {
		t.Fatalf("identical reclaim evidence refused on resume: %v", err)
	}
	if err := records.WriteReclaim(testNodeBoot, want.Birth, []byte(`{"kind":"never-registered"}`)); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("different reclaim evidence = %v, want EEXIST", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, nodeReclaimName(testNodeBoot, want.Birth))); err != nil || string(got) != `{"kind":"retired"}` {
		t.Fatalf("reclaim evidence replaced: %s, %v", got, err)
	}

	if err := records.RemoveEnrollment(testNodeBoot); err != nil {
		t.Fatal(err)
	}
	if _, _, err := records.Enrollment(testNodeBoot); !errors.Is(err, ErrNodeEnrollmentAbsent) {
		t.Fatalf("removed record still read: %v", err)
	}
	if err := records.RemoveEnrollment(testNodeBoot); err != nil {
		t.Fatalf("removing a missing record is not idempotent: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
	if err := records.WriteOutcome("not-a-boot", []byte("{}")); !errors.Is(err, errNode) {
		t.Fatalf("non-canonical boot used in an outcome name: %v", err)
	}
}

func TestNodeRecordWriterRefusesUntrustedDirectory(t *testing.T) {
	records := NodeRecords{base: testRecordBase(t), owner: uint32(os.Geteuid())}
	dir := filepath.Join(records.base, NodeEnrollmentDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(dir), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := records.Prepare(); err == nil {
		t.Fatal("group/other-writable ancestor accepted")
	}
	if err := records.WriteEnrollment(testNodeEnrollment()); err == nil {
		t.Fatal("record written below an untrusted directory")
	}
	if _, err := os.Stat(filepath.Join(dir, nodeEnrollmentName(testNodeBoot))); !os.IsNotExist(err) {
		t.Fatalf("record exists: %v", err)
	}
}

func TestNodeRecordRetiredReclaimMarkerSurvivesAndIsAccepted(t *testing.T) {
	records := NodeRecords{base: testRecordBase(t), owner: uint32(os.Geteuid())}
	if marked, err := records.RetiredReclaimMarked(testNodeBoot); err != nil || marked {
		t.Fatalf("marker before any reclaim = %v, %v", marked, err)
	}
	if err := records.Prepare(); err != nil {
		t.Fatal(err)
	}
	if marked, err := records.RetiredReclaimMarked(testNodeBoot); err != nil || marked {
		t.Fatalf("marker in an empty directory = %v, %v", marked, err)
	}
	for range 2 {
		if err := records.MarkRetiredReclaim(testNodeBoot); err != nil {
			t.Fatalf("mark (resumed reclaim accepted): %v", err)
		}
	}
	if marked, err := records.RetiredReclaimMarked(testNodeBoot); err != nil || !marked {
		t.Fatalf("marker after a retired reclaim = %v, %v", marked, err)
	}
	if marked, err := records.RetiredReclaimMarked("11111111-2222-4333-8444-555555555555"); err != nil || marked {
		t.Fatalf("marker read for another boot = %v, %v", marked, err)
	}
	marker := filepath.Join(records.base, NodeEnrollmentDir, nodeRetiredReclaimName(testNodeBoot))
	if err := os.Chmod(marker, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, err := records.RetiredReclaimMarked(testNodeBoot); !errors.Is(err, errEnrollment) {
		t.Fatalf("group-writable marker read = %v", err)
	}
	if err := records.MarkRetiredReclaim(testNodeBoot); err == nil {
		t.Fatal("group-writable marker accepted")
	}
}
