// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

// gateRecycle makes cmd's successful recycle wait until the returned func is
// called (also at cleanup), so a stuck report cannot be cleared before the
// test has checked it.
func gateRecycle(t *testing.T, cmd *sharedFakeCommander) func() {
	cmd.recycleGate = make(chan struct{})
	open := sync.OnceFunc(func() { close(cmd.recycleGate) })
	t.Cleanup(open)
	return open
}

// TestProductPublisherReleaseStuckReported (IG #51): a refused adoption's
// release is never silent. A recycle contended for
// sharedReleaseStuckAttempts retries is reported AdoptionReleaseStuck
// (step, code, attempts; counted once; Degraded) and keeps retrying, so a
// later success still frees the slot; once reported, a failure of the next
// step refreshes the report; a terminal withdraw code is reported too and
// the slot stays occupied.
func TestProductPublisherReleaseStuckReported(t *testing.T) {
	t.Run("contended recycle", func(t *testing.T) {
		codes := make([]uint32, sharedReleaseStuckAttempts+5)
		for i := range codes {
			codes[i] = sharedProductRetry
		}
		cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, recycleCodes: codes}
		recycleOK := gateRecycle(t, cmd)
		threads := &sharedFakeThreads{}
		p, _ := newTestProductPublisher(cmd, threads)
		_, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}, true, sharedTestInit)
		if err == nil {
			t.Fatal("publish not refused")
		}
		var stuck SharedAdoptionStatus
		waitFor(t, "stuck report", func() bool {
			st, reported := p.adoptionStatus(1)
			stuck = st
			return reported && st.ReleaseStuck
		})
		if stuck.ReleaseStep != "recycle" || stuck.ReleaseCode != sharedProductRetry || stuck.ReleaseAttempts < sharedReleaseStuckAttempts {
			t.Fatalf("stuck report %+v", stuck)
		}
		if _, counts := p.adoptionReport(); counts[AdoptionReleaseStuck] != 1 {
			t.Fatalf("counts %v, want one %s", counts, AdoptionReleaseStuck)
		}
		// The release keeps retrying: the recycle succeeds, the slot frees.
		recycleOK()
		waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
		if _, counts := p.adoptionReport(); counts[AdoptionReleaseStuck] != 1 {
			t.Fatalf("counted again: %v", counts)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("transient recycle error", func(t *testing.T) {
		cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, recycleErrs: []error{errors.New("admin thread busy"), errors.New("admin thread busy")}}
		p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
		if _, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
			t.Fatal("publish not refused")
		}
		// Retried, then released: never reported stuck under the bound.
		waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
		if _, counts := p.adoptionReport(); counts[AdoptionReleaseStuck] != 0 {
			t.Fatalf("transient error reported stuck: %v", counts)
		}
		if n := strings.Count(strings.Join(cmd.log(), ","), "recycle"); n != 3 {
			t.Fatalf("%d recycle attempts, want 3", n)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("persistent recycle error", func(t *testing.T) {
		errs := make([]error, sharedReleaseStuckAttempts+3)
		for i := range errs {
			errs[i] = errors.New("admin thread down")
		}
		cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, recycleErrs: errs}
		recycleOK := gateRecycle(t, cmd)
		p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
		if _, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
			t.Fatal("publish not refused")
		}
		var st SharedAdoptionStatus
		waitFor(t, "stuck report", func() bool {
			var reported bool
			st, reported = p.adoptionStatus(1)
			return reported && st.ReleaseStuck
		})
		if st.ReleaseStep != "recycle" || st.ReleaseErr != "admin thread down" || st.ReleaseAttempts < sharedReleaseStuckAttempts {
			t.Fatalf("stuck report %+v", st)
		}
		if _, counts := p.adoptionReport(); counts[AdoptionReleaseStuck] != 1 {
			t.Fatalf("counts %v, want one %s", counts, AdoptionReleaseStuck)
		}
		// Still retrying: once the errors stop, the slot is released.
		recycleOK()
		waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
		if _, counts := p.adoptionReport(); counts[AdoptionReleaseStuck] != 1 {
			t.Fatalf("counted again: %v", counts)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("step change refreshes the report", func(t *testing.T) {
		// The withdraw is reported stuck, then succeeds; the first recycle
		// (UNCLEAN, below its own threshold) refreshes the report.
		codes := make([]uint32, sharedReleaseStuckAttempts)
		for i := range codes {
			codes[i] = sharedProductRetry
		}
		cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, withdrawCodes: codes, recycleCodes: []uint32{sharedProductRecycleUnclean}}
		recycleOK := gateRecycle(t, cmd)
		p, _ := newTestProductPublisher(cmd, &sharedFakeThreads{})
		if _, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
			t.Fatal("publish not refused")
		}
		var st SharedAdoptionStatus
		waitFor(t, "refreshed stuck report", func() bool {
			var reported bool
			st, reported = p.adoptionStatus(1)
			return reported && st.ReleaseStuck && st.ReleaseStep == "recycle"
		})
		if st.ReleaseCode != sharedProductRecycleUnclean || st.ReleaseAttempts != 1 || st.ReleaseErr != "" {
			t.Fatalf("stuck report %+v, want recycle code %d after 1 attempt", st, sharedProductRecycleUnclean)
		}
		if _, counts := p.adoptionReport(); counts[AdoptionReleaseStuck] != 1 {
			t.Fatalf("counts %v, want one %s", counts, AdoptionReleaseStuck)
		}
		recycleOK()
		waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(1); return !reported })
		if _, counts := p.adoptionReport(); counts[AdoptionReleaseStuck] != 1 {
			t.Fatalf("counted again: %v", counts)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("migrated residual does not keep the stuck report", func(t *testing.T) {
		// A Strict withdraw is reported stuck, then succeeds; a task has
		// migrated in, so the release reports MigratedAfterRelease (sticky)
		// and recycles. The residual must not carry the finished release's
		// stuck state.
		codes := make([]uint32, sharedReleaseStuckAttempts)
		for i := range codes {
			codes[i] = sharedProductRetry
		}
		cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, withdrawCodes: codes}
		threads := &sharedFakeThreads{tids: []uint32{7}}
		p, _ := newTestProductPublisher(cmd, threads)
		p.threads = func(slot uint32) ([]uint32, error) {
			if strings.Contains(strings.Join(cmd.log(), ","), "withdraw") {
				return []uint32{42}, nil // migrated in after the empty poll
			}
			return threads.list(slot)
		}
		if _, err := p.Publish(t.Context(), 0, 11, SharedBindingPolicy{Class: 2, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
			t.Fatal("publish not refused")
		}
		threads.set(nil, false)
		waitFor(t, "release", func() bool { _, reported := p.adoptionStatus(0); return !reported })
		slots, counts := p.adoptionReport()
		if len(slots) != 1 || slots[0].Reason != MigratedAfterRelease || counts[MigratedAfterRelease] != 1 || counts[AdoptionReleaseStuck] != 1 {
			t.Fatalf("report %+v %v, want one MigratedAfterRelease after one %s", slots, counts, AdoptionReleaseStuck)
		}
		if st := slots[0]; st.ReleaseStuck || st.ReleaseStep != "" || st.ReleaseCode != 0 || st.ReleaseErr != "" || st.ReleaseAttempts != 0 {
			t.Fatalf("residual keeps the finished release's state: %+v", st)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("terminal withdraw", func(t *testing.T) {
		cmd := &sharedFakeCommander{verifyCode: sharedProductRefused, withdrawCodes: []uint32{3}}
		threads := &sharedFakeThreads{}
		p, _ := newTestProductPublisher(cmd, threads)
		if _, err := p.Publish(t.Context(), 1, 12, SharedBindingPolicy{Class: 1, Fallback: 2, Rules: 1}, true, sharedTestInit); err == nil {
			t.Fatal("publish not refused")
		}
		var st SharedAdoptionStatus
		waitFor(t, "stuck report", func() bool {
			var reported bool
			st, reported = p.adoptionStatus(1)
			return reported && st.ReleaseStuck
		})
		if st.ReleaseStep != "withdraw" || st.ReleaseCode != 3 || st.ReleaseAttempts != 1 {
			t.Fatalf("stuck report %+v", st)
		}
		if log := strings.Join(cmd.log(), ","); strings.Contains(log, "recycle") {
			t.Fatalf("recycled after a terminal withdraw: %s", log)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
