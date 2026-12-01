// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"errors"
	"reflect"
	"testing"
)

func retireTestReceipt() enrolledGraphReceipt {
	return enrolledGraphReceipt{
		birth: graphGeneration{1}, bootID: "test-boot",
		objectSHA256: [32]byte{2}, manifestSHA256: [32]byte{3},
	}
}

func TestRetireMatchingGraphRejectsInvalidReceiptsWithoutIO(t *testing.T) {
	for _, field := range []struct {
		name   string
		zero   func(*enrolledGraphReceipt)
		change func(*enrolledGraphReceipt)
	}{
		{"birth", func(r *enrolledGraphReceipt) { r.birth = graphGeneration{} }, func(r *enrolledGraphReceipt) { r.birth[31]++ }},
		{"boot", func(r *enrolledGraphReceipt) { r.bootID = "" }, func(r *enrolledGraphReceipt) { r.bootID += "-other" }},
		{"object", func(r *enrolledGraphReceipt) { r.objectSHA256 = [32]byte{} }, func(r *enrolledGraphReceipt) { r.objectSHA256[31]++ }},
		{"manifest", func(r *enrolledGraphReceipt) { r.manifestSHA256 = [32]byte{} }, func(r *enrolledGraphReceipt) { r.manifestSHA256[31]++ }},
	} {
		for _, mode := range []string{"want zero", "observed zero", "both zero", "mismatch"} {
			t.Run(field.name+"/"+mode, func(t *testing.T) {
				want, observed := retireTestReceipt(), retireTestReceipt()
				switch mode {
				case "want zero":
					field.zero(&want)
				case "observed zero":
					field.zero(&observed)
				case "both zero":
					field.zero(&want)
					field.zero(&observed)
				case "mismatch":
					field.change(&observed)
				}
				writes, reads := 0, 0
				err := retireMatchingGraph(want, observed,
					func() error { writes++; return nil },
					func() (uint64, error) { reads++; return retired, nil })
				if !errors.Is(err, errEnrolledGraphIdentity) {
					t.Errorf("invalid receipt error = %v, want identity rejection", err)
				}
				if writes != 0 || reads != 0 {
					t.Fatalf("invalid receipt caused IO: writes=%d reads=%d", writes, reads)
				}
			})
		}
	}
}

func TestRetireMatchingGraphWritesThenVerifiesRetired(t *testing.T) {
	receipt := retireTestReceipt()
	var calls []string
	state := uint64(42)
	err := retireMatchingGraph(receipt, receipt,
		func() error { calls = append(calls, "write"); state = retired; return nil },
		func() (uint64, error) { calls = append(calls, "read"); return state, nil })
	if err != nil {
		t.Fatalf("matching retirement failed: %v", err)
	}
	if !reflect.DeepEqual(calls, []string{"write", "read"}) {
		t.Fatalf("retirement order/count = %v, want [write read]", calls)
	}
	if state != retired {
		t.Fatalf("state = %d, want retired", state)
	}
}

func TestRetireMatchingGraphPropagatesIOFailure(t *testing.T) {
	for _, stage := range []string{"write", "read"} {
		t.Run(stage, func(t *testing.T) {
			failure := errors.New("injected " + stage + " failure")
			var calls []string
			receipt := retireTestReceipt()
			err := retireMatchingGraph(receipt, receipt,
				func() error {
					calls = append(calls, "write")
					if stage == "write" {
						return failure
					}
					return nil
				},
				func() (uint64, error) { calls = append(calls, "read"); return retired, failure })
			if !errors.Is(err, failure) {
				t.Fatalf("IO failure not preserved: %v", err)
			}
			want := []string{"write"}
			if stage == "read" {
				want = append(want, "read")
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("calls = %v, want %v", calls, want)
			}
		})
	}
}

func TestRetireMatchingGraphRejectsNonRetiredReadback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state uint64
	}{
		{"unowned", 0}, {"live", 1}, {"largest non-retired", retired - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipt := retireTestReceipt()
			writes, reads := 0, 0
			err := retireMatchingGraph(receipt, receipt,
				func() error { writes++; return nil },
				func() (uint64, error) { reads++; return tc.state, nil })
			if err == nil {
				t.Fatalf("readback %d reported as retired", tc.state)
			}
			if writes != 1 || reads != 1 {
				t.Fatalf("writes=%d reads=%d, want one each", writes, reads)
			}
		})
	}
}

func TestRetireMatchingGraphRejectsMissingCallbacksWithoutIO(t *testing.T) {
	for _, missing := range []string{"write", "read", "both"} {
		t.Run(missing, func(t *testing.T) {
			calls := 0
			write := func() error { calls++; return nil }
			read := func() (uint64, error) { calls++; return retired, nil }
			if missing == "write" || missing == "both" {
				write = nil
			}
			if missing == "read" || missing == "both" {
				read = nil
			}
			receipt := retireTestReceipt()
			err := retireMatchingGraph(receipt, receipt, write, read)
			if !errors.Is(err, errEnrolledGraphIdentity) {
				t.Fatalf("missing callback error = %v, want identity rejection", err)
			}
			if calls != 0 {
				t.Fatalf("missing callback caused %d IO calls", calls)
			}
		})
	}
}
