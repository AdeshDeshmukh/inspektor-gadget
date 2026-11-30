// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"errors"
	"reflect"
	"testing"
)

func TestInitializeEnrolledStartupRejectsInvalidReceiptsWithoutIO(t *testing.T) {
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
		for _, mode := range []string{"want zero", "measured zero", "both zero", "mismatch"} {
			t.Run(field.name+"/"+mode, func(t *testing.T) {
				want, measured := retireTestReceipt(), retireTestReceipt()
				switch mode {
				case "want zero":
					field.zero(&want)
				case "measured zero":
					field.zero(&measured)
				case "both zero":
					field.zero(&want)
					field.zero(&measured)
				case "mismatch":
					field.change(&measured)
				}
				calls := 0
				err := initializeEnrolledStartup(want, measured,
					func() (uint64, error) { calls++; return 1, nil },
					func() error { calls++; return nil })
				if !errors.Is(err, errEnrolledGraphIdentity) {
					t.Errorf("invalid receipt error = %v, want identity rejection", err)
				}
				if calls != 0 {
					t.Fatalf("invalid receipt caused %d IO calls", calls)
				}
			})
		}
	}
}

func TestInitializeEnrolledStartupRejectsRetiredWithoutInitialization(t *testing.T) {
	receipt := retireTestReceipt()
	var calls []string
	err := initializeEnrolledStartup(receipt, receipt,
		func() (uint64, error) { calls = append(calls, "read"); return retired, nil },
		func() error { calls = append(calls, "init"); return nil })
	if !errors.Is(err, ErrRetired) {
		t.Errorf("retired startup error = %v, want ErrRetired", err)
	}
	if !reflect.DeepEqual(calls, []string{"read"}) {
		t.Fatalf("calls = %v, want [read]", calls)
	}
}

func TestInitializeEnrolledStartupPropagatesReadFailureWithoutInitialization(t *testing.T) {
	receipt := retireTestReceipt()
	failure := errors.New("injected state read failure")
	var calls []string
	err := initializeEnrolledStartup(receipt, receipt,
		func() (uint64, error) { calls = append(calls, "read"); return 1, failure },
		func() error { calls = append(calls, "init"); return nil })
	if !errors.Is(err, failure) {
		t.Errorf("read error = %v, want injected failure", err)
	}
	if !reflect.DeepEqual(calls, []string{"read"}) {
		t.Fatalf("calls = %v, want [read]", calls)
	}
}

func TestInitializeEnrolledStartupPropagatesInitializationFailure(t *testing.T) {
	receipt := retireTestReceipt()
	failure := errors.New("injected initialization failure")
	var calls []string
	err := initializeEnrolledStartup(receipt, receipt,
		func() (uint64, error) { calls = append(calls, "read"); return 0, nil },
		func() error { calls = append(calls, "init"); return failure })
	if !errors.Is(err, failure) {
		t.Errorf("initialization error = %v, want injected failure", err)
	}
	if !reflect.DeepEqual(calls, []string{"read", "init"}) {
		t.Fatalf("calls = %v, want [read init]", calls)
	}
}

func TestInitializeEnrolledStartupInitializesMatchingNonRetiredGraph(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state uint64
	}{
		{"armed", 0}, {"live", 1}, {"largest live", retired - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipt := retireTestReceipt()
			var calls []string
			err := initializeEnrolledStartup(receipt, receipt,
				func() (uint64, error) { calls = append(calls, "read"); return tc.state, nil },
				func() error { calls = append(calls, "init"); return nil })
			if err != nil {
				t.Fatalf("matching graph initialization: %v", err)
			}
			if !reflect.DeepEqual(calls, []string{"read", "init"}) {
				t.Fatalf("calls = %v, want [read init]", calls)
			}
		})
	}
}

func TestInitializeEnrolledStartupRejectsMissingCallbacksWithoutIO(t *testing.T) {
	for _, missing := range []string{"read", "init", "both"} {
		t.Run(missing, func(t *testing.T) {
			calls := 0
			read := func() (uint64, error) { calls++; return 0, nil }
			initialize := func() error { calls++; return nil }
			if missing == "read" || missing == "both" {
				read = nil
			}
			if missing == "init" || missing == "both" {
				initialize = nil
			}
			receipt := retireTestReceipt()
			err := initializeEnrolledStartup(receipt, receipt, read, initialize)
			if err == nil {
				t.Error("missing callback accepted")
			}
			if calls != 0 {
				t.Fatalf("missing callback caused %d IO calls", calls)
			}
		})
	}
}
