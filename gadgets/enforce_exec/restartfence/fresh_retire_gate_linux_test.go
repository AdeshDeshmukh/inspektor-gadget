// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestConfirmedRetirementRejectsIncompleteMeasuredGraphBeforeConfirmation(t *testing.T) {
	for _, field := range []struct {
		name  string
		clear func(*enrolledGraphReceipt)
	}{
		{"birth", func(r *enrolledGraphReceipt) { r.birth = graphGeneration{} }},
		{"boot", func(r *enrolledGraphReceipt) { r.bootID = "" }},
		{"object", func(r *enrolledGraphReceipt) { r.objectSHA256 = [32]byte{} }},
		{"manifest", func(r *enrolledGraphReceipt) { r.manifestSHA256 = [32]byte{} }},
	} {
		t.Run(field.name, func(t *testing.T) {
			measured := retireTestReceipt()
			field.clear(&measured)
			calls := 0
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := executeConfirmedRetirement(ctx, measured,
				func(context.Context) (enrolledGraphReceipt, error) { calls++; return retireTestReceipt(), nil },
				func() error { calls++; return nil },
				func() error { calls++; return nil },
				func() (uint64, error) { calls++; return retired, nil })
			if !errors.Is(err, errEnrolledGraphIdentity) || calls != 0 {
				t.Fatalf("incomplete graph: err=%v calls=%d; want identity error without callbacks", err, calls)
			}
		})
	}
}

func TestConfirmedRetirementRejectsChangedOrMissingEnrollmentBeforeRecheck(t *testing.T) {
	for _, field := range []struct {
		name   string
		change func(*enrolledGraphReceipt)
	}{
		{"absent", func(r *enrolledGraphReceipt) { *r = enrolledGraphReceipt{} }},
		{"birth", func(r *enrolledGraphReceipt) { r.birth[31]++ }},
		{"boot", func(r *enrolledGraphReceipt) { r.bootID += "-other" }},
		{"object", func(r *enrolledGraphReceipt) { r.objectSHA256[31]++ }},
		{"manifest", func(r *enrolledGraphReceipt) { r.manifestSHA256[31]++ }},
	} {
		t.Run(field.name, func(t *testing.T) {
			confirmed := retireTestReceipt()
			field.change(&confirmed)
			var calls []string
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := executeConfirmedRetirement(ctx, retireTestReceipt(),
				func(context.Context) (enrolledGraphReceipt, error) {
					calls = append(calls, "confirm")
					return confirmed, nil
				},
				func() error { calls = append(calls, "recheck"); return nil },
				func() error { calls = append(calls, "write"); return nil },
				func() (uint64, error) { calls = append(calls, "read"); return retired, nil })
			if !errors.Is(err, errEnrolledGraphIdentity) || !reflect.DeepEqual(calls, []string{"confirm"}) {
				t.Fatalf("changed enrollment: err=%v calls=%v", err, calls)
			}
		})
	}
}

func TestConfirmedRetirementRejectsMissingCallbacksBeforeEffects(t *testing.T) {
	for _, missing := range []string{"confirm", "recheck", "write", "read"} {
		t.Run(missing, func(t *testing.T) {
			calls := 0
			confirm := func(context.Context) (enrolledGraphReceipt, error) { calls++; return retireTestReceipt(), nil }
			recheck := func() error { calls++; return nil }
			write := func() error { calls++; return nil }
			read := func() (uint64, error) { calls++; return retired, nil }
			switch missing {
			case "confirm":
				confirm = nil
			case "recheck":
				recheck = nil
			case "write":
				write = nil
			case "read":
				read = nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := executeConfirmedRetirement(ctx, retireTestReceipt(), confirm, recheck, write, read)
			if err == nil || calls != 0 {
				t.Fatalf("missing %s: err=%v calls=%d; want refusal without callbacks", missing, err, calls)
			}
		})
	}
}

func TestConfirmedRetirementCancellationBeforeWrite(t *testing.T) {
	for _, stage := range []struct {
		name string
		want []string
	}{
		{"before confirm", nil},
		{"during confirm", []string{"confirm"}},
		{"during recheck", []string{"confirm", "recheck"}},
	} {
		t.Run(stage.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if stage.name == "before confirm" {
				cancel()
			}
			var calls []string
			err := executeConfirmedRetirement(ctx, retireTestReceipt(),
				func(context.Context) (enrolledGraphReceipt, error) {
					calls = append(calls, "confirm")
					if stage.name == "during confirm" {
						cancel()
					}
					return retireTestReceipt(), nil
				},
				func() error {
					calls = append(calls, "recheck")
					if stage.name == "during recheck" {
						cancel()
					}
					return nil
				},
				func() error { calls = append(calls, "write"); return nil },
				func() (uint64, error) { calls = append(calls, "read"); return retired, nil })
			if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(calls, stage.want) {
				t.Fatalf("cancellation: err=%v calls=%v; want Canceled and %v", err, calls, stage.want)
			}
		})
	}
}

func TestConfirmedRetirementPropagatesFailureAtEachBoundary(t *testing.T) {
	for i, stage := range []string{"confirm", "recheck", "write", "read"} {
		t.Run(stage, func(t *testing.T) {
			failure := errors.New("injected " + stage)
			var calls []string
			step := func(name string) error {
				calls = append(calls, name)
				if name == stage {
					return failure
				}
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			err := executeConfirmedRetirement(ctx, retireTestReceipt(),
				func(context.Context) (enrolledGraphReceipt, error) { return retireTestReceipt(), step("confirm") },
				func() error { return step("recheck") },
				func() error { return step("write") },
				func() (uint64, error) { return retired, step("read") })
			want := []string{"confirm", "recheck", "write", "read"}[:i+1]
			if !errors.Is(err, failure) || !reflect.DeepEqual(calls, want) {
				t.Fatalf("failure: err=%v calls=%v; want injected error and %v", err, calls, want)
			}
		})
	}
}

func TestConfirmedRetirementVerifiesReadbackAfterFreshConfirmation(t *testing.T) {
	for _, state := range []uint64{0, 1, retired - 1, retired} {
		t.Run(stringStateForFreshRetire(state), func(t *testing.T) {
			var calls []string
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			deadline, _ := ctx.Deadline()
			err := executeConfirmedRetirement(ctx, retireTestReceipt(),
				func(got context.Context) (enrolledGraphReceipt, error) {
					calls = append(calls, "confirm")
					if d, ok := got.Deadline(); !ok || d.After(deadline) {
						t.Fatal("confirmation lost or widened caller deadline")
					}
					return retireTestReceipt(), nil
				},
				func() error { calls = append(calls, "recheck"); return nil },
				func() error { calls = append(calls, "write"); return nil },
				func() (uint64, error) { calls = append(calls, "read"); return state, nil })
			if (err == nil) != (state == retired) || !reflect.DeepEqual(calls, []string{"confirm", "recheck", "write", "read"}) {
				t.Fatalf("readback %d: err=%v calls=%v", state, err, calls)
			}
		})
	}
}

func TestConfirmedRetirementRejectsNilContextWithoutCallbacks(t *testing.T) {
	calls := 0
	var nilCtx context.Context // the refusal under test: a nil context
	err := executeConfirmedRetirement(nilCtx, retireTestReceipt(),
		func(context.Context) (enrolledGraphReceipt, error) { calls++; return retireTestReceipt(), nil },
		func() error { calls++; return nil },
		func() error { calls++; return nil },
		func() (uint64, error) { calls++; return retired, nil })
	if err == nil || calls != 0 {
		t.Fatalf("nil context: err=%v calls=%d; want refusal without callbacks", err, calls)
	}
}

func TestConfirmedRetirementStillReadsAfterCancellationAtCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var calls []string
	err := executeConfirmedRetirement(ctx, retireTestReceipt(),
		func(context.Context) (enrolledGraphReceipt, error) {
			calls = append(calls, "confirm")
			return retireTestReceipt(), nil
		},
		func() error { calls = append(calls, "recheck"); return nil },
		func() error {
			calls = append(calls, "write")
			cancel()
			return nil
		},
		func() (uint64, error) {
			calls = append(calls, "read")
			return retired, nil
		})
	if err != nil || !reflect.DeepEqual(calls, []string{"confirm", "recheck", "write", "read"}) {
		t.Fatalf("committed retirement must get readback despite cancellation: err=%v calls=%v", err, calls)
	}
}

func stringStateForFreshRetire(state uint64) string {
	switch state {
	case 0:
		return "armed"
	case 1:
		return "live"
	case retired:
		return "retired"
	default:
		return "largest non-retired"
	}
}
