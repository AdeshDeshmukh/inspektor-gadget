// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && fence_retirement_helper && go1.27

package restartfence

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

func helperObservation() fenceretire.Observation {
	return fenceretire.Observation{
		Node: "node-a", NodeUID: "node-uid-a", BootID: "903609d8-c786-407b-bcdf-6c00cb064325",
		Namespace: "fence-system", Release: "node-policy", ReleaseUID: "release-uid", Revision: 3,
		JobUID: "job-uid", PodUID: "pod-uid",
		Birth: [32]byte{0xab, 1}, ObjectSHA256: [32]byte{0xcd, 2}, ManifestSHA256: [32]byte{0xef, 3},
	}
}

func testAuthorityRecheck(context.Context) error { return nil }

func TestDesignatedHelperAuthorityLostBeforeRetirementWrite(t *testing.T) {
	drift := errors.New("selector changed at commit")
	writes := 0
	got, err := retireWithDesignatedObserver(t.Context(),
		func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
			o := helperObservation()
			measured := enrolledGraphReceipt{bootID: o.BootID, birth: graphGeneration(o.Birth),
				objectSHA256: o.ObjectSHA256, manifestSHA256: o.ManifestSHA256}
			return executeConfirmedRetirement(ctx, measured, confirm, func() error { return recheck(ctx) },
				func() error { writes++; return nil }, func() (uint64, error) {
					t.Fatal("failed selector check reached readback")
					return 0, nil
				})
		}, func(context.Context) (fenceretire.Observation, func(context.Context) error, error) {
			return helperObservation(), func(context.Context) error { return drift }, nil
		})
	if !errors.Is(err, drift) || writes != 0 || got != (RetirementEvidence{}) {
		t.Fatalf("authority lost before put produced %+v, %v, %d writes", got, err, writes)
	}
}

func TestDesignatedHelperDoesNotAttestIfBackendSkipsAuthorityRecheck(t *testing.T) {
	got, err := retireWithDesignatedObserver(t.Context(),
		func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), _ func(context.Context) error) error {
			_, err := confirm(ctx)
			return err
		}, func(context.Context) (fenceretire.Observation, func(context.Context) error, error) {
			return helperObservation(), testAuthorityRecheck, nil
		})
	if !errors.Is(err, errRetirementConfirmation) || got != (RetirementEvidence{}) {
		t.Fatalf("backend omitted custody check: %+v, %v", got, err)
	}
}

func TestDesignatedHelperObservesOnlyInsideBackendAndMapsExactReceipt(t *testing.T) {
	observation := helperObservation()
	var order []string
	var backendContext context.Context
	got, err := retireWithDesignatedObserver(t.Context(),
		func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
			order = append(order, "backend")
			var cancel context.CancelFunc
			backendContext, cancel = context.WithTimeout(ctx, time.Minute)
			defer cancel()
			receipt, err := confirm(backendContext)
			if err != nil {
				return err
			}
			if receipt.birth != graphGeneration(observation.Birth) || receipt.bootID != observation.BootID ||
				receipt.objectSHA256 != observation.ObjectSHA256 || receipt.manifestSHA256 != observation.ManifestSHA256 {
				t.Fatalf("confirmed receipt differs from independently observed enrollment: %+v", receipt)
			}
			if err := recheck(backendContext); err != nil {
				return err
			}
			order = append(order, "verified backend success")
			return nil
		},
		func(ctx context.Context) (fenceretire.Observation, func(context.Context) error, error) {
			order = append(order, "observe")
			if backendContext == nil || ctx != backendContext {
				t.Fatal("observer did not receive the current backend confirmation context")
			}
			return observation, testAuthorityRecheck, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(order, []string{"backend", "observe", "verified backend success"}) {
		t.Fatalf("operation order = %v", order)
	}
	if !got.Retired || got.Node != observation.Node || got.NodeUID != observation.NodeUID || got.BootID != observation.BootID ||
		got.Namespace != observation.Namespace || got.Release != observation.Release ||
		got.ReleaseUID != observation.ReleaseUID || got.Revision != observation.Revision ||
		got.JobUID != observation.JobUID || got.PodUID != observation.PodUID ||
		got.Birth != hex.EncodeToString(observation.Birth[:]) ||
		got.ObjectSHA256 != hex.EncodeToString(observation.ObjectSHA256[:]) ||
		got.ManifestSHA256 != hex.EncodeToString(observation.ManifestSHA256[:]) {
		t.Fatalf("successful evidence does not bind the exact observed identity: %+v", got)
	}
}

func TestDesignatedHelperObserverFailureReturnsNoEvidence(t *testing.T) {
	failure := errors.New("injected authenticated observation refusal")
	got, err := retireWithDesignatedObserver(t.Context(),
		func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
			receipt, err := confirm(ctx)
			if receipt != (enrolledGraphReceipt{}) {
				t.Fatalf("failed observer released a receipt: %+v", receipt)
			}
			return err
		},
		func(context.Context) (fenceretire.Observation, func(context.Context) error, error) {
			return helperObservation(), nil, failure
		})
	if !errors.Is(err, failure) || got != (RetirementEvidence{}) {
		t.Fatalf("observer error yielded evidence or lost cause: %+v, %v", got, err)
	}
}

func TestDesignatedHelperBackendFailureDiscardsObservedEvidence(t *testing.T) {
	for _, stage := range []string{"before confirmation", "after confirmation"} {
		t.Run(stage, func(t *testing.T) {
			failure := errors.New("injected backend/readback failure")
			observations := 0
			got, err := retireWithDesignatedObserver(t.Context(),
				func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
					if stage == "after confirmation" {
						if _, err := confirm(ctx); err != nil {
							t.Fatal(err)
						}
					}
					return failure
				},
				func(context.Context) (fenceretire.Observation, func(context.Context) error, error) {
					observations++
					return helperObservation(), testAuthorityRecheck, nil
				})
			wantCalls := 0
			if stage == "after confirmation" {
				wantCalls = 1
			}
			if !errors.Is(err, failure) || got != (RetirementEvidence{}) || observations != wantCalls {
				t.Fatalf("backend failure: got %+v, %v, observations=%d", got, err, observations)
			}
		})
	}
}

func TestDesignatedHelperCannotReportSuccessWithoutConfirmation(t *testing.T) {
	got, err := retireWithDesignatedObserver(t.Context(),
		func(context.Context, func(context.Context) (enrolledGraphReceipt, error), func(context.Context) error) error {
			return nil
		},
		func(context.Context) (fenceretire.Observation, func(context.Context) error, error) {
			t.Fatal("observer called outside backend confirmation")
			return fenceretire.Observation{}, nil, nil
		})
	if err == nil || got != (RetirementEvidence{}) {
		t.Fatalf("backend without confirmation produced success: %+v, %v", got, err)
	}
}

func TestDesignatedHelperRejectsMalformedObservedGraph(t *testing.T) {
	for _, field := range []struct {
		name  string
		clear func(*fenceretire.Observation)
	}{
		{"birth", func(o *fenceretire.Observation) { o.Birth = [32]byte{} }},
		{"boot", func(o *fenceretire.Observation) { o.BootID = "" }},
		{"object", func(o *fenceretire.Observation) { o.ObjectSHA256 = [32]byte{} }},
		{"manifest", func(o *fenceretire.Observation) { o.ManifestSHA256 = [32]byte{} }},
		{"node", func(o *fenceretire.Observation) { o.Node = "" }},
		{"node UID", func(o *fenceretire.Observation) { o.NodeUID = "" }},
		{"namespace", func(o *fenceretire.Observation) { o.Namespace = "" }},
		{"release", func(o *fenceretire.Observation) { o.Release = "" }},
		{"release UID", func(o *fenceretire.Observation) { o.ReleaseUID = "" }},
		{"revision", func(o *fenceretire.Observation) { o.Revision = 0 }},
		{"job UID", func(o *fenceretire.Observation) { o.JobUID = "" }},
		{"pod UID", func(o *fenceretire.Observation) { o.PodUID = "" }},
	} {
		t.Run(field.name, func(t *testing.T) {
			observation := helperObservation()
			field.clear(&observation)
			got, err := retireWithDesignatedObserver(t.Context(),
				func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
					receipt, err := confirm(ctx)
					if err == nil || receipt != (enrolledGraphReceipt{}) {
						t.Fatalf("malformed observation accepted for retirement: %+v, %v", receipt, err)
					}
					return err
				},
				func(context.Context) (fenceretire.Observation, func(context.Context) error, error) {
					return observation, testAuthorityRecheck, nil
				})
			if err == nil || got != (RetirementEvidence{}) {
				t.Fatalf("malformed %s returned evidence: %+v, %v", field.name, got, err)
			}
		})
	}
}

func TestDesignatedHelperCancellationBeforeOrDuringObservation(t *testing.T) {
	for _, during := range []bool{false, true} {
		name := "before backend"
		if during {
			name = "during observation"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if !during {
				cancel()
			}
			got, err := retireWithDesignatedObserver(ctx,
				func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
					if !during {
						t.Fatal("already canceled operation reached backend")
					}
					receipt, err := confirm(ctx)
					if receipt != (enrolledGraphReceipt{}) {
						t.Fatalf("canceled confirmation released a receipt: %+v", receipt)
					}
					return err
				},
				func(context.Context) (fenceretire.Observation, func(context.Context) error, error) {
					cancel()
					return helperObservation(), testAuthorityRecheck, nil
				})
			if !errors.Is(err, context.Canceled) || got != (RetirementEvidence{}) {
				t.Fatalf("cancellation returned evidence or lost cause: %+v, %v", got, err)
			}
		})
	}
}
