// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"testing"
)

func TestStartupConfirmationBindsOriginalGraphAndExactOpeningAuthority(t *testing.T) {
	graph := retireTestReceipt()
	authority := [32]byte{1}
	exact := startupEnrollment{graph: graph, authoritySHA256: authority}
	changed := exact
	changed.graph.birth[31]++
	for _, test := range []struct {
		name  string
		prior [32]byte
		got   startupEnrollment
		want  error
	}{
		{name: "fresh open", got: exact},
		{name: "same authority at register", prior: authority, got: exact},
		{name: "changed authority at register", prior: [32]byte{2}, got: exact, want: errEnrolledGraphIdentity},
		{name: "changed graph after open", prior: authority, got: changed, want: errEnrolledGraphIdentity},
		{name: "missing authority at open", got: startupEnrollment{graph: graph}, want: errEnrolledGraphIdentity},
		{name: "missing graph", prior: authority, got: startupEnrollment{authoritySHA256: authority}, want: errEnrolledGraphIdentity},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			got, err := confirmStartupEnrollment(t.Context(), graph, test.prior, func(ctx context.Context) (startupEnrollment, error) {
				calls++
				return test.got, nil
			})
			if calls != 1 || !errors.Is(err, test.want) {
				t.Fatalf("calls=%d error=%v want %v", calls, err, test.want)
			}
			if test.want != nil && got != (startupEnrollment{}) || test.want == nil && got != exact {
				t.Fatalf("wrong binding: %+v", got)
			}
		})
	}
}

func TestStartupConfirmationRejectsCancellationAndReadFailure(t *testing.T) {
	binding := startupEnrollment{graph: retireTestReceipt(), authoritySHA256: [32]byte{9}}
	failed := errors.New("authority unexpectedly unreadable")
	for _, test := range []struct {
		name string
		want error
		pre  bool
	}{
		{"canceled before confirm", context.Canceled, true},
		{"canceled during confirm", context.Canceled, false},
		{"authority read failure", failed, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.pre {
				cancel()
			}
			calls := 0
			got, err := confirmStartupEnrollment(ctx, binding.graph, [32]byte{}, func(context.Context) (startupEnrollment, error) {
				calls++
				if errors.Is(test.want, failed) {
					return binding, failed // partial response is not a success
				}
				cancel()
				return binding, nil
			})
			if !errors.Is(err, test.want) || got != (startupEnrollment{}) || test.pre && calls != 0 || !test.pre && calls != 1 {
				t.Fatalf("partial, canceled or excessive proof returned: %+v %v, calls=%d", got, err, calls)
			}
		})
	}
}
