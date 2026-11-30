//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestReadSelectedRetirementDoesNotChangeStartupAuthority(t *testing.T) {
	for index, phase := range []string{selectorOriginActive, selectorPaused, selectorStaged, selectorSuccessorActive} {
		t.Run(phase, func(t *testing.T) {
			anchor, document, origin, records := selectorTestFixture(t)
			selector := marshalEnrollment(t, records[index])
			anchorRead := func() ([]byte, error) { return anchor, nil }
			project := func(path string, _ int64) ([]byte, error) {
				switch path {
				case projectedEnrollmentPath:
					return document, nil
				case localBootPath:
					return []byte(origin.graph.bootID + "\n"), nil
				default:
					t.Fatalf("unexpected projection path %q", path)
					return nil, nil
				}
			}
			start, err := startupEnrollmentWith(t.Context(), anchorRead, project)
			if err != nil || start.AuthoritySHA256 != origin.authoritySHA256 || start.Birth != origin.graph.birth {
				t.Fatalf("startup changed at %s: %+v, %v", phase, start, err)
			}
			observe := func(_ context.Context, local enrollment, api apiEnrollment, fleet fleetEnrollment, admitted admittedDigests) (readback, error) {
				if phase == selectorPaused || phase == selectorStaged {
					t.Fatal("non-active selector reached the API")
				}
				want := origin.local
				if phase == selectorSuccessorActive {
					want.releaseUID, want.revision = records[index].SuccessorUID, records[index].SuccessorRevision
				}
				if local != want || api != origin.api || !reflect.DeepEqual(fleet, origin.fleet) || admitted != origin.admitted {
					t.Fatal("selector changed authority outside the successor Secret identity")
				}
				return readback{namespace: local.namespace, release: local.release, releaseUID: local.releaseUID,
					revision: local.revision, node: local.node, podNode: local.node, nodeUID: local.nodeUID,
					localBootID: local.bootID}, nil
			}
			got, err := observeRetirementWithSelector(t.Context(), anchorRead,
				func() ([]byte, error) { return selector, nil }, project, observe)
			if phase == selectorPaused || phase == selectorStaged {
				if !errors.Is(err, errEnrollment) || got.recheck != nil || got.observation != (designatedObservation{}) {
					t.Fatalf("non-active selector yielded confirmation: %v", err)
				}
				return
			}
			if err != nil || got.observation.graph != origin.graph || got.recheck == nil || got.recheck(t.Context()) != nil {
				t.Fatalf("exact selected retirement could not be checked: %v", err)
			}
		})
	}
}

func TestSelectedRetirementRefusesMissingSelectorAndStaleAPI(t *testing.T) {
	for _, mode := range []string{"missing", "stale API revision", "stale API UID"} {
		t.Run(mode, func(t *testing.T) {
			anchor, document, _, records := selectorTestFixture(t)
			got, err := observeRetirementWithSelector(t.Context(),
				func() ([]byte, error) { return anchor, nil },
				func() ([]byte, error) {
					if mode == "missing" {
						return nil, errors.New("no protected selector")
					}
					return marshalEnrollment(t, records[3]), nil
				}, func(string, int64) ([]byte, error) { return document, nil },
				func(_ context.Context, e enrollment, _ apiEnrollment, _ fleetEnrollment, _ admittedDigests) (readback, error) {
					if mode == "missing" {
						t.Fatal("missing selector reached the API")
					}
					r := readback{namespace: e.namespace, release: e.release, releaseUID: e.releaseUID,
						revision: e.revision, node: e.node, podNode: e.node, nodeUID: e.nodeUID,
						localBootID: e.bootID}
					if mode == "stale API revision" {
						r.revision--
					} else {
						r.releaseUID = records[0].OriginReleaseUID
					}
					return r, nil
				})
			if !errors.Is(err, errEnrollment) || got.recheck != nil || got.observation != (designatedObservation{}) {
				t.Fatalf("invalid scoped invocation yielded confirmation: %v", err)
			}
		})
	}
}

func TestSelectedRetirementCommitRechecksAllProtectedInputs(t *testing.T) {
	for _, drift := range []string{"selector", "anchor", "detached scope", "cancellation"} {
		t.Run(drift, func(t *testing.T) {
			anchor, document, _, records := selectorTestFixture(t)
			selector := marshalEnrollment(t, records[3])
			selected, err := observeRetirementWithSelector(t.Context(), func() ([]byte, error) { return anchor, nil },
				func() ([]byte, error) { return selector, nil }, func(string, int64) ([]byte, error) { return document, nil },
				func(_ context.Context, local enrollment, _ apiEnrollment, _ fleetEnrollment, _ admittedDigests) (readback, error) {
					return readback{namespace: local.namespace, release: local.release, releaseUID: local.releaseUID,
						revision: local.revision, node: local.node, podNode: local.node, nodeUID: local.nodeUID,
						localBootID: local.bootID}, nil
				})
			if err != nil || selected.recheck == nil {
				t.Fatalf("initial observation: %v", err)
			}
			// Mutate in place as a reused backing buffer would. The proof
			// must retain digest values, not aliases to any sampled bytes.
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			want := errEnrollment
			switch drift {
			case "selector":
				selector[2] ^= 1
			case "anchor":
				anchor[2] ^= 1
			case "detached scope":
				document[2] ^= 1
			case "cancellation":
				stop()
				want = context.Canceled
			}
			if err := selected.recheck(ctx); !errors.Is(err, want) {
				t.Fatalf("changed custody did not refuse: %v", err)
			}
		})
	}
}
