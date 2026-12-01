//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func selectorTestFixture(t *testing.T) (anchor, enrollment []byte, origin designatedScope, records []selectorRecord) {
	t.Helper()
	enrollment = marshalEnrollment(t, exactEnrollmentRecord())
	anchor = marshalEnrollment(t, anchorFor("node-a", enrollment))
	var err error
	origin, err = bindDesignatedScope(anchor, enrollment)
	if err != nil {
		t.Fatal(err)
	}
	first := selectorRecord{Format: 1, Phase: selectorOriginActive,
		AuthoritySHA256: selectorDigest(origin.authoritySHA256), EnrollmentSHA256: selectorDigest(origin.enrollmentSHA256),
		NamespaceUID: "original-namespace-uid", Namespace: origin.local.namespace, Release: origin.local.release,
		OriginReleaseUID: origin.local.releaseUID, OriginRevision: origin.local.revision,
		Node: origin.local.node, NodeUID: origin.local.nodeUID, BootID: origin.graph.bootID,
		Birth: selectorDigest(origin.graph.birth), ObjectSHA256: selectorDigest(origin.graph.objectSHA256),
		ManifestSHA256: selectorDigest(origin.graph.manifestSHA256)}
	paused := first
	paused.Phase = selectorPaused
	paused.PreviousSHA256 = selectorDigest(sha256.Sum256(marshalEnrollment(t, first)))
	paused.OperationSHA256, paused.ClosureSHA256 = enrollmentHex("one operation"), enrollmentHex("closed gate evidence")
	staged := paused
	staged.Phase = selectorStaged
	staged.PreviousSHA256 = selectorDigest(sha256.Sum256(marshalEnrollment(t, paused)))
	staged.SuccessorUID, staged.SuccessorRevision = "exact-successor-secret-uid", first.OriginRevision+1
	staged.PlanSHA256, staged.FleetSHA256 = enrollmentHex("independent plan"), enrollmentHex("all paused evidence")
	active := staged
	active.Phase = selectorSuccessorActive
	active.PreviousSHA256 = selectorDigest(sha256.Sum256(marshalEnrollment(t, staged)))
	active.ActivationSHA256 = enrollmentHex("independent all-staged activation")
	return anchor, enrollment, origin, []selectorRecord{first, paused, staged, active}
}

func TestSelectorSelectsOnlyExactActiveRevision(t *testing.T) {
	_, _, origin, records := selectorTestFixture(t)
	for i, record := range records {
		t.Run(record.Phase, func(t *testing.T) {
			raw := marshalEnrollment(t, record)
			before := bytes.Clone(raw)
			got, err := selectRetirementScope(raw, origin)
			if i == 1 || i == 2 {
				if !errors.Is(err, errEnrollment) || !reflect.DeepEqual(got, designatedScope{}) {
					t.Fatalf("nonactive state returned scope: %+v, %v", got, err)
				}
			} else {
				want := origin
				if i == 3 {
					want.local.releaseUID, want.local.revision = record.SuccessorUID, record.SuccessorRevision
				}
				if err != nil || !reflect.DeepEqual(want, got) {
					t.Fatalf("selected scope differs beyond exact successor: %+v, %v", got, err)
				}
			}
			if !bytes.Equal(raw, before) {
				t.Fatal("selector bytes mutated")
			}
		})
	}
}

func TestSelectorRejectsWrongBindingsAndPhaseFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		phase  int
		change func(*selectorRecord)
	}{
		{"format", 0, func(r *selectorRecord) { r.Format++ }},
		{"unknown phase", 0, func(r *selectorRecord) { r.Phase = "ACTIVE" }},
		{"authority", 0, func(r *selectorRecord) { r.AuthoritySHA256 = enrollmentHex("other") }},
		{"enrollment", 0, func(r *selectorRecord) { r.EnrollmentSHA256 = enrollmentHex("other") }},
		{"namespace UID missing", 0, func(r *selectorRecord) { r.NamespaceUID = "" }},
		{"namespace UID invalid", 0, func(r *selectorRecord) { r.NamespaceUID = "other/uid" }},
		{"namespace", 0, func(r *selectorRecord) { r.Namespace += "x" }},
		{"release", 0, func(r *selectorRecord) { r.Release += "x" }},
		{"origin UID", 0, func(r *selectorRecord) { r.OriginReleaseUID += "x" }},
		{"origin revision", 0, func(r *selectorRecord) { r.OriginRevision++ }},
		{"origin revision zero", 0, func(r *selectorRecord) { r.OriginRevision = 0 }},
		{"node", 0, func(r *selectorRecord) { r.Node += "x" }},
		{"node UID", 0, func(r *selectorRecord) { r.NodeUID += "x" }},
		{"boot", 0, func(r *selectorRecord) { r.BootID = "6a829786-830f-463e-b05b-11b28b778cc6" }},
		{"birth", 0, func(r *selectorRecord) { r.Birth = enrollmentHex("other") }},
		{"ELF", 0, func(r *selectorRecord) { r.ObjectSHA256 = enrollmentHex("other") }},
		{"manifest", 0, func(r *selectorRecord) { r.ManifestSHA256 = enrollmentHex("other") }},
		{"origin previous", 0, func(r *selectorRecord) { r.PreviousSHA256 = enrollmentHex("other") }},
		{"origin operation", 0, func(r *selectorRecord) { r.OperationSHA256 = enrollmentHex("other") }},
		{"origin closure", 0, func(r *selectorRecord) { r.ClosureSHA256 = enrollmentHex("other") }},
		{"origin plan", 0, func(r *selectorRecord) { r.PlanSHA256 = enrollmentHex("other") }},
		{"origin fleet", 0, func(r *selectorRecord) { r.FleetSHA256 = enrollmentHex("other") }},
		{"origin successor", 0, func(r *selectorRecord) { r.SuccessorUID = "other" }},
		{"origin successor revision", 0, func(r *selectorRecord) { r.SuccessorRevision = 14 }},
		{"origin activation", 0, func(r *selectorRecord) { r.ActivationSHA256 = enrollmentHex("other") }},
		{"missing predecessor", 1, func(r *selectorRecord) { r.PreviousSHA256 = "" }},
		{"zero operation", 1, func(r *selectorRecord) { r.OperationSHA256 = strings.Repeat("0", 64) }},
		{"uppercase closure", 1, func(r *selectorRecord) { r.ClosureSHA256 = strings.Repeat("A", 64) }},
		{"paused plan", 1, func(r *selectorRecord) { r.PlanSHA256 = enrollmentHex("other") }},
		{"paused fleet", 1, func(r *selectorRecord) { r.FleetSHA256 = enrollmentHex("other") }},
		{"paused successor", 1, func(r *selectorRecord) { r.SuccessorUID = "other" }},
		{"paused revision", 1, func(r *selectorRecord) { r.SuccessorRevision = 14 }},
		{"paused activation", 1, func(r *selectorRecord) { r.ActivationSHA256 = enrollmentHex("other") }},
		{"missing plan", 2, func(r *selectorRecord) { r.PlanSHA256 = "" }},
		{"missing fleet", 2, func(r *selectorRecord) { r.FleetSHA256 = "" }},
		{"missing successor UID", 2, func(r *selectorRecord) { r.SuccessorUID = "" }},
		{"same successor UID", 2, func(r *selectorRecord) { r.SuccessorUID = r.OriginReleaseUID }},
		{"skipped revision", 2, func(r *selectorRecord) { r.SuccessorRevision++ }},
		{"same revision", 2, func(r *selectorRecord) { r.SuccessorRevision = r.OriginRevision }},
		{"negative revision", 2, func(r *selectorRecord) { r.SuccessorRevision = math.MinInt }},
		{"staged activation", 2, func(r *selectorRecord) { r.ActivationSHA256 = enrollmentHex("other") }},
		{"missing activation", 3, func(r *selectorRecord) { r.ActivationSHA256 = "" }},
		{"activation reuses plan", 3, func(r *selectorRecord) { r.ActivationSHA256 = r.PlanSHA256 }},
		{"activation reuses fleet", 3, func(r *selectorRecord) { r.ActivationSHA256 = r.FleetSHA256 }},
		{"activation reuses closure", 3, func(r *selectorRecord) { r.ActivationSHA256 = r.ClosureSHA256 }},
		{"activation reuses operation", 3, func(r *selectorRecord) { r.ActivationSHA256 = r.OperationSHA256 }},
		{"activation reuses predecessor", 3, func(r *selectorRecord) { r.ActivationSHA256 = r.PreviousSHA256 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, origin, records := selectorTestFixture(t)
			bad := records[tc.phase]
			tc.change(&bad)
			raw := marshalEnrollment(t, bad)
			if rec, err := decodeSelector(raw, origin); !errors.Is(err, errEnrollment) || rec != (selectorRecord{}) {
				t.Fatalf("invalid selector decoded: %+v, %v", rec, err)
			}
			if got, err := selectRetirementScope(raw, origin); !errors.Is(err, errEnrollment) || !reflect.DeepEqual(got, designatedScope{}) {
				t.Fatalf("invalid selector returned scope: %+v, %v", got, err)
			}
		})
	}
}

func TestSelectorRejectsAmbiguousWire(t *testing.T) {
	_, _, origin, records := selectorTestFixture(t)
	raw := marshalEnrollment(t, records[3])
	for name, bad := range map[string][]byte{
		"missing":          nil,
		"empty":            {},
		"oversized":        bytes.Repeat([]byte(" "), maxSelectorRecord+1),
		"trailing newline": append(bytes.Clone(raw), '\n'),
		"second record":    append(bytes.Clone(raw), []byte("{}")...),
		"unknown member":   bytes.Replace(raw, []byte(`"format":1`), []byte(`"extra":1,"format":1`), 1),
		"duplicate member": bytes.Replace(raw, []byte(`"format":1`), []byte(`"format":1,"format":1`), 1),
		"case alias":       bytes.Replace(raw, []byte(`"format":1`), []byte(`"Format":1`), 1),
		"whitespace":       bytes.Replace(raw, []byte(`"format":1`), []byte(`"format": 1`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := selectRetirementScope(bad, origin)
			if !errors.Is(err, errEnrollment) || !reflect.DeepEqual(got, designatedScope{}) {
				t.Fatalf("ambiguous bytes yielded scope: %+v, %v", got, err)
			}
		})
	}
}

func TestSelectorTransitionExactForwardMatrix(t *testing.T) {
	anchor, enrollment, _, records := selectorTestFixture(t)
	for i, current := range records {
		for j, next := range records {
			t.Run(current.Phase+"/"+next.Phase, func(t *testing.T) {
				oldRaw := marshalEnrollment(t, current)
				// Even a re-pinned exact predecessor must not skip a phase,
				// roll back or start another operation after activation.
				if i != j && j > 0 {
					next.PreviousSHA256 = selectorDigest(sha256.Sum256(oldRaw))
				}
				nextRaw := marshalEnrollment(t, next)
				oldBefore, nextBefore := bytes.Clone(oldRaw), bytes.Clone(nextRaw)
				already, err := ValidateSelectorTransition(anchor, enrollment, oldRaw, nextRaw, sha256.Sum256(nextRaw))
				allowed := j == i+1 || i == j && i > 0
				if allowed {
					if err != nil || already != (i == j) {
						t.Fatalf("exact transition refused: already=%v err=%v", already, err)
					}
				} else if !errors.Is(err, errEnrollment) || already {
					t.Fatalf("out-of-order transition accepted: already=%v err=%v", already, err)
				}
				if !bytes.Equal(oldRaw, oldBefore) || !bytes.Equal(nextRaw, nextBefore) {
					t.Fatal("transition bytes changed")
				}
			})
		}
	}
}

func TestSelectorTransitionRejectsChangedAcceptedPlan(t *testing.T) {
	for _, tc := range []struct {
		name   string
		from   int
		change func(*selectorRecord)
	}{
		{"namespace UID", 0, func(r *selectorRecord) { r.NamespaceUID = "other-namespace" }},
		{"predecessor", 0, func(r *selectorRecord) { r.PreviousSHA256 = enrollmentHex("stale") }},
		{"staging operation", 1, func(r *selectorRecord) { r.OperationSHA256 = enrollmentHex("other") }},
		{"staging closure", 1, func(r *selectorRecord) { r.ClosureSHA256 = enrollmentHex("other") }},
		{"activation operation", 2, func(r *selectorRecord) { r.OperationSHA256 = enrollmentHex("other") }},
		{"activation closure", 2, func(r *selectorRecord) { r.ClosureSHA256 = enrollmentHex("other") }},
		{"activation plan", 2, func(r *selectorRecord) { r.PlanSHA256 = enrollmentHex("other") }},
		{"activation fleet", 2, func(r *selectorRecord) { r.FleetSHA256 = enrollmentHex("other") }},
		{"activation successor", 2, func(r *selectorRecord) { r.SuccessorUID = "another-successor" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			anchor, enrollment, _, records := selectorTestFixture(t)
			next := records[tc.from+1]
			tc.change(&next)
			raw := marshalEnrollment(t, next)
			already, err := ValidateSelectorTransition(anchor, enrollment, marshalEnrollment(t, records[tc.from]), raw, sha256.Sum256(raw))
			if !errors.Is(err, errEnrollment) || already {
				t.Fatalf("repinned but altered transition accepted: %v %v", already, err)
			}
		})
	}
}

func TestSelectorTransitionRequiresBoundInputAndAcceptance(t *testing.T) {
	anchor, enrollment, _, records := selectorTestFixture(t)
	oldRaw, nextRaw := marshalEnrollment(t, records[0]), marshalEnrollment(t, records[1])
	for _, tc := range []struct {
		name                              string
		anchor, enrollment, current, next []byte
		accepted                          [32]byte
	}{
		{"no acceptance", anchor, enrollment, oldRaw, nextRaw, [32]byte{}},
		{"wrong acceptance", anchor, enrollment, oldRaw, nextRaw, sha256.Sum256(oldRaw)},
		{"no anchor", nil, enrollment, oldRaw, nextRaw, sha256.Sum256(nextRaw)},
		{"no enrollment", anchor, nil, oldRaw, nextRaw, sha256.Sum256(nextRaw)},
		{"no current initialization", anchor, enrollment, nil, nextRaw, sha256.Sum256(nextRaw)},
		{"no replacement", anchor, enrollment, oldRaw, nil, sha256.Sum256(nil)},
		{"broken current", anchor, enrollment, []byte("{}"), nextRaw, sha256.Sum256(nextRaw)},
		{"oversized current", anchor, enrollment, bytes.Repeat([]byte("x"), maxSelectorRecord+1), nextRaw, sha256.Sum256(nextRaw)},
		{"oversized replacement", anchor, enrollment, oldRaw, bytes.Repeat([]byte("x"), maxSelectorRecord+1), sha256.Sum256(bytes.Repeat([]byte("x"), maxSelectorRecord+1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			already, err := ValidateSelectorTransition(tc.anchor, tc.enrollment, tc.current, tc.next, tc.accepted)
			if !errors.Is(err, errEnrollment) || already {
				t.Fatalf("incomplete trust inputs accepted: %v %v", already, err)
			}
		})
	}
}

func TestSelectorRejectsOriginOverflowAndUnboundScope(t *testing.T) {
	_, _, origin, records := selectorTestFixture(t)
	for _, change := range []func(*designatedScope){
		func(s *designatedScope) { s.authoritySHA256 = [32]byte{} },
		func(s *designatedScope) { s.enrollmentSHA256 = [32]byte{} },
		func(s *designatedScope) { s.graph.birth = [32]byte{} },
	} {
		badOrigin := origin
		change(&badOrigin)
		if _, err := selectRetirementScope(marshalEnrollment(t, records[0]), badOrigin); !errors.Is(err, errEnrollment) {
			t.Fatalf("unbound original accepted: %v", err)
		}
	}
	origin.local.revision = math.MaxInt
	r := records[3]
	r.OriginRevision, r.SuccessorRevision = math.MaxInt, math.MinInt
	if _, err := decodeSelector(marshalEnrollment(t, r), origin); !errors.Is(err, errEnrollment) {
		t.Fatalf("overflowed successor accepted: %v", err)
	}
}

func TestOriginalSelectorEnrollmentRetainsGenesis(t *testing.T) {
	anchor, enrollment, origin, _ := selectorTestFixture(t)
	got, err := OriginalSelectorEnrollment(anchor, enrollment)
	want := StartupEnrollment{BootID: origin.graph.bootID, Birth: origin.graph.birth,
		ObjectSHA256: origin.graph.objectSHA256, ManifestSHA256: origin.graph.manifestSHA256,
		AuthoritySHA256: origin.authoritySHA256}
	if err != nil || got != want {
		t.Fatalf("original graph changed: %+v, %v", got, err)
	}
	got, err = OriginalSelectorEnrollment(anchor, append(bytes.Clone(enrollment), '\n'))
	if !errors.Is(err, errEnrollment) || got != (StartupEnrollment{}) {
		t.Fatalf("invalid anchor returned original graph: %+v, %v", got, err)
	}
}
