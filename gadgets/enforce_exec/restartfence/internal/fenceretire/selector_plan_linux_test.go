//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

package fenceretire

import (
	"bytes"
	"testing"
)

func TestCanonicalPublicationProposalsExactlyMatchReviewedWire(t *testing.T) {
	anchor, enrollment, _, expected := selectorTestFixture(t)
	at := func(n int) []byte { return marshalEnrollment(t, expected[n]) }
	origin, e := PrepareOriginalSelector(anchor, enrollment, expected[0].NamespaceUID)
	if e != nil || !bytes.Equal(origin, at(0)) {
		t.Fatalf("original: %v", e)
	}
	op, _ := parseEnrollmentDigest(expected[1].OperationSHA256)
	drained, _ := parseEnrollmentDigest(expected[1].ClosureSHA256)
	paused, e := PreparePausedSelector(anchor, enrollment, origin, op, drained)
	if e != nil || !bytes.Equal(paused, at(1)) {
		t.Fatalf("pause: %v", e)
	}
	plan, _ := parseEnrollmentDigest(expected[2].PlanSHA256)
	fleet, _ := parseEnrollmentDigest(expected[2].FleetSHA256)
	staged, e := PrepareStagedSelector(anchor, enrollment, paused, SelectorStage{expected[2].SuccessorUID, expected[2].SuccessorRevision, plan, fleet})
	if e != nil || !bytes.Equal(staged, at(2)) {
		t.Fatalf("stage: %v", e)
	}
	committed, _ := parseEnrollmentDigest(expected[3].ActivationSHA256)
	active, e := PrepareActiveSelector(anchor, enrollment, staged, committed)
	if e != nil || !bytes.Equal(active, at(3)) {
		t.Fatalf("activation: %v", e)
	}
	if w, e := PrepareActiveSelector(anchor, enrollment, paused, committed); e == nil || w != nil {
		t.Fatal("skipped stage")
	}
	if w, e := PreparePausedSelector(anchor, enrollment, active, op, drained); e == nil || w != nil {
		t.Fatal("allowed second succession")
	}
	if w, e := PrepareActiveSelector(anchor, enrollment, staged, plan); e == nil || w != nil {
		t.Fatal("plan reused as activation")
	}
	if w, e := PrepareStagedSelector(anchor, enrollment, paused, SelectorStage{"different", 70, plan, fleet}); e == nil || w != nil {
		t.Fatal("wrong revision")
	}
	if w, e := PreparePausedSelector(anchor, enrollment, origin, op, [32]byte{}); e == nil || w != nil {
		t.Fatal("missing closure")
	}
}
