//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func handoffTestFixture(t *testing.T) (handoffPlan, [][]byte) {
	t.Helper()
	scope := exactEnrollmentRecord()
	plan := handoffPlan{Scope: scope}
	captures := make([][]byte, len(scope.Targets))
	for i, target := range scope.Targets {
		request := provisionRecord{
			Format: 1, Namespace: scope.Namespace, Release: scope.Release, ReleaseUID: scope.ReleaseUID,
			Revision: scope.Revision, Node: target.Node, NodeUID: target.UID, BootID: target.Boot,
			ObjectSHA256: target.Graph.ObjectSHA256,
		}
		requestHash := sha256.Sum256(marshalEnrollment(t, request))
		candidate := ProvisionCandidate{
			Candidate: true, Node: target.Node, NodeUID: target.UID, BootID: target.Boot,
			Namespace: scope.Namespace, Release: scope.Release, ReleaseUID: scope.ReleaseUID, Revision: scope.Revision,
			Birth: target.Graph.Birth, ObjectSHA256: target.Graph.ObjectSHA256, ManifestSHA256: target.Graph.ManifestSHA256,
			RequestSHA256: hex.EncodeToString(requestHash[:]),
		}
		captures[i] = append(marshalEnrollment(t, candidate), '\n')
		captureHash := sha256.Sum256(captures[i])
		plan.Captures = append(plan.Captures, handoffCapture{
			Node: target.Node, ObjectSHA256: candidate.ObjectSHA256, CandidateSHA256: hex.EncodeToString(captureHash[:]),
		})
		plan.Scope.Targets[i].Graph = graphEnrollmentRecord{}
	}
	return plan, captures
}

func handoffRepinCapture(plan *handoffPlan, index int, raw []byte) {
	digest := sha256.Sum256(raw)
	plan.Captures[index].CandidateSHA256 = hex.EncodeToString(digest[:])
}

func handoffRequireRefusal(t *testing.T, plan handoffPlan, captures [][]byte) {
	t.Helper()
	raw := marshalEnrollment(t, plan)
	got, err := BuildEnrollmentDraft(sha256.Sum256(raw), raw, captures)
	if err == nil || !reflect.DeepEqual(got, EnrollmentDraft{}) {
		t.Fatalf("invalid handoff returned a usable partial draft: %+v, %v", got, err)
	}
}

func TestEnrollmentHandoffBuildsOneExactFleetAndPerNodeAnchors(t *testing.T) {
	plan, captures := handoffTestFixture(t)
	raw := marshalEnrollment(t, plan)
	before := bytes.Clone(raw)
	captureBefore := [][]byte{bytes.Clone(captures[0]), bytes.Clone(captures[1])}
	// Files may arrive in either order; independently pinned identity, not
	// slice position, selects the target's original receipt.
	got, err := BuildEnrollmentDraft(sha256.Sum256(raw), raw, [][]byte{captures[1], captures[0]})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Authorities) != len(plan.Scope.Targets) || len(got.Enrollment) == 0 {
		t.Fatalf("incomplete output: %+v", got)
	}
	expected := exactEnrollmentRecord()
	if !bytes.Equal(got.Enrollment, marshalEnrollment(t, expected)) {
		t.Fatalf("draft changed frozen release or workload fields: %s", got.Enrollment)
	}
	for i, target := range expected.Targets {
		anchor, found := got.Authorities[target.Node]
		if !found {
			t.Fatalf("missing independent node anchor for %s", target.Node)
		}
		bound, err := bindDesignatedScope(anchor, got.Enrollment)
		if err != nil {
			t.Fatalf("generated anchor does not bind actual runtime decoder: %v", err)
		}
		if bound.local.node != target.Node || bound.local.nodeUID != target.UID || bound.graph.bootID != target.Boot ||
			hex.EncodeToString(bound.graph.birth[:]) != target.Graph.Birth ||
			hex.EncodeToString(bound.graph.objectSHA256[:]) != target.Graph.ObjectSHA256 ||
			hex.EncodeToString(bound.graph.manifestSHA256[:]) != target.Graph.ManifestSHA256 ||
			hex.EncodeToString(bound.admitted.job[:]) != target.AdmittedJob ||
			hex.EncodeToString(bound.admitted.pod[:]) != target.AdmittedPod || len(bound.fleet.targets) != len(expected.Targets) {
			t.Fatalf("node %d has mixed scope or receipt: %+v", i, bound)
		}
		if !bytes.Equal(anchor, marshalEnrollment(t, anchorFor(target.Node, got.Enrollment))) {
			t.Fatalf("anchor is not exact canonical local selection for %s", target.Node)
		}
	}
	if !bytes.Equal(raw, before) || !reflect.DeepEqual(captures, captureBefore) {
		t.Fatal("builder mutated externally pinned inputs")
	}
}

func TestEnrollmentHandoffRejectsMissingExtraOrDuplicateFleetInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*handoffPlan, *[][]byte)
	}{
		{"missing capture", func(_ *handoffPlan, c *[][]byte) { *c = (*c)[:1] }},
		{"extra capture", func(_ *handoffPlan, c *[][]byte) { *c = append(*c, bytes.Clone((*c)[0])) }},
		{"duplicate capture", func(_ *handoffPlan, c *[][]byte) { (*c)[1] = bytes.Clone((*c)[0]) }},
		{"empty capture", func(_ *handoffPlan, c *[][]byte) { (*c)[1] = nil }},
		{"missing capture pin", func(p *handoffPlan, _ *[][]byte) { p.Captures = p.Captures[:1] }},
		{"extra capture pin", func(p *handoffPlan, _ *[][]byte) { p.Captures = append(p.Captures, p.Captures[0]) }},
		{"duplicate pinned node", func(p *handoffPlan, _ *[][]byte) { p.Captures[1].Node = p.Captures[0].Node }},
		{"foreign pinned node", func(p *handoffPlan, _ *[][]byte) { p.Captures[1].Node = "node-foreign" }},
		{"missing pinned ELF", func(p *handoffPlan, _ *[][]byte) { p.Captures[1].ObjectSHA256 = "" }},
		{"changed pinned ELF", func(p *handoffPlan, _ *[][]byte) { p.Captures[1].ObjectSHA256 = enrollmentHex("other ELF") }},
		{"missing pinned capture hash", func(p *handoffPlan, _ *[][]byte) { p.Captures[1].CandidateSHA256 = "" }},
		{"zero pinned capture hash", func(p *handoffPlan, _ *[][]byte) { p.Captures[1].CandidateSHA256 = strings.Repeat("0", 64) }},
		{"already enrolled graph", func(p *handoffPlan, _ *[][]byte) { p.Scope.Targets[0].Graph = exactEnrollmentRecord().Targets[0].Graph }},
		{"repeated target node", func(p *handoffPlan, _ *[][]byte) { p.Scope.Targets[1].Node = p.Scope.Targets[0].Node }},
		{"repeated target UID", func(p *handoffPlan, _ *[][]byte) { p.Scope.Targets[1].UID = p.Scope.Targets[0].UID }},
		{"invalid workload enrollment", func(p *handoffPlan, _ *[][]byte) { p.Scope.Targets[1].AdmittedJob = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, captures := handoffTestFixture(t)
			tc.change(&plan, &captures)
			handoffRequireRefusal(t, plan, captures)
		})
	}
}

func TestEnrollmentHandoffRejectsPinnedButSemanticallyWrongCandidate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ProvisionCandidate)
	}{
		{"not a successful candidate", func(c *ProvisionCandidate) { c.Candidate = false }},
		{"foreign node", func(c *ProvisionCandidate) { c.Node = "node-foreign" }},
		{"different Node UID", func(c *ProvisionCandidate) { c.NodeUID = "replacement-uid" }},
		{"different boot", func(c *ProvisionCandidate) { c.BootID = "a03609d8-c786-407b-bcdf-6c00cb064325" }},
		{"different namespace", func(c *ProvisionCandidate) { c.Namespace = "another" }},
		{"different release", func(c *ProvisionCandidate) { c.Release = "another" }},
		{"recreated release", func(c *ProvisionCandidate) { c.ReleaseUID = "replacement-release" }},
		{"different revision", func(c *ProvisionCandidate) { c.Revision++ }},
		{"missing original birth", func(c *ProvisionCandidate) { c.Birth = "" }},
		{"zero original birth", func(c *ProvisionCandidate) { c.Birth = strings.Repeat("0", 64) }},
		{"uppercase birth", func(c *ProvisionCandidate) { c.Birth = strings.Repeat("A", 64) }},
		{"changed object", func(c *ProvisionCandidate) { c.ObjectSHA256 = enrollmentHex("replacement ELF") }},
		{"missing manifest", func(c *ProvisionCandidate) { c.ManifestSHA256 = "" }},
		{"zero manifest", func(c *ProvisionCandidate) { c.ManifestSHA256 = strings.Repeat("0", 64) }},
		{"missing bootstrap request hash", func(c *ProvisionCandidate) { c.RequestSHA256 = "" }},
		{"foreign bootstrap request", func(c *ProvisionCandidate) { c.RequestSHA256 = enrollmentHex("other request") }},
		{"duplicate original birth", func(c *ProvisionCandidate) { c.Birth = exactEnrollmentRecord().Targets[0].Graph.Birth }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, captures := handoffTestFixture(t)
			var c ProvisionCandidate
			if err := json.Unmarshal(captures[1], &c); err != nil {
				t.Fatal(err)
			}
			tc.change(&c)
			captures[1] = append(marshalEnrollment(t, c), '\n')
			// Even independently accepted bytes cannot bypass shape,
			// identity, original request or global graph-uniqueness checks.
			handoffRepinCapture(&plan, 1, captures[1])
			handoffRequireRefusal(t, plan, captures)
		})
	}
}

func TestEnrollmentHandoffRejectsSubstitutionAndAmbiguousWireBytes(t *testing.T) {
	t.Run("changed pinned plan", func(t *testing.T) {
		plan, captures := handoffTestFixture(t)
		raw := marshalEnrollment(t, plan)
		pin := sha256.Sum256(raw)
		plan.Scope.Revision++
		got, err := BuildEnrollmentDraft(pin, marshalEnrollment(t, plan), captures)
		if err == nil || !reflect.DeepEqual(got, EnrollmentDraft{}) {
			t.Fatalf("substituted plan yielded %+v, %v", got, err)
		}
	})
	t.Run("missing external plan pin", func(t *testing.T) {
		plan, captures := handoffTestFixture(t)
		got, err := BuildEnrollmentDraft([32]byte{}, marshalEnrollment(t, plan), captures)
		if err == nil || !reflect.DeepEqual(got, EnrollmentDraft{}) {
			t.Fatalf("unpinned plan yielded %+v, %v", got, err)
		}
	})
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"changed bytes under old capture hash", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"candidate":true`), []byte(`"candidate":false`), 1)
		}},
		{"trailing second record", func(raw []byte) []byte { return append(raw, []byte("{}\n")...) }},
		{"duplicate JSON key", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"candidate":true`), []byte(`"candidate":false,"candidate":true`), 1)
		}},
		{"unknown JSON key", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"candidate":true`), []byte(`"unknown":true,"candidate":true`), 1)
		}},
		{"extra newline", func(raw []byte) []byte { return append(raw, '\n') }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, captures := handoffTestFixture(t)
			before := bytes.Clone(captures[1])
			captures[1] = tc.change(captures[1])
			if bytes.Equal(before, captures[1]) {
				t.Fatal("fixture mutation was inert")
			}
			if tc.name != "changed bytes under old capture hash" {
				handoffRepinCapture(&plan, 1, captures[1])
			}
			handoffRequireRefusal(t, plan, captures)
		})
	}
}

func TestEnrollmentHandoffRejectsMalformedPinnedPlan(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"absent", func([]byte) []byte { return nil }},
		{"over size limit", func([]byte) []byte { return bytes.Repeat([]byte{' '}, maxEnrollmentRecord+1) }},
		{"trailing data", func(raw []byte) []byte { return append(raw, []byte("{}")...) }},
		{"trailing newline", func(raw []byte) []byte { return append(raw, '\n') }},
		{"unknown field", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`{"scope":`), []byte(`{"unknown":true,"scope":`), 1)
		}},
		{"duplicate schema key", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"format":2`), []byte(`"format":1,"format":2`), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, captures := handoffTestFixture(t)
			raw := tc.change(marshalEnrollment(t, plan))
			got, err := BuildEnrollmentDraft(sha256.Sum256(raw), raw, captures)
			if err == nil || !reflect.DeepEqual(got, EnrollmentDraft{}) {
				t.Fatalf("malformed but pinned plan produced partial draft: %+v, %v", got, err)
			}
		})
	}
}

func TestEnrollmentHandoffRejectsNonCLIAndOversizedCapture(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"missing CLI newline", func(raw []byte) []byte { return bytes.TrimSuffix(raw, []byte{'\n'}) }},
		{"empty JSON", func([]byte) []byte { return []byte{'\n'} }},
		{"over size limit", func([]byte) []byte { return append(bytes.Repeat([]byte{' '}, maxAuthorityRecord), '\n') }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, captures := handoffTestFixture(t)
			captures[1] = tc.change(captures[1])
			handoffRepinCapture(&plan, 1, captures[1])
			handoffRequireRefusal(t, plan, captures)
		})
	}
}
