//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

type handoffPlan struct {
	Scope    enrollmentRecord `json:"scope"`
	Captures []handoffCapture `json:"captures"`
}

type handoffCapture struct {
	Node            string `json:"node"`
	ObjectSHA256    string `json:"objectSHA256"`
	CandidateSHA256 string `json:"candidateSHA256"`
}

// EnrollmentDraft is staging data only. Authorities are exact bytes for later
// independently managed host custody, never installed by this builder.
type EnrollmentDraft struct {
	Enrollment  []byte            `json:"enrollment"`
	Authorities map[string][]byte `json:"authorities"`
}

// BuildEnrollmentDraft requires the authority's separately accepted plan
// digest. In particular, the plan must already pin the exact captured stdout
// digest for each target; a receipt cannot approve its own bytes. Root custody
// and the provenance of the acceptance digest are external prerequisites.
func BuildEnrollmentDraft(expected [32]byte, planRaw []byte, captures [][]byte) (EnrollmentDraft, error) {
	if expected == ([32]byte{}) || len(planRaw) == 0 || len(planRaw) > maxEnrollmentRecord ||
		sha256.Sum256(planRaw) != expected {
		return EnrollmentDraft{}, fmt.Errorf("%w: unaccepted exact plan", errEnrollment)
	}
	var plan handoffPlan
	if !decodeEnrollmentJSON(planRaw, &plan, maxEnrollmentRecord) ||
		plan.Scope.Format != graphBoundScopeFormat || len(plan.Scope.Targets) == 0 ||
		len(plan.Scope.Targets) > maxFleetTargets || len(plan.Captures) != len(plan.Scope.Targets) ||
		len(captures) != len(plan.Scope.Targets) {
		return EnrollmentDraft{}, fmt.Errorf("%w: incomplete pinned inventory", errEnrollment)
	}
	matches := make(map[[32]byte][]byte, len(captures))
	for _, raw := range captures {
		if len(raw) < 2 || len(raw) > maxAuthorityRecord || raw[len(raw)-1] != '\n' {
			return EnrollmentDraft{}, fmt.Errorf("%w: malformed captured output", errEnrollment)
		}
		digest := sha256.Sum256(raw)
		if _, duplicate := matches[digest]; duplicate {
			return EnrollmentDraft{}, fmt.Errorf("%w: duplicate captured output", errEnrollment)
		}
		matches[digest] = raw[:len(raw)-1]
	}
	perNode := make(map[string]handoffCapture, len(plan.Captures))
	for _, capture := range plan.Captures {
		if _, duplicate := perNode[capture.Node]; duplicate {
			return EnrollmentDraft{}, fmt.Errorf("%w: duplicate capture pin", errEnrollment)
		}
		perNode[capture.Node] = capture
	}
	for i := range plan.Scope.Targets {
		target := &plan.Scope.Targets[i]
		pin, found := perNode[target.Node]
		if !found || target.Graph != (graphEnrollmentRecord{}) {
			return EnrollmentDraft{}, fmt.Errorf("%w: target must have one capture pin and no self-selected graph", errEnrollment)
		}
		delete(perNode, target.Node)
		digest, ok := parseEnrollmentDigest(pin.CandidateSHA256)
		if !ok {
			return EnrollmentDraft{}, fmt.Errorf("%w: invalid capture pin", errEnrollment)
		}
		raw, found := matches[digest]
		if !found {
			return EnrollmentDraft{}, fmt.Errorf("%w: accepted bootstrap readback missing", errEnrollment)
		}
		delete(matches, digest)
		graph, err := matchProvisionCapture(plan.Scope, *target, pin.ObjectSHA256, raw)
		if err != nil {
			return EnrollmentDraft{}, err
		}
		target.Graph = graph
	}
	doc, err := json.Marshal(plan.Scope)
	if err != nil {
		return EnrollmentDraft{}, err
	}
	digest := sha256.Sum256(doc)
	authorities := make(map[string][]byte, len(plan.Scope.Targets))
	for _, target := range plan.Scope.Targets {
		raw, err := json.Marshal(authorityRecord{Format: 1, EnrollmentSHA256: hex.EncodeToString(digest[:]), LocalNode: target.Node})
		if err != nil {
			return EnrollmentDraft{}, err
		}
		authorities[target.Node] = raw
	}
	// The consumer validates the entire fleet and retains the first exact
	// local selection. Every other anchor is built from that same fleet.
	if _, err := bindDesignatedScope(authorities[plan.Scope.Targets[0].Node], doc); err != nil {
		return EnrollmentDraft{}, err
	}
	return EnrollmentDraft{Enrollment: doc, Authorities: authorities}, nil
}

func matchProvisionCapture(scope enrollmentRecord, target enrollmentTarget, object string, raw []byte) (graphEnrollmentRecord, error) {
	reqRaw, err := json.Marshal(provisionRecord{
		Format: 1, Namespace: scope.Namespace, Release: scope.Release, ReleaseUID: scope.ReleaseUID,
		Revision: scope.Revision, Node: target.Node, NodeUID: target.UID, BootID: target.Boot, ObjectSHA256: object,
	})
	if err != nil {
		return graphEnrollmentRecord{}, err
	}
	req, err := parseProvisionRequest(reqRaw)
	if err != nil {
		return graphEnrollmentRecord{}, err
	}
	var proof ProvisionCandidate
	if !decodeEnrollmentJSON(raw, &proof, maxAuthorityRecord) || !proof.Candidate ||
		proof.Namespace != req.Namespace || proof.Release != req.Release || proof.ReleaseUID != req.ReleaseUID ||
		proof.Revision != req.Revision || proof.Node != req.Node || proof.NodeUID != req.NodeUID ||
		proof.BootID != req.BootID || proof.ObjectSHA256 != object ||
		proof.RequestSHA256 != hex.EncodeToString(req.RecordSHA256[:]) {
		return graphEnrollmentRecord{}, fmt.Errorf("%w: candidate not bound to accepted provision request", errEnrollment)
	}
	graph := graphEnrollmentRecord{Birth: proof.Birth, ObjectSHA256: proof.ObjectSHA256, ManifestSHA256: proof.ManifestSHA256}
	if _, ok := parseGraphEnrollment(target.Boot, graph); !ok {
		return graphEnrollmentRecord{}, fmt.Errorf("%w: incomplete candidate graph", errEnrollment)
	}
	return graph, nil
}
