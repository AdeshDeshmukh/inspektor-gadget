//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"crypto/sha256"
	"encoding/json"
)

// SelectorStage comes from the separate acceptance of the actually observed
// adjacent revision and the exact paused fleet. It is not authorization.
type SelectorStage struct {
	SuccessorUID            string
	SuccessorRevision       int
	PlanSHA256, FleetSHA256 [32]byte
}

// PrepareOriginalSelector derives the expected origin bytes before the first
// enrolled agent. Namespace identity is independently observed by the caller.
// This does not open files, initialize a selector, or inspect a mount.
func PrepareOriginalSelector(anchor, enrollment []byte, namespaceUID string) ([]byte, error) {
	origin, e := bindDesignatedScope(anchor, enrollment)
	if e != nil {
		return nil, e
	}
	r := selectorRecord{
		Format: 1, Phase: selectorOriginActive,
		AuthoritySHA256: selectorDigest(origin.authoritySHA256), EnrollmentSHA256: selectorDigest(origin.enrollmentSHA256),
		NamespaceUID: namespaceUID, Namespace: origin.local.namespace, Release: origin.local.release,
		OriginReleaseUID: origin.local.releaseUID, OriginRevision: origin.local.revision,
		Node: origin.local.node, NodeUID: origin.local.nodeUID, BootID: origin.graph.bootID,
		Birth: selectorDigest(origin.graph.birth), ObjectSHA256: selectorDigest(origin.graph.objectSHA256), ManifestSHA256: selectorDigest(origin.graph.manifestSHA256),
	}
	wire, e := json.Marshal(r)
	if e != nil {
		return nil, e
	}
	if _, e = decodeSelector(wire, origin); e != nil {
		return nil, e
	}
	return wire, nil
}

func prepareNextSelector(anchor, enrollment, current []byte, expect, to string, amend func(*selectorRecord)) ([]byte, error) {
	origin, e := bindDesignatedScope(anchor, enrollment)
	if e != nil {
		return nil, e
	}
	r, e := decodeSelector(current, origin)
	if e != nil {
		return nil, e
	}
	if r.Phase != expect {
		return nil, errEnrollment
	}
	r.Phase = to
	r.PreviousSHA256 = selectorDigest(sha256.Sum256(current))
	amend(&r)
	wire, e := json.Marshal(r)
	if e != nil {
		return nil, e
	}
	// Reuse the real transition gate; a proposal must be a forward change.
	already, e := ValidateSelectorTransition(anchor, enrollment, current, wire, sha256.Sum256(wire))
	if e != nil {
		return nil, e
	}
	if already {
		return nil, errEnrollment
	}
	return wire, nil
}

// PreparePausedSelector binds the initial exact origin to a separately
// accepted close/drain observation and unique operation. It proves neither.
func PreparePausedSelector(anchor, enrollment, current []byte, operation, closure [32]byte) ([]byte, error) {
	return prepareNextSelector(anchor, enrollment, current, selectorOriginActive, selectorPaused, func(r *selectorRecord) {
		r.OperationSHA256, r.ClosureSHA256 = selectorDigest(operation), selectorDigest(closure)
	})
}

// PrepareStagedSelector carries forward the exact pause and adds only the
// independently accepted actual successor and all-paused plan.
func PrepareStagedSelector(anchor, enrollment, current []byte, s SelectorStage) ([]byte, error) {
	return prepareNextSelector(anchor, enrollment, current, selectorPaused, selectorStaged, func(r *selectorRecord) {
		r.SuccessorUID, r.SuccessorRevision = s.SuccessorUID, s.SuccessorRevision
		r.PlanSHA256, r.FleetSHA256 = selectorDigest(s.PlanSHA256), selectorDigest(s.FleetSHA256)
	})
}

// PrepareActiveSelector requires a separate activation commitment; it
// never changes any earlier accepted identity, plan or custody.
func PrepareActiveSelector(anchor, enrollment, current []byte, activation [32]byte) ([]byte, error) {
	return prepareNextSelector(anchor, enrollment, current, selectorStaged, selectorSuccessorActive, func(r *selectorRecord) {
		r.ActivationSHA256 = selectorDigest(activation)
	})
}
