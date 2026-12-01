//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

const (
	maxSelectorRecord       = 8192
	selectorOriginActive    = "ORIGIN_ACTIVE"
	selectorPaused          = "PAUSED"
	selectorStaged          = "STAGED"
	selectorSuccessorActive = "SUCCESSOR_ACTIVE"
)

// selectorRecord is independently protected custody, not a projected input.
// Evidence digests bind externally accepted proofs; their presence does not
// establish a live launch barrier, authentic approver, or durable publication.
// NamespaceUID is custody-bound: original enrollment does not contain it.
type selectorRecord struct {
	Format            int    `json:"format"`
	Phase             string `json:"phase"`
	AuthoritySHA256   string `json:"authoritySHA256"`
	EnrollmentSHA256  string `json:"enrollmentSHA256"`
	NamespaceUID      string `json:"namespaceUID"`
	Namespace         string `json:"namespace"`
	Release           string `json:"release"`
	OriginReleaseUID  string `json:"originReleaseUID"`
	OriginRevision    int    `json:"originRevision"`
	Node              string `json:"node"`
	NodeUID           string `json:"nodeUID"`
	BootID            string `json:"bootID"`
	Birth             string `json:"birth"`
	ObjectSHA256      string `json:"objectSHA256"`
	ManifestSHA256    string `json:"manifestSHA256"`
	PreviousSHA256    string `json:"previousSHA256"`
	OperationSHA256   string `json:"operationSHA256"`
	ClosureSHA256     string `json:"closureSHA256"`
	PlanSHA256        string `json:"planSHA256"`
	FleetSHA256       string `json:"fleetSHA256"`
	SuccessorUID      string `json:"successorUID"`
	SuccessorRevision int    `json:"successorRevision"`
	ActivationSHA256  string `json:"activationSHA256"`
}

func selectorDigest(sum [32]byte) string { return hex.EncodeToString(sum[:]) }

func validSelectorDigest(value string) bool {
	_, ok := parseEnrollmentDigest(value)
	return ok
}

func decodeSelector(raw []byte, origin designatedScope) (selectorRecord, error) {
	var rec selectorRecord
	if !decodeEnrollmentJSON(raw, &rec, maxSelectorRecord) || rec.Format != 1 ||
		origin.authoritySHA256 == ([32]byte{}) || origin.enrollmentSHA256 == ([32]byte{}) ||
		rec.AuthoritySHA256 != selectorDigest(origin.authoritySHA256) ||
		rec.EnrollmentSHA256 != selectorDigest(origin.enrollmentSHA256) ||
		!exactOpaqueUID(rec.NamespaceUID) || rec.Namespace != origin.local.namespace ||
		rec.Release != origin.local.release || rec.OriginReleaseUID != origin.local.releaseUID ||
		rec.OriginRevision <= 0 || rec.OriginRevision != origin.local.revision ||
		rec.Node != origin.local.node || rec.NodeUID != origin.local.nodeUID ||
		rec.BootID != origin.graph.bootID || rec.Birth != selectorDigest(origin.graph.birth) ||
		rec.ObjectSHA256 != selectorDigest(origin.graph.objectSHA256) ||
		rec.ManifestSHA256 != selectorDigest(origin.graph.manifestSHA256) {
		return selectorRecord{}, fmt.Errorf("%w: selector origin mismatch", errEnrollment)
	}
	// The original binder guarantees graph fields, but retain this check so a
	// direct internal caller cannot supply a matching incomplete graph.
	if _, ok := parseGraphEnrollment(rec.BootID, graphEnrollmentRecord{
		Birth: rec.Birth, ObjectSHA256: rec.ObjectSHA256, ManifestSHA256: rec.ManifestSHA256,
	}); !ok {
		return selectorRecord{}, fmt.Errorf("%w: incomplete selector graph", errEnrollment)
	}
	if rec.Phase == selectorOriginActive {
		if rec.PreviousSHA256 != "" || rec.OperationSHA256 != "" || rec.ClosureSHA256 != "" ||
			rec.PlanSHA256 != "" || rec.FleetSHA256 != "" || rec.SuccessorUID != "" ||
			rec.SuccessorRevision != 0 || rec.ActivationSHA256 != "" {
			return selectorRecord{}, fmt.Errorf("%w: origin selector carries transition", errEnrollment)
		}
		return rec, nil
	}
	if !validSelectorDigest(rec.PreviousSHA256) || !validSelectorDigest(rec.OperationSHA256) ||
		!validSelectorDigest(rec.ClosureSHA256) {
		return selectorRecord{}, fmt.Errorf("%w: selector lacks transition custody", errEnrollment)
	}
	switch rec.Phase {
	case selectorPaused:
		if rec.PlanSHA256 != "" || rec.FleetSHA256 != "" || rec.SuccessorUID != "" ||
			rec.SuccessorRevision != 0 || rec.ActivationSHA256 != "" {
			return selectorRecord{}, fmt.Errorf("%w: paused selector carries successor", errEnrollment)
		}
	case selectorStaged, selectorSuccessorActive:
		// Subtract only after ordering to reject overflow at MaxInt.
		if rec.SuccessorRevision <= rec.OriginRevision || rec.SuccessorRevision-rec.OriginRevision != 1 ||
			!exactOpaqueUID(rec.SuccessorUID) || rec.SuccessorUID == rec.OriginReleaseUID ||
			!validSelectorDigest(rec.PlanSHA256) || !validSelectorDigest(rec.FleetSHA256) {
			return selectorRecord{}, fmt.Errorf("%w: selector lacks exact successor", errEnrollment)
		}
		if rec.Phase == selectorStaged {
			if rec.ActivationSHA256 != "" {
				return selectorRecord{}, fmt.Errorf("%w: staged selector already activated", errEnrollment)
			}
		} else if !validSelectorDigest(rec.ActivationSHA256) || rec.ActivationSHA256 == rec.PlanSHA256 ||
			rec.ActivationSHA256 == rec.FleetSHA256 || rec.ActivationSHA256 == rec.ClosureSHA256 ||
			rec.ActivationSHA256 == rec.OperationSHA256 || rec.ActivationSHA256 == rec.PreviousSHA256 {
			return selectorRecord{}, fmt.Errorf("%w: selector lacks separate activation", errEnrollment)
		}
	default:
		return selectorRecord{}, fmt.Errorf("%w: unknown selector phase", errEnrollment)
	}
	return rec, nil
}

// selectRetirementScope never changes the original startup authority or graph.
// The enclosing retirement path must hold its original graph lock and bracket
// these protected bytes through confirmation. Missing/paused/staged is refusal.
func selectRetirementScope(raw []byte, origin designatedScope) (designatedScope, error) {
	rec, err := decodeSelector(raw, origin)
	if err != nil {
		return designatedScope{}, err
	}
	switch rec.Phase {
	case selectorOriginActive:
		return origin, nil
	case selectorSuccessorActive:
		selected := origin
		selected.local.releaseUID, selected.local.revision = rec.SuccessorUID, rec.SuccessorRevision
		return selected, nil
	default:
		return designatedScope{}, fmt.Errorf("%w: retirement selector is not active", errEnrollment)
	}
}

// OriginalSelectorEnrollment projects only the original protected binding for
// an under-lock comparison against the retained graph. It does not inspect
// live files, select a successor, attest custody, or authorize a write.
func OriginalSelectorEnrollment(anchor, enrollment []byte) (StartupEnrollment, error) {
	origin, err := bindDesignatedScope(anchor, enrollment)
	if err != nil {
		return StartupEnrollment{}, err
	}
	return StartupEnrollment{BootID: origin.graph.bootID, Birth: origin.graph.birth,
		ObjectSHA256: origin.graph.objectSHA256, ManifestSHA256: origin.graph.manifestSHA256,
		AuthoritySHA256: origin.authoritySHA256}, nil
}

// ValidateSelectorTransition is pure validation for a separately authorized
// custodian. The caller must establish acceptance provenance, closed/drained
// launch and write gates, exact live graph custody, and perform the read/CAS/
// durable write/readback under the SAME graph-parent lock as retirement.
// A supplied digest is not proof of those prerequisites. This creates no
// initial state, writes no file, and gives the helper no publisher capability.
func ValidateSelectorTransition(anchor, enrollment, current, next []byte, accepted [32]byte) (already bool, err error) {
	if len(current) == 0 || len(current) > maxSelectorRecord || len(next) == 0 || len(next) > maxSelectorRecord ||
		accepted == ([32]byte{}) || sha256.Sum256(next) != accepted {
		return false, fmt.Errorf("%w: selector replacement not independently accepted", errEnrollment)
	}
	origin, err := bindDesignatedScope(anchor, enrollment)
	if err != nil {
		return false, err
	}
	prior, err := decodeSelector(current, origin)
	if err != nil {
		return false, err
	}
	want, err := decodeSelector(next, origin)
	if err != nil {
		return false, err
	}
	if want.Phase == selectorOriginActive || want.NamespaceUID != prior.NamespaceUID {
		return false, fmt.Errorf("%w: selector cannot initialize or change namespace", errEnrollment)
	}
	if bytes.Equal(current, next) {
		return true, nil
	}
	if want.PreviousSHA256 != selectorDigest(sha256.Sum256(current)) {
		return false, fmt.Errorf("%w: selector compare-and-swap predecessor mismatch", errEnrollment)
	}
	switch prior.Phase {
	case selectorOriginActive:
		if want.Phase != selectorPaused {
			return false, fmt.Errorf("%w: selector must pause first", errEnrollment)
		}
	case selectorPaused:
		if want.Phase != selectorStaged || want.OperationSHA256 != prior.OperationSHA256 ||
			want.ClosureSHA256 != prior.ClosureSHA256 {
			return false, fmt.Errorf("%w: selector staging changed operation", errEnrollment)
		}
	case selectorStaged:
		if want.Phase != selectorSuccessorActive || want.OperationSHA256 != prior.OperationSHA256 ||
			want.ClosureSHA256 != prior.ClosureSHA256 || want.PlanSHA256 != prior.PlanSHA256 ||
			want.FleetSHA256 != prior.FleetSHA256 || want.SuccessorUID != prior.SuccessorUID ||
			want.SuccessorRevision != prior.SuccessorRevision {
			return false, fmt.Errorf("%w: selector activation changed staged plan", errEnrollment)
		}
	default:
		return false, fmt.Errorf("%w: selector succession already consumed", errEnrollment)
	}
	return false, nil
}
