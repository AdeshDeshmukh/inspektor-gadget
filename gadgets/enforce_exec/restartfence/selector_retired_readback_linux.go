//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
	"golang.org/x/sys/unix"
)

// TerminalRetirementEvidence reports only measured sticky state and exact
// original graph/file identities. It does not attribute the write to a Job,
// attest probe verdicts, or assert withdrawal of old product enforcement.
type TerminalRetirementEvidence struct {
	Retired                                           bool
	State                                             uint64
	BootID                                            string
	Birth, ObjectSHA256, ManifestSHA256               [32]byte
	AuthoritySHA256, EnrollmentSHA256, SelectorSHA256 [32]byte
}

// ReadDesignatedRetirement has no write, repair, initialization, missing-pin
// success, or legacy fallback. Call outside any already-held graph lock.
// Inputs are retained original authority/enrollment and the exact independently
// accepted canonical SUCCESSOR_ACTIVE bytes, not identities learned from reads.
func ReadDesignatedRetirement(ctx context.Context, originalAuthority, originalEnrollment, expectedActive []byte, expectedDigest [32]byte) (out TerminalRetirementEvidence, err error) {
	if ctx == nil {
		return out, errRetirementConfirmation
	}
	ctx, cancel := context.WithTimeout(ctx, enrolledRetirementTimeout)
	defer cancel()
	authority, enrollment, active := bytes.Clone(originalAuthority), bytes.Clone(originalEnrollment), bytes.Clone(expectedActive)
	if err = validateTerminalSelector(authority, enrollment, active, expectedDigest); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	object, err := Object()
	if err != nil {
		return out, err
	}
	p, parent, err := lockExistingEnrolledGraph(enrolledHelperRoot, object, true)
	if err != nil {
		return out, err
	}
	defer func() {
		err = errors.Join(err, p.Close(), unlockPinRoot(parent))
		if err != nil {
			out = TerminalRetirementEvidence{}
		}
	}()
	d, err := openSelectorHostDirectory()
	if err != nil {
		return out, err
	}
	defer func() {
		err = errors.Join(err, unix.Close(d.fd))
		if err != nil {
			out = TerminalRetirementEvidence{}
		}
	}()
	return readTerminalUnderLock(ctx, d, p.receipt, authority, enrollment, active, expectedDigest, func() error { return checkPublishedFence(parent, p) }, func() (uint64, error) { return readState(p) })
}

func validateTerminalSelector(authority, enrollment, active []byte, expected [32]byte) error {
	if expected == ([32]byte{}) || sha256.Sum256(active) != expected {
		return errRetirementConfirmation
	}
	// The sealed validator remains the sole semantic/schema authority.
	if _, err := fenceretire.ValidateSelectorTransition(authority, enrollment, active, active, expected); err != nil {
		return err
	}
	var record retiredSelectorRecord
	if json.Unmarshal(active, &record) != nil || record.Phase != "SUCCESSOR_ACTIVE" {
		return errRetirementConfirmation
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, active) {
		return errors.Join(err, errRetirementConfirmation)
	}
	return nil
}

// Filesystem and graph read seams are private, solely for rootless tests.
// Production callers enter only through the actual existing graph-parent lock.
func readTerminalUnderLock(ctx context.Context, d *selectorHostDirectory, measured enrolledGraphReceipt, authority, enrollment, active []byte, expected [32]byte, recheck func() error, state func() (uint64, error)) (TerminalRetirementEvidence, error) {
	zero := TerminalRetirementEvidence{}
	if ctx == nil || d == nil || recheck == nil || state == nil {
		return zero, errRetirementConfirmation
	}
	if err := validateTerminalSelector(authority, enrollment, active, expected); err != nil {
		return zero, err
	}
	bound, err := fenceretire.OriginalSelectorEnrollment(authority, enrollment)
	if err != nil {
		return zero, err
	}
	want := enrolledGraphReceipt{birth: graphGeneration(bound.Birth), bootID: bound.BootID, objectSHA256: bound.ObjectSHA256, manifestSHA256: bound.ManifestSHA256}
	if err = requireEnrolledReceipt(want, measured); err != nil {
		return zero, err
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := recheck(); err != nil {
			return err
		}
		a, err := d.read("authority.json", 4096)
		if err != nil || !bytes.Equal(a, authority) {
			return errors.Join(err, errRetirementConfirmation)
		}
		s, err := d.read("retirement-selector.json", 8192)
		if err != nil || !bytes.Equal(s, active) {
			return errors.Join(err, errRetirementConfirmation)
		}
		a, err = d.read("authority.json", 4096)
		if err != nil || !bytes.Equal(a, authority) {
			return errors.Join(err, errRetirementConfirmation)
		}
		return nil
	}
	if err = check(); err != nil {
		return zero, err
	}
	first, err := state()
	if err != nil || first != retired {
		return zero, errors.Join(err, errRetirementConfirmation)
	}
	if err = check(); err != nil {
		return zero, err
	}
	last, err := state()
	if err != nil || last != retired || last != first {
		return zero, errors.Join(err, errRetirementConfirmation)
	}
	// Recheck files/path after the final kernel read as well. Cooperative graph
	// mutation is excluded throughout; sticky state is never changed by this API.
	if err = check(); err != nil {
		return zero, err
	}
	if err = errors.Join(recheck(), ctx.Err()); err != nil {
		return zero, err
	}
	return TerminalRetirementEvidence{Retired: true, State: last, BootID: measured.bootID, Birth: [32]byte(measured.birth), ObjectSHA256: measured.objectSHA256, ManifestSHA256: measured.manifestSHA256, AuthoritySHA256: sha256.Sum256(authority), EnrollmentSHA256: sha256.Sum256(enrollment), SelectorSHA256: expected}, nil
}

// Canonical encoding mirror only: fenceretire.ValidateSelectorTransition above
// owns validation. This preserves its existing record field order without
// exporting or editing the sealed private selector schema.
type retiredSelectorRecord struct {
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
