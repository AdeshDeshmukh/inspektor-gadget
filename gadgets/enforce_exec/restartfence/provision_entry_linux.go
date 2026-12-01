//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"encoding/hex"
	"errors"
	"os"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

var errProvisionAuthority = errors.New("pristine provision authority missing, changed, or incomplete")

// ProvisionCandidate is creation readback, not a designation or enrollment.
// The operation never installs an authority file or writes Kubernetes state.
type ProvisionCandidate = fenceretire.ProvisionCandidate

// RunPristineProvision is a separately tagged offline qualification candidate.
// It takes no caller-selected root, object, authority, or alternate mode.
func RunPristineProvision(ctx context.Context) (ProvisionCandidate, error) {
	if ctx == nil {
		return ProvisionCandidate{}, errProvisionAuthority
	}
	if err := ctx.Err(); err != nil {
		return ProvisionCandidate{}, err
	}
	if os.Geteuid() != 0 {
		return ProvisionCandidate{}, errProvisionAuthority
	}
	return runProtectedProvision(ctx, fenceretire.ReadProvisionRequest,
		func(ctx context.Context, want enrolledProvisionTarget, confirm func() error) (enrolledGraphReceipt, error) {
			object, err := Object()
			if err != nil {
				return enrolledGraphReceipt{}, err
			}
			return provisionPristineEnrolledGraph(ctx, enrolledHelperRoot, object, want, confirm)
		})
}

func runProtectedProvision(ctx context.Context, read func() (fenceretire.ProvisionRequest, error), create func(context.Context, enrolledProvisionTarget, func() error) (enrolledGraphReceipt, error)) (ProvisionCandidate, error) {
	if ctx == nil || read == nil || create == nil {
		return ProvisionCandidate{}, errProvisionAuthority
	}
	if err := ctx.Err(); err != nil {
		return ProvisionCandidate{}, err
	}
	req, err := read()
	if err != nil {
		return ProvisionCandidate{}, err
	}
	if req.RecordSHA256 == ([32]byte{}) || req.Namespace == "" || req.Release == "" || req.ReleaseUID == "" ||
		req.Revision <= 0 || req.Node == "" || req.NodeUID == "" || req.BootID == "" || req.ObjectSHA256 == ([32]byte{}) {
		return ProvisionCandidate{}, errProvisionAuthority
	}
	if err := ctx.Err(); err != nil {
		return ProvisionCandidate{}, err
	}
	var confirmed bool
	want := enrolledProvisionTarget{bootID: req.BootID, objectSHA256: req.ObjectSHA256}
	got, err := create(ctx, want, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, err := read()
		if err != nil {
			return err
		}
		if next != req {
			return errProvisionAuthority
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		confirmed = true
		return nil
	})
	if err != nil {
		return ProvisionCandidate{}, err
	}
	if !confirmed || !got.complete() || got.bootID != req.BootID || got.objectSHA256 != req.ObjectSHA256 {
		return ProvisionCandidate{}, errProvisionAuthority
	}
	return ProvisionCandidate{
		Candidate: true, Node: req.Node, NodeUID: req.NodeUID, BootID: got.bootID,
		Namespace: req.Namespace, Release: req.Release, ReleaseUID: req.ReleaseUID, Revision: req.Revision,
		Birth: hex.EncodeToString(got.birth[:]), ObjectSHA256: hex.EncodeToString(got.objectSHA256[:]),
		ManifestSHA256: hex.EncodeToString(got.manifestSHA256[:]), RequestSHA256: hex.EncodeToString(req.RecordSHA256[:]),
	}, nil
}
