//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"encoding/hex"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

const enrolledHelperRoot = EnrolledGraphRoot

// OpenDesignated opens only the existing enrolled graph at EnrolledGraphRoot.
// It never creates pins, registers an owner, or consults the uninstall API.
// The enrollment is this boot's node-local record (written by the node-local
// provisioner, ProvisionNodeLocal) or, when the node has none, the fleet-wide
// qualification enrollment; a node with both is refused.
//
// Errors never mean "unfenced is safe" by themselves. A caller may run its
// product engine without the fence only on these classified errors:
// ErrGraphAbsent (no enrolled graph and no other fence-* entry),
// ErrUnsupportedNode (no object for the architecture, or a cgroup v1 host),
// and ErrRetired (a retired tombstone, which denies nothing). Any other error
// leaves a graph present but not adoptable, which may keep Strict pods fenced:
// the caller must not report the node as protected or treat it as unfenced,
// and must not remove or replace the graph. There is no legacy fallback.
func OpenDesignated(ctx context.Context) (*Fence, error) {
	object, err := Object()
	if err != nil {
		return nil, err
	}
	return openEnrolledStartup(ctx, enrolledHelperRoot, object, func(ctx context.Context) (startupEnrollment, error) {
		got, err := fenceretire.ReadDesignatedEnrollment(ctx)
		if err != nil {
			return startupEnrollment{}, err
		}
		return startupEnrollment{
			graph: enrolledGraphReceipt{birth: graphGeneration(got.Birth), bootID: got.BootID,
				objectSHA256: got.ObjectSHA256, manifestSHA256: got.ManifestSHA256},
			authoritySHA256: got.AuthoritySHA256,
		}, nil
	})
}

// RetirementEvidence identifies the target whose sticky retirement was
// written and read back. It is never returned for a partial or unknown result.
type RetirementEvidence struct {
	Retired        bool   `json:"retired"`
	Node           string `json:"node"`
	NodeUID        string `json:"nodeUID"`
	BootID         string `json:"bootID"`
	Namespace      string `json:"namespace"`
	Release        string `json:"release"`
	ReleaseUID     string `json:"releaseUID"`
	Revision       int    `json:"revision"`
	JobUID         string `json:"jobUID"`
	PodUID         string `json:"podUID"`
	Birth          string `json:"birth"`
	ObjectSHA256   string `json:"objectSHA256"`
	ManifestSHA256 string `json:"manifestSHA256"`
}

// RunEnrolledPreDelete is the deliberately tagged, fixed one-shot entry.
// The retired graph, authority and confirmer cannot be chosen by the
// caller. Trusted admission and independent custody remain prerequisites.
func RunEnrolledPreDelete(ctx context.Context) (RetirementEvidence, error) {
	object, err := Object()
	if err != nil {
		return RetirementEvidence{}, err
	}
	return retireWithDesignatedObserver(ctx, func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
		return retireEnrolledGraph(ctx, enrolledHelperRoot, object, confirm, recheck)
	}, fenceretire.Observe)
}

// Seams remain private and are bound to the fixed paths in the entry above.
// In production only the under-lock backend invokes this confirmation.
func retireWithDesignatedObserver(ctx context.Context,
	apply func(context.Context, func(context.Context) (enrolledGraphReceipt, error), func(context.Context) error) error,
	observe func(context.Context) (fenceretire.Observation, func(context.Context) error, error),
) (RetirementEvidence, error) {
	if ctx == nil || apply == nil || observe == nil {
		return RetirementEvidence{}, errRetirementConfirmation
	}
	if err := ctx.Err(); err != nil {
		return RetirementEvidence{}, err
	}
	var matched fenceretire.Observation
	var recheck func(context.Context) error
	checked := false
	if err := apply(ctx, func(held context.Context) (enrolledGraphReceipt, error) {
		if held == nil {
			return enrolledGraphReceipt{}, errRetirementConfirmation
		}
		if err := held.Err(); err != nil {
			return enrolledGraphReceipt{}, err
		}
		got, verify, err := observe(held)
		if err != nil {
			return enrolledGraphReceipt{}, err
		}
		if err := held.Err(); err != nil {
			return enrolledGraphReceipt{}, err
		}
		want := enrolledGraphReceipt{
			birth: graphGeneration(got.Birth), bootID: got.BootID,
			objectSHA256: got.ObjectSHA256, manifestSHA256: got.ManifestSHA256,
		}
		if verify == nil || !want.complete() || got.Node == "" || got.NodeUID == "" || got.Namespace == "" ||
			got.Release == "" || got.ReleaseUID == "" || got.Revision <= 0 || got.JobUID == "" || got.PodUID == "" {
			return enrolledGraphReceipt{}, errRetirementConfirmation
		}
		matched, recheck = got, verify
		return want, nil
	}, func(held context.Context) error {
		if recheck == nil {
			return errRetirementConfirmation
		}
		err := recheck(held)
		checked = err == nil
		return err
	}); err != nil {
		return RetirementEvidence{}, err
	}
	if !checked || matched == (fenceretire.Observation{}) {
		return RetirementEvidence{}, errRetirementConfirmation
	}
	return RetirementEvidence{
		Retired: true, Node: matched.Node, NodeUID: matched.NodeUID, BootID: matched.BootID,
		Namespace: matched.Namespace, Release: matched.Release, ReleaseUID: matched.ReleaseUID, Revision: matched.Revision,
		JobUID: matched.JobUID, PodUID: matched.PodUID,
		Birth: hex.EncodeToString(matched.Birth[:]), ObjectSHA256: hex.EncodeToString(matched.ObjectSHA256[:]),
		ManifestSHA256: hex.EncodeToString(matched.ManifestSHA256[:]),
	}, nil
}
