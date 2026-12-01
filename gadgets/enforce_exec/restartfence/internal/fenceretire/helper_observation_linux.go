//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import "context"

// Observation is evidence, not a permit or a persistent enrollment record.
// The graph is the independently enrolled original, not one read from pins.
type Observation struct {
	Node, NodeUID, BootID               string
	Namespace, Release, ReleaseUID      string
	JobUID, PodUID                      string
	Revision                            int
	Birth, ObjectSHA256, ManifestSHA256 [32]byte
}

// Observe runs the fixed protected selector, enrollment and authenticated
// invocation checks. The lock holder must run the returned custody recheck
// after validating the held graph and immediately before the write.
func Observe(ctx context.Context) (Observation, func(context.Context) error, error) {
	selected, err := observeRetirementWithSelector(ctx, readEnrollmentAnchor, readRetirementSelector,
		readRetirementProjection, observeLocalFleet)
	if err != nil {
		return Observation{}, nil, err
	}
	r, g := selected.observation.intent, selected.observation.graph
	return Observation{
		Node: r.node, NodeUID: r.nodeUID, BootID: g.bootID,
		Namespace: r.namespace, Release: r.release, ReleaseUID: r.releaseUID,
		JobUID: r.jobUID, PodUID: r.podUID, Revision: r.revision,
		Birth: g.birth, ObjectSHA256: g.objectSHA256, ManifestSHA256: g.manifestSHA256,
	}, selected.recheck, nil
}
