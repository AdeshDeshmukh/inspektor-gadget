//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"context"
	"strings"
)

// StartupEnrollment is the independently enrolled original graph and the
// exact local authority record used to select it. It is not uninstall proof.
type StartupEnrollment struct {
	BootID                                               string
	Birth, ObjectSHA256, ManifestSHA256, AuthoritySHA256 [32]byte
}

// ReadStartupEnrollment reads only the protected anchor, detached scope and
// local boot identity. Startup has no need for the hook's API credentials.
func ReadStartupEnrollment(ctx context.Context) (StartupEnrollment, error) {
	return startupEnrollmentWith(ctx, readEnrollmentAnchor, readRetirementProjection)
}

func startupEnrollmentWith(ctx context.Context, anchorRead func() ([]byte, error), projectedRead func(string, int64) ([]byte, error)) (StartupEnrollment, error) {
	return withProtectedScope(ctx, anchorRead, projectedRead, func(_ context.Context, scope designatedScope) (StartupEnrollment, error) {
		bootRaw, err := projectedRead(localBootPath, 64)
		boot := strings.TrimSuffix(string(bootRaw), "\n")
		if err != nil || !canonicalBootID(boot) || boot != scope.graph.bootID {
			return StartupEnrollment{}, errNode
		}
		graph := scope.graph
		return StartupEnrollment{BootID: boot, Birth: graph.birth, ObjectSHA256: graph.objectSHA256,
			ManifestSHA256: graph.manifestSHA256, AuthoritySHA256: scope.authoritySHA256}, nil
	})
}
