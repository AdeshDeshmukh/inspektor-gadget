//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import "github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"

// SelectorStage contains the accepted adjacent revision and paused-fleet pins.
// It has no publish or authorization capability.
type SelectorStage = fenceretire.SelectorStage

// PrepareOriginalSelector produces only canonical expected bytes for a separately
// authorized protected bootstrap. It never writes a selector.
func PrepareOriginalSelector(authority, enrollment []byte, namespaceUID string) ([]byte, error) {
	return fenceretire.PrepareOriginalSelector(authority, enrollment, namespaceUID)
}

// PreparePausedSelector is a pure expected proposal for the designated publisher.
func PreparePausedSelector(authority, enrollment, previous []byte, operation, closure [32]byte) ([]byte, error) {
	return fenceretire.PreparePausedSelector(authority, enrollment, previous, operation, closure)
}

// PrepareStagedSelector is a pure expected proposal, not an acceptance decision.
func PrepareStagedSelector(authority, enrollment, previous []byte, stage SelectorStage) ([]byte, error) {
	return fenceretire.PrepareStagedSelector(authority, enrollment, previous, stage)
}

// PrepareActiveSelector computes exact bytes from a separately approved activation.
func PrepareActiveSelector(authority, enrollment, previous []byte, activation [32]byte) ([]byte, error) {
	return fenceretire.PrepareActiveSelector(authority, enrollment, previous, activation)
}
