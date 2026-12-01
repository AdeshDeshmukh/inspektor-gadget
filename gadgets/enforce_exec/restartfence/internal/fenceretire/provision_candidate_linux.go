//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

// ProvisionCandidate is creation readback, not a designation or enrollment.
// The operation never installs an authority file or writes Kubernetes state.
type ProvisionCandidate struct {
	Candidate      bool   `json:"candidate"`
	Node           string `json:"node"`
	NodeUID        string `json:"nodeUID"`
	BootID         string `json:"bootID"`
	Namespace      string `json:"namespace"`
	Release        string `json:"release"`
	ReleaseUID     string `json:"releaseUID"`
	Revision       int    `json:"revision"`
	Birth          string `json:"birth"`
	ObjectSHA256   string `json:"objectSHA256"`
	ManifestSHA256 string `json:"manifestSHA256"`
	RequestSHA256  string `json:"requestSHA256"`
}
