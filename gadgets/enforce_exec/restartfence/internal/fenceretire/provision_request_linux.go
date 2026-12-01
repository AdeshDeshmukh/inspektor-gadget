//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fenceretire

import (
	"crypto/sha256"

	"k8s.io/apimachinery/pkg/util/validation"
)

type provisionRecord struct {
	Format       int    `json:"format"`
	Namespace    string `json:"namespace"`
	Release      string `json:"release"`
	ReleaseUID   string `json:"releaseUID"`
	Revision     int    `json:"revision"`
	Node         string `json:"node"`
	NodeUID      string `json:"nodeUID"`
	BootID       string `json:"bootID"`
	ObjectSHA256 string `json:"objectSHA256"`
}

// ProvisionRequest is the local bootstrap request, not the published
// designation. Graph receipts still require independent custody/enrollment.
type ProvisionRequest struct {
	Namespace, Release, ReleaseUID string
	Revision                       int
	Node, NodeUID, BootID          string
	ObjectSHA256, RecordSHA256     [32]byte
}

// ReadProvisionRequest accepts only the fixed independent protected source,
// never arguments or the graph under provisioning.
func ReadProvisionRequest() (ProvisionRequest, error) {
	raw, err := readProtectedRecordWith(protectedRecordSyscalls(), protectedProvisionRecord)
	if err != nil {
		return ProvisionRequest{}, err
	}
	return parseProvisionRequest(raw)
}

func parseProvisionRequest(raw []byte) (ProvisionRequest, error) {
	var rec provisionRecord
	if !decodeEnrollmentJSON(raw, &rec, maxAuthorityRecord) || rec.Format != 1 ||
		len(validation.IsDNS1123Label(rec.Namespace)) != 0 || len(rec.Release) > 53 ||
		len(validation.IsDNS1123Subdomain(rec.Release)) != 0 || !exactOpaqueUID(rec.ReleaseUID) || rec.Revision <= 0 ||
		len(validation.IsDNS1123Subdomain(rec.Node)) != 0 || !exactOpaqueUID(rec.NodeUID) || !canonicalBootID(rec.BootID) {
		return ProvisionRequest{}, errEnrollment
	}
	object, ok := parseEnrollmentDigest(rec.ObjectSHA256)
	if !ok {
		return ProvisionRequest{}, errEnrollment
	}
	return ProvisionRequest{
		Namespace: rec.Namespace, Release: rec.Release, ReleaseUID: rec.ReleaseUID, Revision: rec.Revision,
		Node: rec.Node, NodeUID: rec.NodeUID, BootID: rec.BootID,
		ObjectSHA256: object, RecordSHA256: sha256.Sum256(raw),
	}, nil
}
