//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

func TestProtectedProvisionRequiresExactSecondRequestAndProvesCandidateOnly(t *testing.T) {
	injected := errors.New("bootstrap fixture failure")
	for _, tc := range []struct {
		name string
		want error
	}{
		{"exact authorized pristine execution", nil},
		{"initial missing request", injected},
		{"authority record changes", errProvisionAuthority},
		{"authority replaced with enrollment", injected},
		{"canceled during authority second read", context.Canceled},
		{"create or graph attestation fails", injected},
		{"boot readback differs", errProvisionAuthority},
		{"object readback differs", errProvisionAuthority},
		{"missing graph manifest readback", errProvisionAuthority},
		{"backend omits confirmation", errProvisionAuthority},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			graph := retireTestReceipt()
			req := fenceretire.ProvisionRequest{
				Node: "node-a", NodeUID: "node-uid-a", BootID: graph.bootID,
				Namespace: "test", Release: "test-fence", ReleaseUID: "storage-uid", Revision: 13,
				ObjectSHA256: graph.objectSHA256, RecordSHA256: [32]byte{0xFF},
			}
			reads, effects := 0, 0
			result, err := runProtectedProvision(ctx, func() (fenceretire.ProvisionRequest, error) {
				reads++
				next := req
				switch tc.name {
				case "initial missing request":
					return next, injected
				case "authority record changes":
					if reads == 2 {
						next.RecordSHA256[31]++
					}
				case "authority replaced with enrollment":
					if reads == 2 {
						return next, injected
					}
				case "canceled during authority second read":
					if reads == 2 {
						cancel()
					}
				}
				return next, nil
			}, func(_ context.Context, want enrolledProvisionTarget, confirm func() error) (enrolledGraphReceipt, error) {
				if reads != 1 || want.bootID != req.BootID || want.objectSHA256 != req.ObjectSHA256 {
					t.Fatalf("backend entered before exact request: %d, %+v", reads, want)
				}
				if tc.name == "backend omits confirmation" {
					return graph, nil
				}
				if err := confirm(); err != nil {
					return enrolledGraphReceipt{}, err
				}
				effects++
				switch tc.name {
				case "create or graph attestation fails":
					return graph, injected
				case "boot readback differs":
					graph.bootID = "other"
				case "object readback differs":
					graph.objectSHA256[31]++
				case "missing graph manifest readback":
					graph.manifestSHA256 = [32]byte{}
				}
				return graph, nil
			})
			if !errors.Is(err, tc.want) || tc.want != nil && result != (ProvisionCandidate{}) {
				t.Fatalf("unexpected effect evidence: %+v, %v; want %v", result, err, tc.want)
			}
			switch tc.name {
			case "initial missing request", "authority record changes", "authority replaced with enrollment", "canceled during authority second read", "backend omits confirmation":
				if effects != 0 {
					t.Fatal("effect occurred before validated authority")
				}
			default:
				if effects != 1 {
					t.Fatal("expected one candidate effect")
				}
			}
			if tc.want == nil && (!result.Candidate || result.BootID != req.BootID || result.NodeUID != req.NodeUID ||
				result.ReleaseUID != req.ReleaseUID || result.Revision != req.Revision || result.Node != req.Node ||
				result.Namespace != req.Namespace || result.Release != req.Release ||
				result.Birth != hex.EncodeToString(graph.birth[:]) || result.ObjectSHA256 != hex.EncodeToString(graph.objectSHA256[:]) ||
				result.ManifestSHA256 != hex.EncodeToString(graph.manifestSHA256[:]) || result.RequestSHA256 != hex.EncodeToString(req.RecordSHA256[:])) {
				t.Fatalf("candidate incomplete: %+v", result)
			}
		})
	}
}
