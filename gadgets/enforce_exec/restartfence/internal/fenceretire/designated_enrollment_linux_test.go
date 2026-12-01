//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func marshalEnrollment(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func enrollmentHex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func exactEnrollmentRecord() enrollmentRecord {
	return enrollmentRecord{
		Format: graphBoundScopeFormat, Namespace: "retirement", Release: "kubescape-agent",
		ReleaseUID: "release-record-uid", Revision: 13,
		ServiceAccount: "fence-retire", ServiceAccountUID: "retirement-account-uid",
		CA: enrollmentHex("exact API CA"), Selector: "kubescape.io/enrolled=yes",
		Targets: []enrollmentTarget{
			{Node: "node-a", UID: "node-uid-a", Boot: "903609d8-c786-407b-bcdf-6c00cb064325",
				Hook: "uninstall-node-a", Manifest: enrollmentHex("a exact stored manifest"),
				AdmittedJob: enrollmentHex("a admitted Job"), AdmittedPod: enrollmentHex("a admitted Pod"),
				Graph: graphEnrollmentRecord{Birth: enrollmentHex("a birth"), ObjectSHA256: enrollmentHex("exact graph ELF"),
					ManifestSHA256: enrollmentHex("a graph manifest")}},
			{Node: "node-b", UID: "node-uid-b", Boot: "6a829786-830f-463e-b05b-11b28b778cc6",
				Hook: "uninstall-node-b", Manifest: enrollmentHex("b exact stored manifest"),
				AdmittedJob: enrollmentHex("b admitted Job"), AdmittedPod: enrollmentHex("b admitted Pod"),
				Graph: graphEnrollmentRecord{Birth: enrollmentHex("b birth"), ObjectSHA256: enrollmentHex("exact graph ELF"),
					ManifestSHA256: enrollmentHex("b graph manifest")}},
		},
	}
}

func anchorFor(local string, doc []byte) authorityRecord {
	digest := sha256.Sum256(doc)
	return authorityRecord{Format: 1, EnrollmentSHA256: hex.EncodeToString(digest[:]), LocalNode: local}
}

func TestBindDesignatedScopeExact(t *testing.T) {
	rec := exactEnrollmentRecord()
	payload := marshalEnrollment(t, rec)
	got, err := bindDesignatedScope(marshalEnrollment(t, anchorFor("node-b", payload)), payload)
	if err != nil {
		t.Fatal(err)
	}
	if got.local.namespace != rec.Namespace || got.local.release != rec.Release ||
		got.local.releaseUID != rec.ReleaseUID || got.local.revision != rec.Revision ||
		got.local.node != rec.Targets[1].Node || got.local.nodeUID != rec.Targets[1].UID ||
		got.local.bootID != rec.Targets[1].Boot || got.local.hook != rec.Targets[1].Hook ||
		hex.EncodeToString(got.local.manifestDigest[:]) != rec.Targets[1].Manifest ||
		hex.EncodeToString(got.admitted.job[:]) != rec.Targets[1].AdmittedJob ||
		hex.EncodeToString(got.admitted.pod[:]) != rec.Targets[1].AdmittedPod ||
		got.api.serviceAccount != rec.ServiceAccount || got.api.serviceAccountUID != rec.ServiceAccountUID ||
		hex.EncodeToString(got.api.caDigest[:]) != rec.CA || got.fleet.selector != rec.Selector ||
		len(got.fleet.targets) != 2 || got.fleet.targets[0].node != rec.Targets[0].Node {
		t.Fatalf("wrong enrollment output: %+v", got)
	}
	if hooks, err := enrolledFleetHooks(got.fleet, got.local); err != nil || len(hooks) != 2 {
		t.Fatalf("enrolled local and agent-absent remote did not join to reviewed scope verifier: %v", err)
	}
}

func TestBindDesignatedScopeRejectsChangedOrAmbiguousInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*authorityRecord, []byte) []byte
	}{
		{"stale release record", func(_ *authorityRecord, b []byte) []byte {
			return []byte(strings.Replace(string(b), "release-record-uid", "older-release-uid", 1))
		}},
		{"same name newer revision", func(_ *authorityRecord, b []byte) []byte {
			return []byte(strings.Replace(string(b), `"revision":13`, `"revision":14`, 1))
		}},
		{"replaced enrolled root CA", func(_ *authorityRecord, b []byte) []byte {
			return []byte(strings.Replace(string(b), enrollmentHex("exact API CA"), enrollmentHex("replacement CA"), 1))
		}},
		{"different local node", func(a *authorityRecord, b []byte) []byte { a.LocalNode = "not-enrolled"; return b }},
		{"wrong format", func(a *authorityRecord, b []byte) []byte { a.Format++; return b }},
		{"malformed pinned digest", func(a *authorityRecord, b []byte) []byte { a.EnrollmentSHA256 = "xyz"; return b }},
		{"uppercase digest", func(a *authorityRecord, b []byte) []byte {
			a.EnrollmentSHA256 = strings.ToUpper(a.EnrollmentSHA256)
			return b
		}},
		{"bytes absent", func(_ *authorityRecord, _ []byte) []byte { return nil }},
		{"oversize record", func(_ *authorityRecord, _ []byte) []byte { return make([]byte, maxEnrollmentRecord+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := marshalEnrollment(t, exactEnrollmentRecord())
			anchor := anchorFor("node-a", data)
			data = tc.change(&anchor, data)
			got, err := bindDesignatedScope(marshalEnrollment(t, anchor), data)
			if !errors.Is(err, errEnrollment) || got.local.node != "" || len(got.fleet.targets) != 0 {
				t.Fatalf("invalid record produced %+v, %v", got, err)
			}
		})
	}
}

func TestBindDesignatedScopeRejectsPinnedButMalformedEncoding(t *testing.T) {
	base := string(marshalEnrollment(t, exactEnrollmentRecord()))
	for _, tc := range []struct{ name, from, to string }{
		{"duplicate UID", `"nodeUID":"node-uid-a"`, `"nodeUID":"conflicting","nodeUID":"node-uid-a"`},
		{"ambiguous case alias", `"namespace":"retirement"`, `"namespace":"retirement","Namespace":"another"`},
		{"extra nested data", `"node":"node-a"`, `"node":"node-a","unknown":true`},
		{"ambiguous wrapper whitespace", `{"format":2`, `{ "format":2`},
		{"invalid local data", `"nodeUID":"node-uid-a"`, `"nodeUID":""`},
		{"unsafe boot", "903609d8-c786-407b-bcdf-6c00cb064325", "00000000-0000-0000-0000-000000000000"},
		{"unsafe selector", `"selector":"kubescape.io/enrolled=yes"`, `"selector":""`},
		{"duplicate target name", `"node":"node-b"`, `"node":"node-a"`},
		{"duplicate target UID", `"nodeUID":"node-uid-b"`, `"nodeUID":"node-uid-a"`},
		{"duplicate target hook", "uninstall-node-b", "uninstall-node-a"},
		{"missing admitted Job digest", enrollmentHex("a admitted Job"), ""},
		{"missing remote admitted Pod digest", enrollmentHex("b admitted Pod"), ""},
		{"zero admitted Pod digest", enrollmentHex("a admitted Pod"), strings.Repeat("0", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(strings.Replace(base, tc.from, tc.to, 1))
			if string(data) == base {
				t.Fatal("test replacement was inert")
			}
			got, err := bindDesignatedScope(marshalEnrollment(t, anchorFor("node-a", data)), data)
			if err == nil || (!errors.Is(err, errEnrollment) && !errors.Is(err, errFleet)) ||
				got.local.node != "" || len(got.fleet.targets) != 0 {
				t.Fatalf("malformed trusted bytes produced %+v, %v", got, err)
			}
		})
	}
	t.Run("anchor trailing data", func(t *testing.T) {
		data := []byte(base)
		anchor := append(marshalEnrollment(t, anchorFor("node-a", data)), '\n')
		if _, err := bindDesignatedScope(anchor, data); !errors.Is(err, errEnrollment) {
			t.Fatalf("ambiguous trusted anchor accepted: %v", err)
		}
	})
}

func TestObserveWithEnrollmentUsesOnlyDesignatedScope(t *testing.T) {
	for _, tc := range []struct {
		name          string
		badProjection bool
		changeAnchor  bool
		wrong         string
		want          error
		order         []string
	}{
		{name: "exact", order: []string{"anchor", "projection", "observation", "anchor"}},
		{name: "tampered scope", badProjection: true, want: errEnrollment, order: []string{"anchor", "projection"}},
		{name: "anchor changes during observation", changeAnchor: true, want: errEnrollment, order: []string{"anchor", "projection", "observation", "anchor"}},
		{name: "wrong observed node", wrong: "node", want: errNode, order: []string{"anchor", "projection", "observation"}},
		{name: "wrong observed Pod node", wrong: "pod node", want: errNode, order: []string{"anchor", "projection", "observation"}},
		{name: "wrong observed Node UID", wrong: "node UID", want: errNode, order: []string{"anchor", "projection", "observation"}},
		{name: "wrong observed boot", wrong: "boot", want: errNode, order: []string{"anchor", "projection", "observation"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := exactEnrollmentRecord()
			doc := marshalEnrollment(t, rec)
			anchor := marshalEnrollment(t, anchorFor("node-b", doc))
			var calls []string
			got, err := observeWithEnrollment(t.Context(), func() ([]byte, error) {
				calls = append(calls, "anchor")
				return anchor, nil
			}, func(path string, limit int64) ([]byte, error) {
				calls = append(calls, "projection")
				if path != projectedEnrollmentPath || limit != maxEnrollmentRecord {
					t.Fatalf("wrong projection path or bound: %q, %d", path, limit)
				}
				if tc.badProjection {
					return []byte("{}"), nil
				}
				return doc, nil
			}, func(ctx context.Context, local enrollment, api apiEnrollment, fleet fleetEnrollment, shape admittedDigests) (readback, error) {
				calls = append(calls, "observation")
				if _, ok := ctx.Deadline(); !ok || local.node != "node-b" || local.revision != rec.Revision ||
					api.serviceAccountUID != rec.ServiceAccountUID || len(fleet.targets) != 2 ||
					hex.EncodeToString(shape.job[:]) != rec.Targets[1].AdmittedJob ||
					hex.EncodeToString(shape.pod[:]) != rec.Targets[1].AdmittedPod {
					t.Fatal("trusted scope not propagated")
				}
				if tc.changeAnchor {
					// A provider reuses its buffer, but cannot change the
					// first sampled past anchor through that alias.
					anchor[0] ^= 1
				}
				result := readback{node: local.node, podNode: local.node, nodeUID: local.nodeUID, localBootID: local.bootID}
				switch tc.wrong {
				case "node":
					result.node = "node-a"
				case "pod node":
					result.podNode = "node-a"
				case "node UID":
					result.nodeUID = "node-uid-a"
				case "boot":
					result.localBootID = rec.Targets[0].Boot
				}
				return result, nil
			})
			if !errors.Is(err, tc.want) || !reflect.DeepEqual(calls, tc.order) {
				t.Fatalf("got %v / %v, want %v / %v", err, calls, tc.want, tc.order)
			}
			if tc.want == nil && (got.intent.node != "node-b" || got.graph.bootID != rec.Targets[1].Boot ||
				hex.EncodeToString(got.graph.birth[:]) != rec.Targets[1].Graph.Birth ||
				hex.EncodeToString(got.graph.objectSHA256[:]) != rec.Targets[1].Graph.ObjectSHA256 ||
				hex.EncodeToString(got.graph.manifestSHA256[:]) != rec.Targets[1].Graph.ManifestSHA256) ||
				tc.want != nil && got != (designatedObservation{}) {
				t.Fatalf("unexpected readback: %+v", got)
			}
		})
	}
}
