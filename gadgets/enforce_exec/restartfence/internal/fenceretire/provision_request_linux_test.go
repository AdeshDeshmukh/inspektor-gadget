//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

package fenceretire

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func provisionTestRecord() provisionRecord {
	return provisionRecord{
		Format: 1, Namespace: "fence-system", Release: "node-policy",
		ReleaseUID: "release-storage-uid", Revision: 3,
		Node: "node-a", NodeUID: "node-api-uid-a",
		BootID:       "903609d8-c786-407b-bcdf-6c00cb064325",
		ObjectSHA256: enrollmentHex("qualified bootstrap object"),
	}
}

func TestParseProvisionRequestBindsExactCanonicalRecord(t *testing.T) {
	rec := provisionTestRecord()
	raw := marshalEnrollment(t, rec)
	got, err := parseProvisionRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Namespace != rec.Namespace || got.Release != rec.Release || got.ReleaseUID != rec.ReleaseUID ||
		got.Revision != rec.Revision || got.Node != rec.Node || got.NodeUID != rec.NodeUID ||
		got.BootID != rec.BootID || hex.EncodeToString(got.ObjectSHA256[:]) != rec.ObjectSHA256 ||
		got.RecordSHA256 != sha256.Sum256(raw) {
		t.Fatalf("record identity not preserved: %+v", got)
	}
}

func TestParseProvisionRequestRejectsIncompleteOrMalformedFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*provisionRecord)
	}{
		{"missing format", func(r *provisionRecord) { r.Format = 0 }},
		{"unknown format", func(r *provisionRecord) { r.Format = 2 }},
		{"missing namespace", func(r *provisionRecord) { r.Namespace = "" }},
		{"invalid namespace", func(r *provisionRecord) { r.Namespace = "Mixed/namespace" }},
		{"missing release", func(r *provisionRecord) { r.Release = "" }},
		{"invalid release", func(r *provisionRecord) { r.Release = "../release" }},
		{"long release", func(r *provisionRecord) { r.Release = strings.Repeat("a", 54) }},
		{"missing release UID", func(r *provisionRecord) { r.ReleaseUID = "" }},
		{"unsafe release UID", func(r *provisionRecord) { r.ReleaseUID = "../record" }},
		{"long release UID", func(r *provisionRecord) { r.ReleaseUID = strings.Repeat("a", 129) }},
		{"zero revision", func(r *provisionRecord) { r.Revision = 0 }},
		{"negative revision", func(r *provisionRecord) { r.Revision = -1 }},
		{"missing node", func(r *provisionRecord) { r.Node = "" }},
		{"unsafe node", func(r *provisionRecord) { r.Node = "Node/A" }},
		{"missing node UID", func(r *provisionRecord) { r.NodeUID = "" }},
		{"unsafe node UID", func(r *provisionRecord) { r.NodeUID = "node uid" }},
		{"missing boot", func(r *provisionRecord) { r.BootID = "" }},
		{"zero boot", func(r *provisionRecord) { r.BootID = "00000000-0000-0000-0000-000000000000" }},
		{"uppercase boot", func(r *provisionRecord) { r.BootID = strings.ToUpper(r.BootID) }},
		{"malformed boot", func(r *provisionRecord) { r.BootID = "903609d8c786407bbcdf6c00cb064325" }},
		{"missing object", func(r *provisionRecord) { r.ObjectSHA256 = "" }},
		{"zero object", func(r *provisionRecord) { r.ObjectSHA256 = strings.Repeat("0", 64) }},
		{"short object", func(r *provisionRecord) { r.ObjectSHA256 = strings.Repeat("a", 62) }},
		{"long object", func(r *provisionRecord) { r.ObjectSHA256 = strings.Repeat("a", 66) }},
		{"nonhex object", func(r *provisionRecord) { r.ObjectSHA256 = strings.Repeat("z", 64) }},
		{"uppercase object", func(r *provisionRecord) { r.ObjectSHA256 = strings.ToUpper(r.ObjectSHA256) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := provisionTestRecord()
			tc.change(&rec)
			got, err := parseProvisionRequest(marshalEnrollment(t, rec))
			if !errors.Is(err, errEnrollment) || got != (ProvisionRequest{}) {
				t.Fatalf("malformed provision request returned usable identity: %+v, %v", got, err)
			}
		})
	}
}

func TestParseProvisionRequestRejectsAmbiguousOrExtraEncoding(t *testing.T) {
	base := string(marshalEnrollment(t, provisionTestRecord()))
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"null", "null"},
		{"array", "[" + base + "]"},
		{"trailing newline", base + "\n"},
		{"trailing record", base + base},
		{"leading whitespace", " " + base},
		{"unknown field", strings.Replace(base, `{"format":1`, `{"unexpected":true,"format":1`, 1)},
		{"duplicate format", strings.Replace(base, `"format":1`, `"format":2,"format":1`, 1)},
		{"duplicate node", strings.Replace(base, `"node":"node-a"`, `"node":"foreign","node":"node-a"`, 1)},
		{"field case alias", strings.Replace(base, `"node":"node-a"`, `"Node":"node-a"`, 1)},
		{"missing field", strings.Replace(base, `"revision":3,`, "", 1)},
		{"string revision", strings.Replace(base, `"revision":3`, `"revision":"3"`, 1)},
		{"oversized", strings.Repeat(" ", maxAuthorityRecord+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == base {
				t.Fatal("test mutation was inert")
			}
			got, err := parseProvisionRequest([]byte(tc.raw))
			if !errors.Is(err, errEnrollment) || got != (ProvisionRequest{}) {
				t.Fatalf("ambiguous provision input returned usable identity: %+v, %v", got, err)
			}
		})
	}
}
