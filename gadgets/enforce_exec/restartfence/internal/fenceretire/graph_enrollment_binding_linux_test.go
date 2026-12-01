//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestBindDesignatedGraphSelectsOnlyAnchoredLocalTarget(t *testing.T) {
	for _, local := range []int{0, 1} {
		rec := exactEnrollmentRecord()
		target := rec.Targets[local]
		t.Run(target.Node, func(t *testing.T) {
			doc := marshalEnrollment(t, rec)
			scope, err := bindDesignatedScope(marshalEnrollment(t, anchorFor(target.Node, doc)), doc)
			if err != nil {
				t.Fatal(err)
			}
			if scope.graph.bootID != target.Boot ||
				hex.EncodeToString(scope.graph.birth[:]) != target.Graph.Birth ||
				hex.EncodeToString(scope.graph.objectSHA256[:]) != target.Graph.ObjectSHA256 ||
				hex.EncodeToString(scope.graph.manifestSHA256[:]) != target.Graph.ManifestSHA256 {
				t.Fatalf("local graph does not match independently anchored target: %+v", scope.graph)
			}
			other := rec.Targets[1-local]
			if target.Graph.Birth == other.Graph.Birth {
				t.Fatal("test fixture cannot distinguish the two graph births")
			}
		})
	}
}

func TestBindDesignatedGraphRejectsMalformedLocalOrRemoteReceipt(t *testing.T) {
	for _, target := range []int{0, 1} {
		for _, field := range []struct {
			name string
			set  func(*graphEnrollmentRecord, string)
		}{
			{"birth", func(g *graphEnrollmentRecord, s string) { g.Birth = s }},
			{"object", func(g *graphEnrollmentRecord, s string) { g.ObjectSHA256 = s }},
			{"manifest", func(g *graphEnrollmentRecord, s string) { g.ManifestSHA256 = s }},
		} {
			for _, invalid := range []struct{ name, value string }{
				{"missing", ""},
				{"zero", strings.Repeat("0", 64)},
				{"short", strings.Repeat("a", 62)},
				{"long", strings.Repeat("a", 66)},
				{"nonhex", strings.Repeat("z", 64)},
				{"uppercase", strings.Repeat("A", 64)},
			} {
				rec := exactEnrollmentRecord()
				t.Run(rec.Targets[target].Node+"/"+field.name+"/"+invalid.name, func(t *testing.T) {
					field.set(&rec.Targets[target].Graph, invalid.value)
					doc := marshalEnrollment(t, rec)
					// Recompute the anchor deliberately: schema validity is
					// required even for bytes a trusted source has selected.
					got, err := bindDesignatedScope(marshalEnrollment(t, anchorFor("node-a", doc)), doc)
					if !errors.Is(err, errEnrollment) || !reflect.DeepEqual(got, designatedScope{}) {
						t.Fatalf("malformed target returned usable partial scope: %+v, %v", got, err)
					}
				})
			}
		}
	}
}

func TestBindDesignatedGraphRejectsRepeatedBirthAcrossNodes(t *testing.T) {
	rec := exactEnrollmentRecord()
	rec.Targets[1].Graph.Birth = rec.Targets[0].Graph.Birth
	doc := marshalEnrollment(t, rec)
	got, err := bindDesignatedScope(marshalEnrollment(t, anchorFor("node-a", doc)), doc)
	if !errors.Is(err, errEnrollment) || !reflect.DeepEqual(got, designatedScope{}) {
		t.Fatalf("one graph birth assigned to two targets: %+v, %v", got, err)
	}
}

func TestBindDesignatedGraphRejectsLegacySchemaEvenWithMatchingAnchor(t *testing.T) {
	rec := exactEnrollmentRecord()
	rec.Format = 1
	doc := marshalEnrollment(t, rec)
	got, err := bindDesignatedScope(marshalEnrollment(t, anchorFor("node-a", doc)), doc)
	if !errors.Is(err, errEnrollment) || !reflect.DeepEqual(got, designatedScope{}) {
		t.Fatalf("legacy schema accepted as graph-bound enrollment: %+v, %v", got, err)
	}
}

func TestBindDesignatedGraphCannotReplaceReceiptUnderOldAnchor(t *testing.T) {
	for _, target := range []int{0, 1} {
		for _, field := range []struct {
			name   string
			change func(*enrollmentTarget)
		}{
			{"birth", func(t *enrollmentTarget) { t.Graph.Birth = enrollmentHex("replacement birth") }},
			{"object", func(t *enrollmentTarget) { t.Graph.ObjectSHA256 = enrollmentHex("replacement object") }},
			{"manifest", func(t *enrollmentTarget) { t.Graph.ManifestSHA256 = enrollmentHex("replacement manifest") }},
			{"boot", func(t *enrollmentTarget) { t.Boot = "a03609d8-c786-407b-bcdf-6c00cb064325" }},
		} {
			rec := exactEnrollmentRecord()
			t.Run(rec.Targets[target].Node+"/"+field.name, func(t *testing.T) {
				anchor := marshalEnrollment(t, anchorFor("node-a", marshalEnrollment(t, rec)))
				field.change(&rec.Targets[target])
				doc := marshalEnrollment(t, rec)
				got, err := bindDesignatedScope(anchor, doc)
				if !errors.Is(err, errEnrollment) || !reflect.DeepEqual(got, designatedScope{}) {
					t.Fatalf("changed graph accepted without independently changing authority: %+v, %v", got, err)
				}
			})
		}
	}
}
