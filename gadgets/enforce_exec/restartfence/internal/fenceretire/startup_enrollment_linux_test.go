//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestStartupEnrollmentSelectsOriginalLocalGraphAndProtectedAnchor(t *testing.T) {
	for _, local := range []int{0, 1} {
		rec := exactEnrollmentRecord()
		target := rec.Targets[local]
		t.Run(target.Node, func(t *testing.T) {
			doc := marshalEnrollment(t, rec)
			anchor := marshalEnrollment(t, anchorFor(target.Node, doc))
			var calls []string
			got, err := startupEnrollmentWith(t.Context(), func() ([]byte, error) {
				calls = append(calls, "anchor")
				return anchor, nil
			}, func(path string, limit int64) ([]byte, error) {
				switch path {
				case projectedEnrollmentPath:
					calls = append(calls, "document")
					if limit != maxEnrollmentRecord {
						t.Fatalf("unbounded enrollment read: %d", limit)
					}
					return doc, nil
				case localBootPath:
					calls = append(calls, "boot")
					if limit != 64 {
						t.Fatalf("unbounded boot read: %d", limit)
					}
					return []byte(target.Boot + "\n"), nil
				default:
					t.Fatalf("unexpected startup credential/API path %q", path)
					return nil, errors.New("unexpected read")
				}
			})
			if err != nil || got.BootID != target.Boot ||
				hex.EncodeToString(got.Birth[:]) != target.Graph.Birth ||
				hex.EncodeToString(got.ObjectSHA256[:]) != target.Graph.ObjectSHA256 ||
				hex.EncodeToString(got.ManifestSHA256[:]) != target.Graph.ManifestSHA256 ||
				got.AuthoritySHA256 != sha256.Sum256(anchor) {
				t.Fatalf("wrong local original receipt or authority binding: %+v, %v", got, err)
			}
			if !reflect.DeepEqual(calls, []string{"anchor", "document", "boot", "anchor"}) {
				t.Fatalf("startup read order = %v", calls)
			}
		})
	}
}

func TestStartupEnrollmentRejectsWrongOrMalformedBoot(t *testing.T) {
	rec := exactEnrollmentRecord()
	doc := marshalEnrollment(t, rec)
	anchor := marshalEnrollment(t, anchorFor("node-a", doc))
	for _, boot := range []string{
		rec.Targets[1].Boot, "", strings.ToUpper(rec.Targets[0].Boot),
		"00000000-0000-0000-0000-000000000000", " " + rec.Targets[0].Boot,
		rec.Targets[0].Boot + "\n\n",
	} {
		t.Run(boot, func(t *testing.T) {
			got, err := startupEnrollmentWith(t.Context(), func() ([]byte, error) {
				return anchor, nil
			}, func(path string, _ int64) ([]byte, error) {
				switch path {
				case projectedEnrollmentPath:
					return doc, nil
				case localBootPath:
					return []byte(boot), nil
				default:
					t.Fatalf("unexpected path %q", path)
					return nil, nil
				}
			})
			if err == nil || got != (StartupEnrollment{}) {
				t.Fatalf("wrong boot returned startup authority: %+v, %v", got, err)
			}
		})
	}
}

func TestStartupEnrollmentRejectsDocumentReplacementBeforeBootRead(t *testing.T) {
	rec := exactEnrollmentRecord()
	original := marshalEnrollment(t, rec)
	anchor := marshalEnrollment(t, anchorFor("node-a", original))
	rec.Targets[0].Graph.Birth = enrollmentHex("replacement graph")
	replaced := marshalEnrollment(t, rec)
	got, err := startupEnrollmentWith(t.Context(), func() ([]byte, error) {
		return anchor, nil
	}, func(path string, _ int64) ([]byte, error) {
		if path != projectedEnrollmentPath {
			t.Fatalf("read after unauthenticated document: %q", path)
		}
		return replaced, nil
	})
	if err == nil || got != (StartupEnrollment{}) {
		t.Fatalf("replacement graph returned startup authority: %+v, %v", got, err)
	}
}

func TestStartupEnrollmentRejectsAnchorDriftAndReadFailures(t *testing.T) {
	for _, stage := range []string{"first anchor", "document", "boot", "last anchor", "changed anchor", "aliased anchor"} {
		t.Run(stage, func(t *testing.T) {
			rec := exactEnrollmentRecord()
			doc := marshalEnrollment(t, rec)
			anchor := marshalEnrollment(t, anchorFor("node-a", doc))
			failure := errors.New("injected read failure")
			reads := 0
			got, err := startupEnrollmentWith(t.Context(), func() ([]byte, error) {
				reads++
				if reads == 1 && stage == "first anchor" || reads == 2 && stage == "last anchor" {
					return nil, failure
				}
				if reads == 2 && stage == "changed anchor" {
					return []byte("{}"), nil
				}
				return anchor, nil
			}, func(path string, _ int64) ([]byte, error) {
				switch path {
				case projectedEnrollmentPath:
					if stage == "document" {
						return nil, failure
					}
					return doc, nil
				case localBootPath:
					if stage == "boot" {
						return nil, failure
					}
					if stage == "aliased anchor" {
						anchor[0] ^= 1
					}
					return []byte(rec.Targets[0].Boot), nil
				default:
					t.Fatalf("unexpected path %q", path)
					return nil, nil
				}
			})
			if err == nil || got != (StartupEnrollment{}) {
				t.Fatalf("%s returned partial startup authority: %+v, %v", stage, got, err)
			}
		})
	}
}

func TestStartupEnrollmentCancellationDiscardsProof(t *testing.T) {
	for _, stage := range []string{"before reads", "document", "boot", "last anchor"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rec := exactEnrollmentRecord()
			doc := marshalEnrollment(t, rec)
			anchor := marshalEnrollment(t, anchorFor("node-a", doc))
			reads := 0
			if stage == "before reads" {
				cancel()
			}
			got, err := startupEnrollmentWith(ctx, func() ([]byte, error) {
				if stage == "before reads" {
					t.Fatal("canceled startup accessed anchor")
				}
				reads++
				if reads == 2 && stage == "last anchor" {
					cancel()
				}
				return anchor, nil
			}, func(path string, _ int64) ([]byte, error) {
				switch path {
				case projectedEnrollmentPath:
					if stage == "document" {
						cancel()
					}
					return doc, nil
				case localBootPath:
					if stage == "boot" {
						cancel()
					}
					return []byte(rec.Targets[0].Boot), nil
				default:
					t.Fatalf("unexpected path %q", path)
					return nil, nil
				}
			})
			if !errors.Is(err, context.Canceled) || got != (StartupEnrollment{}) {
				t.Fatalf("cancellation returned proof or wrong error: %+v, %v", got, err)
			}
		})
	}
}
