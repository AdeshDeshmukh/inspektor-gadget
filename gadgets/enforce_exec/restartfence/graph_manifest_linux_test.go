// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"strings"
	"testing"
)

func TestGraphManifestGenerationAndLegacyIsolation(t *testing.T) {
	legacy := pinTestManifest(pinTestSpec())
	oldBytes, err := legacy.encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeGraphManifest(oldBytes); err == nil {
		t.Fatal("legacy graph was silently enrolled")
	}
	first, err := newGraphManifest(legacy)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newGraphManifest(legacy)
	if err != nil {
		t.Fatal(err)
	}
	id, err := first.birthID()
	if err != nil || id == (graphGeneration{}) || first.Generation == second.Generation {
		t.Fatalf("fresh graph identification failed: %v", err)
	}
	wire, err := first.encode()
	if err != nil || len(wire) != fenceManifestSize {
		t.Fatalf("graph encoding dimensions changed: %d %v", len(wire), err)
	}
	if _, err := decodeFenceManifest(wire); err == nil {
		t.Fatal("legacy reader accepted the enrolled format")
	}
	readback, err := decodeGraphManifest(wire)
	if err != nil {
		t.Fatal(err)
	}
	again, err := readback.birthID()
	if err != nil || again != id {
		t.Fatalf("reopen did not preserve the original ID: %v", err)
	}
	nested, err := readback.Fence.encode()
	if err != nil || !bytes.Equal(nested, oldBytes) {
		t.Fatalf("nested BPF graph metadata changed: %v", err)
	}
}

func TestGraphManifestRejectsMismatches(t *testing.T) {
	m, err := newGraphManifest(pinTestManifest(pinTestSpec()))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*graphManifest)
	}{
		{"wrong outer format", func(m *graphManifest) { m.GraphFormat++ }},
		{"wrong inner format", func(m *graphManifest) { m.Fence.Format++ }},
		{"empty boot", func(m *graphManifest) { m.Fence.BootID = "" }},
		{"empty generation", func(m *graphManifest) { m.Generation = "" }},
		{"zero generation", func(m *graphManifest) { m.Generation = strings.Repeat("0", 64) }},
		{"uppercase generation", func(m *graphManifest) { m.Generation = strings.Repeat("AB", 32) }},
		{"bad byte", func(m *graphManifest) { m.Generation = strings.Repeat("g", 64) }},
		{"oversize", func(m *graphManifest) { m.Fence.BootID = strings.Repeat("a", fenceManifestSize) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := m
			tc.edit(&bad)
			if wire, err := bad.encode(); err == nil || wire != nil {
				t.Fatalf("invalid envelope produced bytes: %v", err)
			}
		})
	}
	wire, err := m.encode()
	if err != nil {
		t.Fatal(err)
	}
	text := string(bytes.TrimRight(wire, "\x00"))
	for _, tc := range []struct{ name, text string }{
		{"unknown", strings.Replace(text, `"graphFormat":1`, `"graphFormat":1,"unknown":true`, 1)},
		{"duplicate", strings.Replace(text, `"graphFormat":1`, `"graphFormat":2,"graphFormat":1`, 1)},
		{"case alias", strings.Replace(text, `"graphFormat":1`, `"GraphFormat":1`, 1)},
		{"trailing whitespace", text + " "},
		{"trailing object", text + "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.text == text {
				t.Fatal("inert test replacement")
			}
			value := make([]byte, fenceManifestSize)
			copy(value, tc.text)
			if _, err := decodeGraphManifest(value); err == nil {
				t.Fatal("noncanonical envelope accepted")
			}
		})
	}
	if _, err := decodeGraphManifest(wire[:len(wire)-1]); err == nil {
		t.Fatal("incorrect fixed-size payload accepted")
	}
}
