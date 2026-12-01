//go:build linux && fence_retirement_helper && fence_selector_publisher && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type bootstrapWitnessTest struct {
	reserve, confirm   func([32]byte) error
	reserves, confirms int
}

func (w *bootstrapWitnessTest) ReserveOriginal(hash [32]byte) error {
	w.reserves++
	if w.reserve != nil {
		return w.reserve(hash)
	}
	return nil
}
func (w *bootstrapWitnessTest) ConfirmOriginal(hash [32]byte) error {
	w.confirms++
	if w.confirm != nil {
		return w.confirm(hash)
	}
	return nil
}

func TestSelectorBootstrapFilesystem(t *testing.T) {
	for _, mode := range []string{"success", "existing-exact", "existing-symlink", "residue", "nil-witness", "reserve-denied", "confirm-denied", "authority-changed", "selector-race", "wrong-graph", "registered", "retired", "post-write-state-change", "confirm-mutates-selector"} {
		t.Run(mode, func(t *testing.T) {
			d, path := publisherDirectoryTest(t)
			input, _, graph := transitionFixture()
			selector := filepath.Join(path, "retirement-selector.json")
			authority := filepath.Join(path, "authority.json")
			write := func(path string, value []byte) {
				t.Helper()
				if err := os.WriteFile(path, value, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(authority, input.anchor)
			expected, err := PrepareOriginalSelector(input.anchor, input.enrollment, "namespace-uid")
			if err != nil {
				t.Fatal(err)
			}
			witness := &bootstrapWitnessTest{}
			var w SelectorBootstrapWitness = witness
			fail := errors.New("independent bootstrap denied")
			state := uint64(0)
			owner := identity{}
			checks := 0
			check := func() error {
				checks++
				if mode == "post-write-state-change" && checks >= 4 {
					return fail
				}
				return requireSelectorBootstrapPristine(state, owner)
			}
			switch mode {
			case "existing-exact":
				write(selector, expected)
			case "existing-symlink":
				if err := os.Symlink("absent-target", selector); err != nil {
					t.Fatal(err)
				}
			case "residue":
				write(filepath.Join(path, ".retirement-selector.bootstrap.pending"), []byte("unresolved"))
			case "nil-witness":
				w = nil
			case "reserve-denied":
				witness.reserve = func([32]byte) error { return fail }
			case "confirm-denied":
				witness.confirm = func([32]byte) error { return fail }
			case "authority-changed":
				witness.reserve = func([32]byte) error { write(authority, []byte("{}")); return nil }
			case "selector-race":
				witness.reserve = func([32]byte) error { write(selector, []byte("racing writer")); return nil }
			case "wrong-graph":
				graph.bootID = "wrong-boot"
			case "registered":
				owner.Incarnation = 1
			case "retired":
				state = retired
			case "confirm-mutates-selector":
				witness.confirm = func([32]byte) error { write(selector, []byte("changed")); return nil }
			}
			out, err := initializeSelectorUnderLock(t.Context(), d, graph, input.enrollment, "namespace-uid", w, check)
			if mode != "success" {
				if err == nil || out.Verified || out.Digest != ([32]byte{}) {
					t.Fatalf("unsafe success %+v %v", out, err)
				}
				if mode == "existing-exact" || mode == "existing-symlink" || mode == "wrong-graph" || mode == "registered" || mode == "retired" {
					if witness.reserves != 0 {
						t.Fatal("reserved before prerequisites")
					}
				}
				if mode == "selector-race" {
					got, err := os.ReadFile(selector)
					if err != nil || string(got) != "racing writer" {
						t.Fatal("overwrote competitor")
					}
				}
				return
			}
			if err != nil || !out.Verified || out.Already || witness.reserves != 1 || witness.confirms != 1 {
				t.Fatalf("%+v %v witness=%+v", out, err, witness)
			}
			got, err := os.ReadFile(selector)
			if err != nil || !bytes.Equal(got, expected) {
				t.Fatalf("readback %v", err)
			}
			out, err = initializeSelectorUnderLock(t.Context(), d, graph, input.enrollment, "namespace-uid", w, check)
			if err == nil || out.Verified || witness.reserves != 1 {
				t.Fatalf("adopted preexisting selector %+v %v", out, err)
			}
		})
	}
}

func TestSelectorBootstrapPristine(t *testing.T) {
	for _, c := range []struct {
		state uint64
		owner identity
	}{{1, identity{}}, {retired, identity{}}, {0, identity{TGID: 1}}, {0, identity{Incarnation: 1}}, {0, identity{StartBootTime: 1}}, {0, identity{Reserved: 1}}} {
		if requireSelectorBootstrapPristine(c.state, c.owner) == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	if err := requireSelectorBootstrapPristine(0, identity{}); err != nil {
		t.Fatal(err)
	}
}
func TestSelectorBootstrapRejectsNilBeforeHostAccess(t *testing.T) {
	if _, err := InitializeDesignatedSelector(t.Context(), nil, "namespace-uid", nil); !errors.Is(err, errRetirementConfirmation) {
		t.Fatal(err)
	}
}
