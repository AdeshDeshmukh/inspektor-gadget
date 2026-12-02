//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type fakeNodeGraphReader struct {
	names      []string
	entriesErr error
	word       uint64
	stateErr   error
	recheckErr error
	closeErr   error
	onState    func()
	onEntries  func()
	calls      []string
}

func (f *fakeNodeGraphReader) entries() ([]string, error) {
	f.calls = append(f.calls, "entries")
	if f.onEntries != nil {
		f.onEntries()
	}
	return f.names, f.entriesErr
}

func (f *fakeNodeGraphReader) state() (uint64, error) {
	f.calls = append(f.calls, "state")
	if f.onState != nil {
		f.onState()
	}
	return f.word, f.stateErr
}

func (f *fakeNodeGraphReader) recheck() error {
	f.calls = append(f.calls, "recheck")
	return f.recheckErr
}

func (f *fakeNodeGraphReader) close() error {
	f.calls = append(f.calls, "close")
	return f.closeErr
}

func openFake(f *fakeNodeGraphReader) func() (nodeGraphReader, bool, error) {
	return func() (nodeGraphReader, bool, error) { return f, false, nil }
}

func TestInspectNodeGraphDecision(t *testing.T) {
	enrolled := []string{enrolledFenceDirectory}
	injected := errors.New("injected")
	for _, tc := range []struct {
		name      string
		reader    fakeNodeGraphReader
		want      NodeGraphState
		wantErr   bool
		wantCalls []string
	}{
		{"no fence entry", fakeNodeGraphReader{},
			NodeGraphAbsent, false, []string{"entries", "close"}},
		{"retired tombstone", fakeNodeGraphReader{names: enrolled, word: retired},
			NodeGraphRetired, false, []string{"entries", "state", "recheck", "close"}},
		{"never registered", fakeNodeGraphReader{names: enrolled, word: 0},
			NodeGraphArmed, false, []string{"entries", "state", "recheck", "close"}},
		{"live incarnation", fakeNodeGraphReader{names: enrolled, word: 7},
			NodeGraphArmed, false, []string{"entries", "state", "recheck", "close"}},
		{"largest non-retired", fakeNodeGraphReader{names: enrolled, word: retired - 1},
			NodeGraphArmed, false, []string{"entries", "state", "recheck", "close"}},
		{"pending set next to a retired graph", fakeNodeGraphReader{names: []string{enrolledFenceDirectory, enrolledFenceDirectory + "_tmp"}, word: retired},
			NodeGraphUnknown, true, []string{"entries", "close"}},
		{"pending set alone", fakeNodeGraphReader{names: []string{enrolledFenceDirectory + "_tmp"}},
			NodeGraphUnknown, true, []string{"entries", "close"}},
		{"legacy graph", fakeNodeGraphReader{names: []string{fenceDirectory}, word: retired},
			NodeGraphUnknown, true, []string{"entries", "close"}},
		{"legacy next to a retired graph", fakeNodeGraphReader{names: []string{fenceDirectory, enrolledFenceDirectory}, word: retired},
			NodeGraphUnknown, true, []string{"entries", "close"}},
		{"entries error", fakeNodeGraphReader{entriesErr: injected},
			NodeGraphUnknown, true, []string{"entries", "close"}},
		// The kernel reader returns these from the manifest check.
		{"foreign object", fakeNodeGraphReader{names: enrolled, word: retired, stateErr: errors.New("fence object digest mismatch")},
			NodeGraphUnknown, true, []string{"entries", "state", "close"}},
		{"boot mismatch", fakeNodeGraphReader{names: enrolled, word: retired, stateErr: errors.New("fence boot mismatch")},
			NodeGraphUnknown, true, []string{"entries", "state", "close"}},
		{"graph changed after the read", fakeNodeGraphReader{names: enrolled, word: retired, recheckErr: injected},
			NodeGraphUnknown, true, []string{"entries", "state", "recheck", "close"}},
		{"close fails after a retired read", fakeNodeGraphReader{names: enrolled, word: retired, closeErr: injected},
			NodeGraphUnknown, true, []string{"entries", "state", "recheck", "close"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.reader
			got, err := inspectNodeGraph(t.Context(), openFake(&r))
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("got %v, %v; want %v, error %v", got, err, tc.want, tc.wantErr)
			}
			if !slices.Equal(r.calls, tc.wantCalls) {
				t.Fatalf("calls %v, want %v", r.calls, tc.wantCalls)
			}
			if tc.wantErr && tc.reader.stateErr != nil && !errors.Is(err, tc.reader.stateErr) {
				t.Fatalf("cause lost: %v", err)
			}
		})
	}
}

func TestInspectNodeGraphOpenOutcomes(t *testing.T) {
	got, err := inspectNodeGraph(t.Context(), func() (nodeGraphReader, bool, error) { return nil, true, nil })
	if got != NodeGraphAbsent || err != nil {
		t.Fatalf("absent parent = %v, %v", got, err)
	}
	injected := errors.New("missing outside bpffs")
	got, err = inspectNodeGraph(t.Context(), func() (nodeGraphReader, bool, error) { return nil, false, injected })
	if got != NodeGraphUnknown || !errors.Is(err, injected) {
		t.Fatalf("open error = %v, %v", got, err)
	}
}

func TestInspectNodeGraphRefusesWithoutContext(t *testing.T) {
	opened := false
	open := func() (nodeGraphReader, bool, error) { opened = true; return nil, true, nil }
	//nolint:staticcheck // a nil context is the case under test
	if got, err := inspectNodeGraph(nil, open); got != NodeGraphUnknown || err == nil {
		t.Fatalf("nil context = %v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := inspectNodeGraph(ctx, open); got != NodeGraphUnknown || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context = %v, %v", got, err)
	}
	if got, err := inspectNodeGraph(t.Context(), nil); got != NodeGraphUnknown || err == nil {
		t.Fatalf("nil open = %v, %v", got, err)
	}
	if opened {
		t.Fatal("opened the graph without a usable context")
	}
}

func TestInspectNodeGraphCanceledDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	r := &fakeNodeGraphReader{names: []string{enrolledFenceDirectory}, word: retired, onState: cancel}
	if got, err := inspectNodeGraph(ctx, openFake(r)); got != NodeGraphUnknown || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled during the read = %v, %v", got, err)
	}
	if r.calls[len(r.calls)-1] != "close" {
		t.Fatalf("reader not closed: %v", r.calls)
	}
}

// A cancellation during open or entries is never reported as Absent: every
// successful result is checked against ctx (Copilot on #60).
func TestInspectNodeGraphCanceledBeforeAbsent(t *testing.T) {
	t.Run("during open", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		got, err := inspectNodeGraph(ctx, func() (nodeGraphReader, bool, error) { cancel(); return nil, true, nil })
		if got != NodeGraphUnknown || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled during open = %v, %v", got, err)
		}
	})
	t.Run("during entries", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		r := &fakeNodeGraphReader{onEntries: cancel}
		if got, err := inspectNodeGraph(ctx, openFake(r)); got != NodeGraphUnknown || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled during entries = %v, %v", got, err)
		}
		if r.calls[len(r.calls)-1] != "close" {
			t.Fatalf("reader not closed: %v", r.calls)
		}
	})
}

// Without root the kernel reader never gets past the trusted-ancestor walk,
// and it must neither create nor report absence.
func TestKernelNodeGraphReaderCreatesNothingWhenRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("covers the non-root refusal; the root path is TestKernelInspectNodeGraph")
	}
	parent := filepath.Join(t.TempDir(), "kubescape")
	root := filepath.Join(parent, enrolledFenceDirectory)
	got, err := inspectNodeGraph(t.Context(), func() (nodeGraphReader, bool, error) {
		return openKernelNodeGraphReader(root, Object)
	})
	if got != NodeGraphUnknown || err == nil {
		t.Fatalf("untrusted path = %v, %v", got, err)
	}
	if _, err := os.Lstat(parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("parent created: %v", err)
	}
	if _, _, err := openKernelNodeGraphReader("relative/"+enrolledFenceDirectory, Object); err == nil {
		t.Fatal("relative root accepted")
	}
	if _, _, err := openKernelNodeGraphReader(filepath.Join(parent, fenceDirectory), Object); err == nil {
		t.Fatal("legacy root accepted")
	}
}

func TestNodeGraphStateString(t *testing.T) {
	for s, want := range map[NodeGraphState]string{
		NodeGraphUnknown: "unknown", NodeGraphAbsent: "absent", NodeGraphRetired: "retired",
		NodeGraphArmed: "armed", NodeGraphState(99): "unknown",
	} {
		if s.String() != want {
			t.Fatalf("%d.String() = %q, want %q", s, s.String(), want)
		}
	}
}
