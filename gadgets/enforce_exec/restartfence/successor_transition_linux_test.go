//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// Canonical single-node records exercise the real internal decoder and CAS.
// No provider, host path, graph, or custody authority is created.
func transitionFixture() (selectorTransitionInput, []byte, enrolledGraphReceipt) {
	hash := func(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
	boot := "903609d8-c786-407b-bcdf-6c00cb064325"
	receipt := enrolledGraphReceipt{birth: graphGeneration(sha256.Sum256([]byte("birth"))),
		bootID: boot, objectSHA256: sha256.Sum256([]byte("elf")), manifestSHA256: sha256.Sum256([]byte("manifest"))}
	enrollment := []byte(fmt.Sprintf(`{"format":2,"namespace":"retirement","release":"fence","releaseUID":"origin","revision":1,"serviceAccount":"helper","serviceAccountUID":"sa-uid","caSHA256":"%s","selector":"fence.example/enrolled=yes","targets":[{"node":"node-a","nodeUID":"node-uid","bootID":"%s","hook":"retire-a","hookSHA256":"%s","admittedJobSHA256":"%s","admittedPodSHA256":"%s","graph":{"birth":"%s","objectSHA256":"%s","manifestSHA256":"%s"}}]}`,
		hash("ca"), boot, hash("hook"), hash("job"), hash("pod"), hash("birth"), hash("elf"), hash("manifest")))
	anchor := []byte(fmt.Sprintf(`{"format":1,"enrollmentSHA256":"%s","localNode":"node-a"}`, hash(string(enrollment))))
	format := `{"format":1,"phase":"%s","authoritySHA256":"%s","enrollmentSHA256":"%s","namespaceUID":"namespace-uid","namespace":"retirement","release":"fence","originReleaseUID":"origin","originRevision":1,"node":"node-a","nodeUID":"node-uid","bootID":"%s","birth":"%s","objectSHA256":"%s","manifestSHA256":"%s","previousSHA256":"%s","operationSHA256":"%s","closureSHA256":"%s","planSHA256":"","fleetSHA256":"","successorUID":"","successorRevision":0,"activationSHA256":""}`
	record := func(phase, previous, operation, closure string) []byte {
		return []byte(fmt.Sprintf(format, phase, hash(string(anchor)), hash(string(enrollment)), boot,
			hash("birth"), hash("elf"), hash("manifest"), previous, operation, closure))
	}
	current := record("ORIGIN_ACTIVE", "", "", "")
	next := record("PAUSED", hash(string(current)), hash("operation"), hash("closure"))
	return selectorTransitionInput{anchor, enrollment, current}, next, receipt
}

type transitionFixtureStore struct {
	t       *testing.T
	input   selectorTransitionInput
	state   uint64
	writes  int
	reads   int
	settles int
	locked  bool
	readFn  func(int) error
	writeFn func([]byte) error
	syncFn  func() error
	checkFn func() error
}

func (s *transitionFixtureStore) held() {
	s.t.Helper()
	if !s.locked {
		s.t.Fatal("callback outside modeled graph lock")
	}
}
func (s *transitionFixtureStore) read() (selectorTransitionInput, error) {
	s.held()
	s.reads++
	if s.readFn != nil {
		if err := s.readFn(s.reads); err != nil {
			return selectorTransitionInput{}, err
		}
	}
	return s.input.clone(), nil
}
func (s *transitionFixtureStore) persist(b []byte) error {
	s.held()
	s.writes++
	s.input.current = bytes.Clone(b)
	if s.writeFn != nil {
		return s.writeFn(b)
	}
	return nil
}
func (s *transitionFixtureStore) settle() error {
	s.held()
	s.settles++
	if s.syncFn != nil {
		return s.syncFn()
	}
	return nil
}
func (s *transitionFixtureStore) check() error {
	s.held()
	if s.checkFn != nil {
		return s.checkFn()
	}
	return nil
}
func (s *transitionFixtureStore) kernelState() (uint64, error) { s.held(); return s.state, nil }
func (s *transitionFixtureStore) run(ctx context.Context, graph enrolledGraphReceipt, next []byte) (selectorTransitionResult, error) {
	return executeSelectorTransition(ctx, graph, next, sha256.Sum256(next), s.read, s.persist, s.settle, s.check, s.kernelState)
}

func TestSelectorTransitionExactAndIdempotentDurableReadback(t *testing.T) {
	input, next, graph := transitionFixture()
	s := transitionFixtureStore{t: t, input: input, locked: true}
	got, err := s.run(t.Context(), graph, next)
	if err != nil || !got.attempted || !got.verified || got.already || got.digest != sha256.Sum256(next) ||
		s.writes != 1 || s.settles != 1 || s.reads != 3 {
		t.Fatalf("first: %+v err=%v store=%+v", got, err, s)
	}
	got, err = s.run(t.Context(), graph, next)
	if err != nil || got.attempted || !got.verified || !got.already || s.writes != 1 || s.settles != 2 {
		t.Fatalf("idempotent: %+v err=%v", got, err)
	}
	s.syncFn = func() error { return errors.New("durability unproven") }
	got, err = s.run(t.Context(), graph, next)
	if !errors.Is(err, errSelectorCommitUnknown) || got.verified || got.attempted || !got.already || s.writes != 1 {
		t.Fatalf("idempotence supplied false durability: %+v %v", got, err)
	}
}

func TestSelectorTransitionRefusesBeforeAnyPersistence(t *testing.T) {
	for _, name := range []string{"retired", "graph", "anchor", "selector", "drift", "path", "cancel"} {
		t.Run(name, func(t *testing.T) {
			input, next, graph := transitionFixture()
			s := transitionFixtureStore{t: t, input: input, locked: true}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "retired":
				s.state = retired
			case "graph":
				graph.birth[0]++
			case "anchor":
				s.input.anchor = append(s.input.anchor, ' ')
			case "selector":
				s.input.current = nil
			case "drift":
				s.readFn = func(n int) error {
					if n == 2 {
						s.input.anchor = append(s.input.anchor, ' ')
					}
					return nil
				}
			case "path":
				s.checkFn = func() error { return errors.New("path replaced") }
			case "cancel":
				cancel()
			}
			got, err := s.run(ctx, graph, next)
			if err == nil || got.verified || got.attempted || s.writes != 0 || s.settles != 0 {
				t.Fatalf("got %+v err=%v writes=%d", got, err, s.writes)
			}
		})
	}
}

func TestSelectorTransitionPostAttemptUnknownNeverRetriesOrRollsBack(t *testing.T) {
	for _, name := range []string{"persist", "sync", "readback", "mismatch", "anchor", "path", "cancel"} {
		t.Run(name, func(t *testing.T) {
			input, next, graph := transitionFixture()
			s := transitionFixtureStore{t: t, input: input, locked: true}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "persist":
				s.writeFn = func([]byte) error { return errors.New("replace returned error") }
			case "sync":
				s.syncFn = func() error { return errors.New("directory sync unknown") }
			case "readback":
				s.readFn = func(n int) error {
					if n == 3 {
						return errors.New("read failure")
					}
					return nil
				}
			case "mismatch":
				s.writeFn = func([]byte) error { s.input.current = []byte("torn"); return nil }
			case "anchor":
				s.writeFn = func([]byte) error { s.input.anchor = append(s.input.anchor, ' '); return nil }
			case "path":
				s.writeFn = func([]byte) error { s.checkFn = func() error { return errors.New("path replaced") }; return nil }
			case "cancel":
				s.writeFn = func([]byte) error { cancel(); return nil }
			}
			got, err := s.run(ctx, graph, next)
			if s.writes != 1 || s.reads != 3 || s.settles != 1 || !got.attempted {
				t.Fatalf("readback skipped or retried %+v err=%v store=%+v", got, err, s)
			}
			if name == "cancel" {
				if err != nil || !got.verified {
					t.Fatalf("verified durable write discarded due to late cancellation: %+v %v", got, err)
				}
			} else if !errors.Is(err, errSelectorCommitUnknown) || got.verified || got.digest != ([32]byte{}) {
				t.Fatalf("uncertain persistence claimed success %+v %v", got, err)
			}
		})
	}
}

func TestSelectorTransitionAndRetirementModelBothLockOrders(t *testing.T) {
	for _, originFirst := range []bool{true, false} {
		t.Run(fmt.Sprint(originFirst), func(t *testing.T) {
			input, next, graph := transitionFixture()
			s := transitionFixtureStore{t: t, input: input}
			var lock sync.Mutex
			retirementWrites := 0
			retire := func() {
				lock.Lock()
				defer lock.Unlock()
				// Model only: the actual retirement observer validates the
				// selector. A paused record rejects original retirement.
				if bytes.Equal(s.input.current, input.current) {
					s.state = retired
					retirementWrites++
				}
			}
			transition := func() {
				lock.Lock()
				defer lock.Unlock()
				s.locked = true
				defer func() { s.locked = false }()
				got, err := s.run(t.Context(), graph, next)
				if originFirst {
					if !errors.Is(err, ErrRetired) || got.verified || s.writes != 0 {
						t.Fatalf("retired graph transferred: %+v %v", got, err)
					}
				} else if err != nil || !got.verified {
					t.Fatalf("pause failed %+v %v", got, err)
				}
			}
			if originFirst {
				retire()
				transition()
			} else {
				transition()
				retire()
			}
			if (originFirst && retirementWrites != 1) || (!originFirst && retirementWrites != 0) {
				t.Fatal("unexpected modeled retirement")
			}
		})
	}
}

func TestSelectorTransitionWrapperCanceledBeforeHostAccess(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := 0
	got, err := transitionEnrolledSelector(ctx, "/does/not/exist", nil, []byte("next"), [32]byte{1},
		func() (selectorTransitionInput, error) { calls++; return selectorTransitionInput{}, nil },
		func([]byte) error { calls++; return nil }, func() error { calls++; return nil })
	if !errors.Is(err, context.Canceled) || got.verified || got.attempted || calls != 0 {
		t.Fatalf("unexpected work: %+v %v calls=%d", got, err, calls)
	}
}

func TestSelectorTransitionIncompleteInputsNeverCallCustody(t *testing.T) {
	for _, missing := range []string{"context", "read", "persist", "settle", "path", "state", "receipt", "acceptance"} {
		t.Run(missing, func(t *testing.T) {
			input, next, graph := transitionFixture()
			calls := 0
			ctx := t.Context()
			read := func() (selectorTransitionInput, error) { calls++; return input, nil }
			persist := func([]byte) error { calls++; return nil }
			settle := func() error { calls++; return nil }
			path := func() error { calls++; return nil }
			state := func() (uint64, error) { calls++; return 0, nil }
			accepted := sha256.Sum256(next)
			switch missing {
			case "context":
				ctx = nil
			case "read":
				read = nil
			case "persist":
				persist = nil
			case "settle":
				settle = nil
			case "path":
				path = nil
			case "state":
				state = nil
			case "receipt":
				graph = enrolledGraphReceipt{}
			case "acceptance":
				accepted[0]++
			}
			got, err := executeSelectorTransition(ctx, graph, next, accepted, read, persist, settle, path, state)
			if err == nil || got.verified || got.attempted || calls != 0 {
				t.Fatalf("invalid input caused work: %+v %v calls=%d", got, err, calls)
			}
		})
	}
}
