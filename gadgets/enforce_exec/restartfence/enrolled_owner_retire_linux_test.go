//go:build linux && fence_retirement_helper && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

func ownerEnrollment() fenceretire.StartupEnrollment {
	return fenceretire.StartupEnrollment{
		BootID: "903609d8-c786-407b-bcdf-6c00cb064325",
		Birth:  [32]byte{0xab, 1}, ObjectSHA256: [32]byte{0xcd, 2}, ManifestSHA256: [32]byte{0xef, 3},
		AuthoritySHA256: [32]byte{0x99, 4},
	}
}

func ownerMeasured() enrolledGraphReceipt {
	e := ownerEnrollment()
	return enrolledGraphReceipt{birth: graphGeneration(e.Birth), bootID: e.BootID,
		objectSHA256: e.ObjectSHA256, manifestSHA256: e.ManifestSHA256}
}

func ownerReceipt() RetirementReceipt {
	e := ownerEnrollment()
	return RetirementReceipt{Birth: e.Birth, BootID: e.BootID, ObjectSHA256: e.ObjectSHA256, ManifestSHA256: e.ManifestSHA256}
}

// ownerGraph is the rootless fake fence_state behind the real
// executeConfirmedRetirement gate, as the private retirement tests use.
type ownerGraph struct {
	state, readback uint64
	forceReadback   bool
	writes, reads   int
	writeErr        error
}

func (g *ownerGraph) apply(measured enrolledGraphReceipt) func(context.Context, func(context.Context) (enrolledGraphReceipt, error), func(context.Context) error) error {
	return func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
		return executeConfirmedRetirement(ctx, measured, confirm, func() error { return recheck(ctx) },
			func() error {
				g.writes++
				if g.writeErr != nil {
					return g.writeErr
				}
				g.state = retired
				return nil
			},
			func() (uint64, error) {
				g.reads++
				if g.forceReadback {
					return g.readback, nil
				}
				return g.state, nil
			})
	}
}

func ownerRead(context.Context) (fenceretire.StartupEnrollment, error) { return ownerEnrollment(), nil }

func allowRecheck(context.Context) error { return nil }

func TestOwnerRetireWritesReadsBackAndReturnsEnrolledReceipt(t *testing.T) {
	g := &ownerGraph{state: 7}
	rechecks := 0
	got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()), ownerRead,
		func(ctx context.Context) error {
			rechecks++
			if g.writes != 0 {
				t.Fatal("recheck ran after the write")
			}
			return nil
		})
	if err != nil || got != ownerReceipt() || g.state != retired || g.writes != 1 || g.reads != 1 || rechecks != 1 {
		t.Fatalf("owner retirement = %+v, %v; state %d, %d writes, %d reads, %d rechecks", got, err, g.state, g.writes, g.reads, rechecks)
	}
}

func TestOwnerRetireRecheckErrorRefusesWithoutWrite(t *testing.T) {
	deny := errors.New("request deleted or changed")
	g := &ownerGraph{state: 7}
	got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()), ownerRead,
		func(context.Context) error { return deny })
	if !errors.Is(err, deny) || got != (RetirementReceipt{}) || g.state != 7 || g.writes != 0 || g.reads != 0 {
		t.Fatalf("recheck error = %+v, %v; state %d, %d writes", got, err, g.state, g.writes)
	}
	if errors.Is(err, ErrGraphLocked) {
		t.Fatalf("recheck refusal reported as lock contention: %v", err)
	}
}

func TestOwnerRetireEnrollmentMismatchRefusesWithoutWrite(t *testing.T) {
	for _, field := range []struct {
		name   string
		change func(*fenceretire.StartupEnrollment)
	}{
		{"birth", func(e *fenceretire.StartupEnrollment) { e.Birth[0] ^= 1 }},
		{"boot", func(e *fenceretire.StartupEnrollment) { e.BootID = "a03609d8-c786-407b-bcdf-6c00cb064325" }},
		{"object", func(e *fenceretire.StartupEnrollment) { e.ObjectSHA256[0] ^= 1 }},
		{"manifest", func(e *fenceretire.StartupEnrollment) { e.ManifestSHA256[0] ^= 1 }},
		{"empty", func(e *fenceretire.StartupEnrollment) { *e = fenceretire.StartupEnrollment{} }},
	} {
		t.Run(field.name, func(t *testing.T) {
			g := &ownerGraph{state: 7}
			rechecks := 0
			got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()),
				func(context.Context) (fenceretire.StartupEnrollment, error) {
					e := ownerEnrollment()
					field.change(&e)
					return e, nil
				}, func(context.Context) error { rechecks++; return nil })
			if !errors.Is(err, errEnrolledGraphIdentity) || got != (RetirementReceipt{}) || g.state != 7 || g.writes != 0 || rechecks != 0 {
				t.Fatalf("mismatch = %+v, %v; state %d, %d writes, %d rechecks", got, err, g.state, g.writes, rechecks)
			}
		})
	}
}

func TestOwnerRetireEnrollmentReadFailureRefusesWithoutWrite(t *testing.T) {
	broken := fmt.Errorf("anchor unreadable: %w", unix.EWOULDBLOCK)
	g := &ownerGraph{state: 7}
	got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()),
		func(context.Context) (fenceretire.StartupEnrollment, error) {
			return fenceretire.StartupEnrollment{}, broken
		},
		allowRecheck)
	if !errors.Is(err, broken) || got != (RetirementReceipt{}) || g.state != 7 || g.writes != 0 {
		t.Fatalf("enrollment read failure = %+v, %v; state %d, %d writes", got, err, g.state, g.writes)
	}
	if errors.Is(err, ErrGraphLocked) {
		t.Fatalf("failure under the held lock reported as contention: %v", err)
	}
}

func TestOwnerRetireNonRetiredReadbackIsErrorWithoutReceipt(t *testing.T) {
	for _, value := range []uint64{0, 1, retired - 1} {
		g := &ownerGraph{state: 7, forceReadback: true, readback: value}
		got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()), ownerRead, allowRecheck)
		if err == nil || got != (RetirementReceipt{}) || g.writes != 1 || g.reads != 1 {
			t.Fatalf("readback %d = %+v, %v; %d writes, %d reads", value, got, err, g.writes, g.reads)
		}
	}
}

func TestOwnerRetireWriteFailureIsErrorWithoutReceipt(t *testing.T) {
	g := &ownerGraph{state: 7, writeErr: unix.EPERM}
	got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()), ownerRead, allowRecheck)
	if !errors.Is(err, unix.EPERM) || got != (RetirementReceipt{}) || g.reads != 0 {
		t.Fatalf("write failure = %+v, %v; %d reads", got, err, g.reads)
	}
	if errors.Is(err, ErrGraphLocked) {
		t.Fatalf("write failure reported as contention: %v", err)
	}
}

func TestOwnerRetireAlreadyRetiredIsIdempotentWithReadback(t *testing.T) {
	g := &ownerGraph{state: retired}
	for range 2 {
		got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()), ownerRead, allowRecheck)
		if err != nil || got != ownerReceipt() || g.state != retired {
			t.Fatalf("already retired = %+v, %v; state %d", got, err, g.state)
		}
	}
	if g.writes != 2 || g.reads != 2 {
		t.Fatalf("idempotent retirement skipped write or readback: %d writes, %d reads", g.writes, g.reads)
	}
}

func TestOwnerRetireHeldParentLockIsGraphLockedWithoutBlocking(t *testing.T) {
	base := t.TempDir()
	holder, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	waiter, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = waiter.Close() })
	if err := flockPinParent(holder, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Flock(int(holder.Fd()), unix.LOCK_UN) })

	reads, rechecks := 0, 0
	done := make(chan struct{})
	var got RetirementReceipt
	go func() {
		defer close(done)
		got, err = retireDesignatedByOwner(t.Context(),
			func(context.Context, func(context.Context) (enrolledGraphReceipt, error), func(context.Context) error) error {
				// The same non-blocking flock and wrapping the retire backend uses.
				if err := flockPinParent(waiter, true); err != nil {
					return fmt.Errorf("lock fence parent: %w", err)
				}
				return errors.New("held lock was acquired")
			},
			func(context.Context) (fenceretire.StartupEnrollment, error) { reads++; return ownerEnrollment(), nil },
			func(context.Context) error { rechecks++; return nil })
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("owner retirement blocked on a held parent lock")
	}
	if !errors.Is(err, ErrGraphLocked) || !errors.Is(err, unix.EWOULDBLOCK) || got != (RetirementReceipt{}) || reads != 0 || rechecks != 0 {
		t.Fatalf("held lock = %+v, %v; %d reads, %d rechecks", got, err, reads, rechecks)
	}
}

func TestOwnerRetireContentionAfterConfirmationIsNotGraphLocked(t *testing.T) {
	g := &ownerGraph{state: 7}
	busy := fmt.Errorf("authority source busy: %w", unix.EWOULDBLOCK)
	got, err := retireDesignatedByOwner(t.Context(), g.apply(ownerMeasured()), ownerRead,
		func(context.Context) error { return busy })
	if !errors.Is(err, busy) || errors.Is(err, ErrGraphLocked) || got != (RetirementReceipt{}) || g.writes != 0 {
		t.Fatalf("post-confirmation EWOULDBLOCK = %+v, %v; %d writes", got, err, g.writes)
	}
}

func TestOwnerRetireCancellationBeforeCommitPointWritesNothing(t *testing.T) {
	t.Run("before entry", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		applied := false
		got, err := retireDesignatedByOwner(ctx,
			func(context.Context, func(context.Context) (enrolledGraphReceipt, error), func(context.Context) error) error {
				applied = true
				return nil
			}, ownerRead, allowRecheck)
		if !errors.Is(err, context.Canceled) || applied || got != (RetirementReceipt{}) {
			t.Fatalf("canceled entry = %+v, %v; applied %v", got, err, applied)
		}
	})
	t.Run("during enrollment read", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		g := &ownerGraph{state: 7}
		got, err := retireDesignatedByOwner(ctx, g.apply(ownerMeasured()),
			func(context.Context) (fenceretire.StartupEnrollment, error) { cancel(); return ownerEnrollment(), nil },
			allowRecheck)
		if !errors.Is(err, context.Canceled) || got != (RetirementReceipt{}) || g.state != 7 || g.writes != 0 {
			t.Fatalf("canceled during read = %+v, %v; state %d, %d writes", got, err, g.state, g.writes)
		}
	})
	t.Run("during recheck", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		g := &ownerGraph{state: 7}
		got, err := retireDesignatedByOwner(ctx, g.apply(ownerMeasured()), ownerRead,
			func(context.Context) error { cancel(); return nil })
		if !errors.Is(err, context.Canceled) || got != (RetirementReceipt{}) || g.state != 7 || g.writes != 0 {
			t.Fatalf("canceled during recheck = %+v, %v; state %d, %d writes", got, err, g.state, g.writes)
		}
	})
}

func TestOwnerRetireRejectsMissingInputsWithoutEffects(t *testing.T) {
	g := &ownerGraph{state: 7}
	apply := g.apply(ownerMeasured())
	for name, call := range map[string]func() (RetirementReceipt, error){
		"context": func() (RetirementReceipt, error) {
			var nilCtx context.Context
			return retireDesignatedByOwner(nilCtx, apply, ownerRead, allowRecheck)
		},
		"apply": func() (RetirementReceipt, error) {
			return retireDesignatedByOwner(t.Context(), nil, ownerRead, allowRecheck)
		},
		"read": func() (RetirementReceipt, error) {
			return retireDesignatedByOwner(t.Context(), apply, nil, allowRecheck)
		},
		"recheck": func() (RetirementReceipt, error) { return retireDesignatedByOwner(t.Context(), apply, ownerRead, nil) },
	} {
		got, err := call()
		if !errors.Is(err, errRetirementConfirmation) || got != (RetirementReceipt{}) || g.writes != 0 || g.state != 7 {
			t.Fatalf("missing %s = %+v, %v; %d writes", name, got, err, g.writes)
		}
	}
}

func TestOwnerRetireNeverAttestsIfBackendSkipsConfirmOrRecheck(t *testing.T) {
	t.Run("no confirm", func(t *testing.T) {
		got, err := retireDesignatedByOwner(t.Context(),
			func(ctx context.Context, _ func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
				return recheck(ctx)
			}, ownerRead, allowRecheck)
		if !errors.Is(err, errRetirementConfirmation) || got != (RetirementReceipt{}) {
			t.Fatalf("backend skipped confirm: %+v, %v", got, err)
		}
	})
	t.Run("no recheck", func(t *testing.T) {
		got, err := retireDesignatedByOwner(t.Context(),
			func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), _ func(context.Context) error) error {
				_, err := confirm(ctx)
				return err
			}, ownerRead, allowRecheck)
		if !errors.Is(err, errRetirementConfirmation) || got != (RetirementReceipt{}) {
			t.Fatalf("backend skipped recheck: %+v, %v", got, err)
		}
	})
	t.Run("nil held context", func(t *testing.T) {
		reads := 0
		got, err := retireDesignatedByOwner(t.Context(),
			func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
				var held context.Context
				if _, err := confirm(held); err != nil {
					return err
				}
				return recheck(ctx)
			}, func(context.Context) (fenceretire.StartupEnrollment, error) { reads++; return ownerEnrollment(), nil }, allowRecheck)
		if !errors.Is(err, errRetirementConfirmation) || got != (RetirementReceipt{}) || reads != 0 {
			t.Fatalf("nil held context = %+v, %v; %d reads", got, err, reads)
		}
	})
	t.Run("incomplete enrollment", func(t *testing.T) {
		got, err := retireDesignatedByOwner(t.Context(),
			func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
				if _, err := confirm(ctx); err != nil {
					return err
				}
				return recheck(ctx)
			}, func(context.Context) (fenceretire.StartupEnrollment, error) {
				e := ownerEnrollment()
				e.BootID = ""
				return e, nil
			}, allowRecheck)
		if !errors.Is(err, errRetirementConfirmation) || got != (RetirementReceipt{}) {
			t.Fatalf("backend accepted incomplete enrollment: %+v, %v", got, err)
		}
	})
}

// The exported entry binds the fixed root and enrollment reader. Here the
// recheck always refuses, so no environment can reach a write.
func TestOwnerRetireExportedEntryFailsClosedWithRefusingRecheck(t *testing.T) {
	deny := errors.New("not authorized in test")
	got, err := RetireDesignatedByOwner(t.Context(), func(context.Context) error { return deny })
	if err == nil || got != (RetirementReceipt{}) {
		t.Fatalf("exported entry with refusing recheck = %+v, %v", got, err)
	}
	// A nil recheck is refused before any graph access in every environment.
	if got, err := RetireDesignatedByOwner(t.Context(), nil); !errors.Is(err, errRetirementConfirmation) || got != (RetirementReceipt{}) {
		t.Fatalf("exported entry with nil recheck = %+v, %v", got, err)
	}
}

func TestOwnerRetireNeverAttestsIfBackendSwallowsRecheckRefusal(t *testing.T) {
	deny := errors.New("request deleted")
	got, err := retireDesignatedByOwner(t.Context(),
		func(ctx context.Context, confirm func(context.Context) (enrolledGraphReceipt, error), recheck func(context.Context) error) error {
			if _, err := confirm(ctx); err != nil {
				return err
			}
			_ = recheck(ctx)
			return nil
		}, ownerRead, func(context.Context) error { return deny })
	if !errors.Is(err, errRetirementConfirmation) || got != (RetirementReceipt{}) {
		t.Fatalf("backend swallowed recheck refusal: %+v, %v", got, err)
	}
}

func TestOwnerRetireOtherFailureBeforeConfirmationIsNotGraphLocked(t *testing.T) {
	for _, cause := range []error{
		fmt.Errorf("existing enrolled fence is absent: %w", unix.ENOENT),
		errEnrolledGraphIdentity,
		fmt.Errorf("lock fence parent: %w", unix.EBADF),
	} {
		got, err := retireDesignatedByOwner(t.Context(),
			func(context.Context, func(context.Context) (enrolledGraphReceipt, error), func(context.Context) error) error {
				return cause
			}, ownerRead, allowRecheck)
		if !errors.Is(err, cause) || errors.Is(err, ErrGraphLocked) || got != (RetirementReceipt{}) {
			t.Fatalf("pre-confirmation %v = %+v, %v", cause, got, err)
		}
	}
}
