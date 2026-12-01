// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

// transitionObservation keeps the first ordered raw interval starting at or
// after the published action start, and the raw interval just before it in
// the same probe stream. Keeping two bounds memory without blocking probes.
//
// A transition is covered when that first interval lies within the action, or
// when the two consecutive intervals bracket the action. An action shorter
// than one exec sample (0.08-0.3 ms on AL2023 VMs and m6i) cannot contain a
// whole sample, but it cannot hide between two consecutive samples either:
// the probe made no other exec attempt between them, and batchObserved checks
// both verdicts under the transition policy. Holding the action open for one
// sample instead would only add post-action samples to the window and prove
// nothing about the transition itself.
//
// The action may fall entirely in the gap between the two samples only when
// both belong to one batch: within a batch the probe runs its exec loop on
// its own, so the gap is its own bookkeeping. Between batches it waits for
// the controller's next request and may idle, so there one of the two
// samples must have been in flight during the action.
//
// A bracket is evidence only for a sub-sample action: both the action and the
// gap between the two samples must be at most bracketCapNS. Otherwise the
// probe could have been stalled through a long action, and a contained sample
// is required as before. The measured AL2023 bracketed actions are at most
// 0.4 ms and their gaps at most 0.2 ms.
//
// Publication may race one observation and conservatively miss coverage; it
// cannot fabricate coverage, and qualification then fails rather than retries.
// bracketCapNS bounds both the action and the gap of a bracket (1 ms).
// validate_results.py mirrors it as BRACKET_CAP_NS.
const bracketCapNS = 1_000_000

type transitionObservation struct {
	prev, before, after observation
}

func (o *transitionObservation) observe(r observation, actionStart uint64) {
	if o.after.End == 0 && actionStart != 0 && r.Start >= actionStart && r.End > r.Start {
		o.before, o.after = o.prev, r
	}
	o.prev = r
}

func (o transitionObservation) covers(start, end uint64) bool {
	a, b := o.after, o.before
	if start == 0 || start >= end || a.Start < start || a.End <= a.Start {
		return false
	}
	if a.End <= end {
		return true
	}
	return end-start <= bracketCapNS && b.Start != 0 && b.Start < start && b.Start < b.End && b.End <= a.Start &&
		a.Start-b.End <= bracketCapNS && (b.End > start || a.Start < end || b.Batch == a.Batch)
}
