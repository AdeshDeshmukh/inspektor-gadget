// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

// transitionObservation keeps the first ordered raw interval starting at or
// after the published action start, and the raw interval just before it in
// the same probe stream. Keeping two bounds memory without blocking probes.
//
// A transition is covered when that first interval lies within the action, or
// when the two consecutive intervals bracket the action and one of them was in
// flight during it. An action shorter than one exec sample (0.15-0.3 ms on
// m6i) cannot contain a whole sample, but it cannot hide between two
// consecutive samples either: the probe made no other exec attempt between
// them, and batchObserved checks both verdicts under the transition policy.
// Holding the action open for one sample instead would only add post-action
// samples to the window and prove nothing about the transition itself.
// Requiring an in-flight sample rejects an action that fell entirely in the
// gap between samples, where the probe may have been stalled (for example on
// output) rather than attempting execs.
//
// Publication may race one observation and conservatively miss coverage; it
// cannot fabricate coverage, and qualification then fails rather than retries.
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
	return b.Start != 0 && b.Start < start && b.Start < b.End && b.End <= a.Start &&
		(b.End > start || a.Start < end)
}
