// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestTransitionCoverage(t *testing.T) {
	for _, tt := range []struct {
		name string
		rows []observation
		want bool
	}{
		{"bracket without overlap across batches", []observation{{Batch: 1, Start: 1, End: 9}, {Batch: 2, Start: 21, End: 30}}, false},
		{"ends at action start", []observation{{Start: 1, End: 10}}, false},
		{"starts at action end", []observation{{Start: 20, End: 30}}, false},
		{"within action", []observation{{Start: 11, End: 12}}, true},
		{"spans action", []observation{{Start: 1, End: 30}}, false},
		{"overlaps start", []observation{{Start: 1, End: 11}}, false},
		{"overlaps end", []observation{{Start: 19, End: 30}}, false},
		{"matches action", []observation{{Start: 10, End: 20}}, true},
		{"starts at action start", []observation{{Start: 10, End: 12}}, true},
		{"ends at action end", []observation{{Start: 18, End: 20}}, true},
		{"straddler before contained interval", []observation{{Start: 1, End: 11}, {Start: 11, End: 12}}, true},
		{"zero timestamp", []observation{{Start: 0, End: 30}}, false},
		{"empty interval", []observation{{Start: 15, End: 15}}, false},
		{"reversed interval", []observation{{Start: 18, End: 12}}, false},
		{"retains contained interval past later observations", []observation{{Start: 11, End: 12}, {Start: 21, End: 30}}, true},
		{"one interval spans action, next follows", []observation{{Start: 1, End: 30}, {Start: 31, End: 40}}, true},
		{"consecutive intervals straddle both bounds", []observation{{Start: 1, End: 11}, {Start: 12, End: 30}}, true},
		{"straddles start, next starts after end", []observation{{Start: 1, End: 11}, {Start: 21, End: 30}}, true},
		{"ends before start, next straddles end", []observation{{Start: 1, End: 9}, {Start: 12, End: 30}}, true},
		{"touching bounds without overlap across batches", []observation{{Batch: 1, Start: 1, End: 10}, {Batch: 2, Start: 20, End: 30}}, false},
		{"action in the gap within one batch", []observation{{Batch: 1, Start: 1, End: 9}, {Batch: 1, Start: 21, End: 30}}, true},
		{"touching bounds within one batch", []observation{{Batch: 1, Start: 1, End: 10}, {Batch: 1, Start: 20, End: 30}}, true},
		{"straddles start across batches", []observation{{Batch: 1, Start: 1, End: 11}, {Batch: 2, Start: 21, End: 30}}, true},
		{"overlapping consecutive intervals", []observation{{Start: 1, End: 15}, {Start: 12, End: 30}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got transitionObservation
			for _, r := range tt.rows {
				got.observe(r, 10)
			}
			if got.covers(10, 20) != tt.want {
				t.Fatalf("observation=%+v want covered=%t", got, tt.want)
			}
		})
	}
}

func TestTransitionRejectsInvalidActionAndUnpublishedStart(t *testing.T) {
	var got transitionObservation
	got.observe(observation{Start: 11, End: 12}, 0)
	if got.covers(10, 20) {
		t.Fatal("accepted an interval before action start publication")
	}
	got.observe(observation{Start: 11, End: 12}, 10)
	for _, bounds := range [][2]uint64{{0, 20}, {10, 10}, {20, 10}} {
		if got.covers(bounds[0], bounds[1]) {
			t.Fatalf("accepted invalid action bounds %v", bounds)
		}
	}
}

// On m6i.xlarge an owner-kill action takes 0.15-0.3 ms while one exec sample
// takes longer, so no sample starts and ends inside it. Two consecutive
// samples with checked verdicts that bracket it, one of them in flight
// during the action, are the evidence.
func TestTransitionAcceptsSubSampleActionBetweenConsecutiveSamples(t *testing.T) {
	const action = 1_000_000_000
	for _, tt := range []struct {
		name       string
		rows       []observation
		start, end uint64
	}{
		{"sample in flight across the action", []observation{
			{Start: action - 100_000, End: action + 350_000}, {Start: action + 360_000, End: action + 800_000},
		}, action, action + 200_000},
		// AL2023 6.12 run: an 80 us action fell in a 208 us gap between the
		// denied and allowed samples of one batch.
		{"action between two samples of one batch", []observation{
			{Batch: 11, Sample: 1, Target: "denied", Start: action - 260_940, End: action - 62_560},
			{Batch: 11, Sample: 1, Target: "allowed", Start: action + 145_719, End: action + 294_444},
		}, action, action + 80_394},
		{"next sample starts inside the action", []observation{
			{Start: action - 450_000, End: action - 10_000}, {Start: action + 5_000, End: action + 440_000},
		}, action, action + 250_000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got transitionObservation
			for _, r := range tt.rows {
				got.observe(r, tt.start)
			}
			if !got.covers(tt.start, tt.end) {
				t.Fatalf("sub-sample action [%d,%d] not covered by %+v", tt.start, tt.end, tt.rows)
			}
		})
	}
}

func TestTransitionBracketNeedsRecordStartedBeforePublishedAction(t *testing.T) {
	var got transitionObservation
	got.observe(observation{Start: 1, End: 11}, 10)
	// Observed before the action start was visible: it cannot become the
	// first interval after the start, nor the record before a later one.
	got.observe(observation{Start: 12, End: 30}, 0)
	got.observe(observation{Start: 31, End: 40}, 10)
	if got.covers(10, 20) {
		t.Fatalf("bracketed with a record that started after the action: %+v", got)
	}
}

// A bracket is evidence only for a sub-sample action: a long action, or a
// probe idle between two samples, must be covered by a contained sample.
func TestTransitionBracketIsBoundedBySubSampleCap(t *testing.T) {
	const action = 1_000_000_000
	for _, tt := range []struct {
		name       string
		rows       []observation
		start, end uint64
		want       bool
	}{
		{"100 ms action with the probe stalled after a straddling sample", []observation{
			{Batch: 1, Start: action - 100_000, End: action + 200_000}, {Batch: 1, Start: action + 100_500_000, End: action + 100_900_000},
		}, action, action + 100_000_000, false},
		{"short action in a 2 ms idle gap within one batch", []observation{
			{Batch: 1, Start: action - 2_400_000, End: action - 1_900_000}, {Batch: 1, Start: action + 200_000, End: action + 600_000},
		}, action, action + 100_000, false},
		{"action just over the cap, sample in flight", []observation{
			{Batch: 1, Start: action - 100_000, End: action + 1_100_000}, {Batch: 1, Start: action + 1_150_000, End: action + 1_500_000},
		}, action, action + bracketCapNS + 1, false},
		{"action at the cap, sample in flight", []observation{
			{Batch: 1, Start: action - 100_000, End: action + 1_100_000}, {Batch: 1, Start: action + 1_150_000, End: action + 1_500_000},
		}, action, action + bracketCapNS, true},
		{"gap at the cap within one batch", []observation{
			{Batch: 1, Start: action - 500_000, End: action - 400_000}, {Batch: 1, Start: action + 600_000, End: action + 900_000},
		}, action, action + 100_000, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got transitionObservation
			for _, r := range tt.rows {
				got.observe(r, tt.start)
			}
			if got.covers(tt.start, tt.end) != tt.want {
				t.Fatalf("action [%d,%d] rows %+v want covered=%t", tt.start, tt.end, tt.rows, tt.want)
			}
		})
	}
}
