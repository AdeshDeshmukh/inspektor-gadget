// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package ebpfoperator

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestNewCollectionSerializedDoesNotOverlap(t *testing.T) {
	var inside, maxInside, calls atomic.Int32
	orig := loadCollection
	t.Cleanup(func() { loadCollection = orig })
	loadCollection = func(*ebpf.CollectionSpec, ebpf.CollectionOptions) (*ebpf.Collection, error) {
		n := inside.Add(1)
		for {
			m := maxInside.Load()
			if n <= m || maxInside.CompareAndSwap(m, n) {
				break
			}
		}
		// Stay inside long enough for the other loads to try to enter.
		time.Sleep(20 * time.Millisecond)
		inside.Add(-1)
		calls.Add(1)
		return nil, nil
	}

	const loads = 4
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range loads {
		wg.Go(func() {
			<-start
			if _, err := newCollectionSerialized(nil, ebpf.CollectionOptions{}); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()

	if got := calls.Load(); got != loads {
		t.Fatalf("loads: got %d, want %d", got, loads)
	}
	if got := maxInside.Load(); got != 1 {
		t.Fatalf("loads inside at the same time: got %d, want 1", got)
	}
}

func TestNewCollectionSerializedUnlocksAfterPanic(t *testing.T) {
	orig := loadCollection
	t.Cleanup(func() { loadCollection = orig })
	loadCollection = func(*ebpf.CollectionSpec, ebpf.CollectionOptions) (*ebpf.Collection, error) {
		panic("load failed")
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = newCollectionSerialized(nil, ebpf.CollectionOptions{})
	}()

	if !collectionLoadMu.TryLock() {
		// Release it so that later tests do not hang.
		collectionLoadMu.Unlock()
		t.Fatal("collectionLoadMu is still held after a panic in the load")
	}
	collectionLoadMu.Unlock()
}
