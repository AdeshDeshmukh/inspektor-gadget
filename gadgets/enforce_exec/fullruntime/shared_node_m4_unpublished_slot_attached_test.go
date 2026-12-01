// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestSharedNodeM4UnpublishedSlotReuseAttached (IG #54, on the product
// diagnostic twin g19pkgpubf128 = product q(128,32) +
// -DSE_PRODUCT_DIAGNOSTIC_TWIN=1 -DENFORCE_EXEC_POOL_OPAQUE_PUBLISH_FAULT_DIAGNOSTIC=1,
// built outside the repo's product-only build-product.sh): exercises
// unpublished binding removal across Go-only rounds, kernel-undone first-publish
// fault points 1/2/3, concurrent two-slot unpublished bindings, and subsequent
// enforced Strict container publication and recycle on the same slots.
//
// Environment (isolated exact-kernel VM, root, initial pid/time namespaces):
//
//	IG_SHARED_M4_OBJECT          the diagnostic twin g19pkgpubf128
//	IG_SHARED_M4_CGROUP_ROOT     dedicated parent cgroup (basename ig15-g019-m4-*)
//	IG_SHARED_M4_HANDLER_SYMBOL  as for M4 (falls back to the M3 variable)
func TestSharedNodeM4UnpublishedSlotReuseAttached(t *testing.T) {
	e := sharedM4Start(t)
	if got := e.node.config.Profile.Bindings; got != 2 {
		t.Fatalf("twin has %d bindings, want 2", got)
	}
	fault := e.mapOf("opaque_real_publish_fault")
	arm := func(point uint32) {
		if err := fault.Update(uint32(0), point, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	baselineObjects := e.liveObjects()
	removed := map[uint64]string{}
	n := 0
	newInit := func(name string) *sharedPipeInit {
		n++
		label := fmt.Sprintf("%s%d", name, n)
		return startSharedPipeInit(t, e.cgroup(label), "ig15-g019-m4-ig54-"+label)
	}
	slotFree := func(slot uint32) bool {
		e.node.mu.Lock()
		defer e.node.mu.Unlock()
		return e.node.host.scopeSlots[slot] == nil
	}
	scopeHeld := func(ino uint64) bool {
		e.node.mu.Lock()
		defer e.node.mu.Unlock()
		return e.node.scopes[ino] != nil
	}
	orphans := func() int {
		e.cmd.mu.Lock()
		defer e.cmd.mu.Unlock()
		return len(e.cmd.orphans)
	}
	epochClear := func(slot uint32) error {
		raw, err := e.mapOf("se_epoch_bank").LookupBytes(slot)
		if err != nil {
			return err
		}
		for _, b := range raw {
			if b != 0 {
				return fmt.Errorf("se_epoch_bank[%d] = %x", slot, raw)
			}
		}
		var k [16]byte
		var v uint32
		it := e.mapOf("se_epoch_index").Iterate()
		for it.Next(&k, &v) {
			if v == slot {
				return fmt.Errorf("se_epoch_index %x -> bank %d", k, v)
			}
		}
		return it.Err()
	}
	routeIndexClean := func() error {
		var k, v uint64
		it := e.mapOf("se_route_index").Iterate()
		var bad []string
		for it.Next(&k, &v) {
			if name, ok := removed[k]; ok {
				bad = append(bad, fmt.Sprintf("%s(cgroup %d)->%x", name, k, v))
			}
		}
		if err := it.Err(); err != nil {
			return err
		}
		if len(bad) > 0 {
			return fmt.Errorf("se_route_index keeps removed cgroups: %v", bad)
		}
		return nil
	}
	checkHealth := func(step string) {
		t.Helper()
		if err := e.node.liveHealthFault(); err != nil {
			t.Fatalf("%s: liveHealthFault: %v", step, err)
		}
		if err := e.node.Degraded(e.gc); err != nil {
			t.Fatalf("%s: Degraded: %v", step, err)
		}
		// On a qualification (non-product) live node, Ready is exactly
		// ErrSharedNativeUnavailable when every health input is clean.
		if err := e.node.Ready(e.gc); !errors.Is(err, ErrSharedNativeUnavailable) || strings.Contains(err.Error(), "\n") {
			t.Fatalf("%s: Ready = %v, want only ErrSharedNativeUnavailable", step, err)
		}
		if o := orphans(); o != 0 {
			t.Fatalf("%s: %d commander orphans", step, o)
		}
		if err := routeIndexClean(); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	finishRecycle := func(tag string, slot, inc uint32) {
		t.Helper()
		start := time.Now()
		for deadline := time.Now().Add(30 * time.Second); !slotFree(slot); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				st, _ := e.pub.adoptionStatus(slot)
				t.Fatalf("%s: slot %d not recycled: status %+v anchor %+v health %v", tag, slot, st, e.anchor(slot), e.node.liveHealthFault())
			}
		}
		if a := e.anchor(slot); a.State.Phase != 0 {
			t.Fatalf("%s: anchor after recycle %+v", tag, a)
		}
		if err := epochClear(slot); err != nil {
			t.Fatalf("%s: after recycle: %v", tag, err)
		}
		t.Logf("%s slot %d: adopted, r0=0 r1000=126, withdraw+recycle OK in %s (incarnation %d)",
			tag, slot, time.Since(start).Round(10*time.Millisecond), inc)
	}

	// Failed first publish at injected fault point, followed by Remove.
	failedFirst := func(point uint32, want int) uint32 {
		t.Helper()
		init := newInit(fmt.Sprintf("fault-p%d-", point))
		s := e.bind(init)
		slot := s.Inspect().RouteSlot
		if want >= 0 && slot != uint32(want) {
			t.Fatalf("point %d: bound slot %d, want %d", point, slot, want)
		}
		before := e.anchor(slot).State.Incarnation
		arm(point)
		_, err := s.Publish(e.ctx, sharedM4Strict(fmt.Sprintf("fault%d", point)))
		arm(0)
		if err == nil || !strings.Contains(err.Error(), "retryable") {
			t.Fatalf("point %d: publish %v, want retryable", point, err)
		}
		if _, err := e.cmd.route(slot); !errors.Is(err, ErrSharedRouteFree) {
			t.Fatalf("point %d: route %v, want FREE", point, err)
		}
		a := e.anchor(slot)
		if err := s.Remove(e.ctx, 0); err != nil {
			t.Fatalf("point %d: Remove: %v", point, err)
		}
		if !slotFree(slot) || scopeHeld(init.ino) {
			t.Fatalf("point %d: after Remove slot %d free %v, scope retained %v", point, slot, slotFree(slot), scopeHeld(init.ino))
		}
		if r := e.anchor(slot); r.State.Phase != 0 {
			t.Fatalf("point %d: anchor after Remove %+v", point, r)
		}
		if got := e.liveObjects(); got != baselineObjects {
			t.Fatalf("point %d: %d live objects, want %d", point, got, baselineObjects)
		}
		if err := epochClear(slot); err != nil {
			t.Fatalf("point %d: epoch: %v", point, err)
		}
		init.stop()
		sharedM4KillCgroup(init.path)
		e.waitEmpty(init.path)
		removed[init.ino] = fmt.Sprintf("fault-p%d", point)
		t.Logf("point %d slot %d: retryable refusal, route FREE (incarnation %d -> %d), Remove ok, slot free, epoch cell clear",
			point, slot, before, a.State.Incarnation)
		return slot
	}

	// Normal container on slot `want`: publish, adopt, enforce, Remove and recycle.
	enforced := func(tag string, want int) {
		t.Helper()
		init := newInit("ok-" + tag + "-")
		s := e.bind(init)
		slot := s.Inspect().RouteSlot
		if want >= 0 && slot != uint32(want) {
			t.Fatalf("%s: bound slot %d, want %d", tag, slot, want)
		}
		if _, err := s.Publish(e.ctx, sharedM4Strict("ok"+tag)); err != nil {
			t.Fatalf("%s: publish: %v", tag, err)
		}
		st, a := e.adoptState(slot), e.anchor(slot)
		if st.Adopted != 1 || a.Adopting != 0 || a.State.Cgroup != init.ino || a.State.Phase != 2 || a.State.Class != 2 {
			t.Fatalf("%s: adopt %+v anchor %+v", tag, st, a)
		}
		if v := init.smoke(t, e.ctx); v != "r0=0 r1000=126" {
			t.Fatalf("%s: verdict %q", tag, v)
		}
		inc := a.State.Incarnation
		if err := s.Remove(e.ctx, 1); err != nil {
			t.Fatalf("%s: Remove: %v", tag, err)
		}
		init.stop()
		sharedM4KillCgroup(init.path)
		e.waitEmpty(init.path)
		removed[init.ino] = "ok-" + tag
		finishRecycle(tag, slot, inc)
	}

	// Go-only unpublished rounds (> Bindings = 2): pure Bind -> Remove and
	// Bind -> D1 argv Compile refusal -> Remove.
	for r := 1; r <= 6; r++ {
		init := newInit("goonly-")
		s := e.bind(init)
		slot := s.Inspect().RouteSlot
		if r%2 == 1 {
			p := sharedM4Policy(fmt.Sprintf("argv%d", r), "1", fullpolicy.Enforce, fullpolicy.Allow)
			p.Rules[0].Target.Argv = &fullpolicy.Argv{Contains: []string{"needle"}}
			if _, err := s.Compile(SharedBindingPolicy{Source: p, Container: "argv"}); !errors.Is(err, ErrSharedPredicateUnsupported) {
				t.Fatalf("round %d: compile %v", r, err)
			}
		}
		if err := s.Remove(e.ctx, 0); err != nil {
			t.Fatalf("round %d: Remove: %v", r, err)
		}
		if !slotFree(slot) || scopeHeld(init.ino) {
			t.Fatalf("round %d: slot %d free %v scope %v", r, slot, slotFree(slot), scopeHeld(init.ino))
		}
		init.stop()
		sharedM4KillCgroup(init.path)
		e.waitEmpty(init.path)
		removed[init.ino] = "goonly"
	}
	checkHealth("after Go-only unpublished rounds")

	// Kernel publish undo paths on slot 0: fault point 1 -> enforced ->
	// fault point 2 -> enforced -> fault point 3 -> enforced.
	slot := failedFirst(1, 0)
	enforced("b1", int(slot))
	failedFirst(2, int(slot))
	enforced("b2", int(slot))
	failedFirst(3, int(slot))
	enforced("b3", int(slot))
	checkHealth("after fault-point reuse rounds")

	// Two concurrent unpublished bindings (slots 0 and 1, one after a fault-2
	// publish refusal), then two enforced containers at once.
	x, y := newInit("pair-x-"), newInit("pair-y-")
	sx, sy := e.bind(x), e.bind(y)
	slots := map[uint32]bool{sx.Inspect().RouteSlot: true, sy.Inspect().RouteSlot: true}
	if !slots[0] || !slots[1] {
		t.Fatalf("unpublished pair on slots %v, want 0 and 1", slots)
	}
	arm(2)
	if _, err := sx.Publish(e.ctx, sharedM4Strict("cx")); err == nil || !strings.Contains(err.Error(), "retryable") {
		t.Fatalf("x publish %v", err)
	}
	arm(0)
	if err := errors.Join(sx.Remove(e.ctx, 0), sy.Remove(e.ctx, 0)); err != nil {
		t.Fatalf("pair removes: %v", err)
	}
	if !slotFree(0) || !slotFree(1) {
		t.Fatalf("slots after pair removes: slot0Free=%v slot1Free=%v", slotFree(0), slotFree(1))
	}
	for _, init := range []*sharedPipeInit{x, y} {
		init.stop()
		sharedM4KillCgroup(init.path)
		e.waitEmpty(init.path)
		removed[init.ino] = "pair-unpub"
	}

	p, q := newInit("pair-p-"), newInit("pair-q-")
	sp, sq := e.bind(p), e.bind(q)
	for _, c := range []struct {
		s    *BindingSession
		name string
	}{{sp, "cp"}, {sq, "cq"}} {
		if _, err := c.s.Publish(e.ctx, sharedM4Strict(c.name)); err != nil {
			t.Fatalf("%s publish: %v", c.name, err)
		}
	}
	for _, c := range []struct {
		s    *BindingSession
		init *sharedPipeInit
	}{{sp, p}, {sq, q}} {
		if v := c.init.smoke(t, e.ctx); v != "r0=0 r1000=126" {
			t.Fatalf("slot %d verdict %q", c.s.Inspect().RouteSlot, v)
		}
	}
	incs := map[uint32]uint32{}
	for _, s := range []*BindingSession{sp, sq} {
		incs[s.Inspect().RouteSlot] = e.anchor(s.Inspect().RouteSlot).State.Incarnation
		if err := s.Remove(e.ctx, 1); err != nil {
			t.Fatalf("pair ok Remove: %v", err)
		}
	}
	for _, init := range []*sharedPipeInit{p, q} {
		init.stop()
		sharedM4KillCgroup(init.path)
		e.waitEmpty(init.path)
		removed[init.ino] = "pair-ok"
	}
	for s, inc := range incs {
		finishRecycle(fmt.Sprintf("pair-slot%d", s), s, inc)
	}

	checkHealth("final")
	if got := e.liveObjects(); got != baselineObjects {
		t.Fatalf("final %d live objects, want %d", got, baselineObjects)
	}
	for _, s := range []uint32{0, 1} {
		if err := epochClear(s); err != nil {
			t.Fatalf("final slot %d: %v", s, err)
		}
	}
}
