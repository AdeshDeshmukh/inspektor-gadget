// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestSharedProductContainerAttached (SUB-10917): actor.container rules on
// the product node decide, alone and with actor.uid. A is Strict (container
// "a"), B is Audit (container "b"); each gets the same policy for its own
// container name: default allow, and one deny rule per target binary:
//
//   - echo: the binding's container: a match (Strict EPERM, Audit runs
//     and records the would-deny: deny 1, mode 1);
//   - true: container "other": a miss, both run;
//   - id: the binding's container and the init's euid: a match;
//   - uname: the binding's container and euid 4242: a miss, both run.
//
// Every verdict event of a case's target has error 0 and uncertain 0.
//
// Environment: as TestSharedProductNodeReadyAttached (layout, image, object,
// two ig-product-load-* cgroups).
func TestSharedProductContainerAttached(t *testing.T) {
	layout, image, profile := sharedProductAttachedEnv(t)
	cgroupA, cgroupB := os.Getenv("IG_SHARED_PRODUCT_CGROUP_A"), os.Getenv("IG_SHARED_PRODUCT_CGROUP_B")
	if !strings.HasPrefix(filepath.Base(cgroupA), "ig-product-load-") || !strings.HasPrefix(filepath.Base(cgroupB), "ig-product-load-") || cgroupA == cgroupB {
		t.Fatal("two dedicated ig-product-load-* cgroups required")
	}
	if err := checkSharedInitNamespaces(); err != nil {
		t.Fatalf("design 13.8: %v", err)
	}
	ev := &anchorRootVerdicts{}
	host, gcOf := anchorRootProductHost(t, layout, image, ev.operator())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	node, err := StartNode(WithSharedNodeHost(ctx, host), SharedNodeConfig{Profile: profile, ABI3Development: true, Image: image, ProductObjectSHA256: sharedProductAttachedObject(t)})
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	defer func() {
		if err := node.StopNode(context.WithoutCancel(ctx)); err != nil {
			t.Errorf("StopNode: %v", err)
		}
	}()
	gc := gcOf()
	if err := node.Ready(gc); err != nil {
		t.Fatalf("Ready with zero bindings: %v", err)
	}
	bin := map[string]string{}
	for _, name := range []string{"echo", "true", "id", "uname"} {
		path, err := filepath.EvalSymlinks("/bin/" + name)
		if err != nil {
			t.Fatal(err)
		}
		bin[name] = path
	}
	euid := int64(os.Geteuid()) // the pipe inits run as the test
	policy := func(id string, mode fullpolicy.Mode, container string) *fullpolicy.Policy {
		deny := func(name, target string, actor fullpolicy.Actor) fullpolicy.Rule {
			return fullpolicy.Rule{Name: name, Action: fullpolicy.Deny, Actor: actor, Target: fullpolicy.Target{Path: []string{bin[target]}}}
		}
		return &fullpolicy.Policy{ID: id, Revision: "1", Mode: mode, RootRole: "app", Default: fullpolicy.Allow, Rules: []fullpolicy.Rule{
			deny("container-match", "echo", fullpolicy.Actor{Container: []string{"other", container}}),
			deny("container-miss", "true", fullpolicy.Actor{Container: []string{"other"}}),
			deny("container-uid-match", "id", fullpolicy.Actor{Container: []string{container}, UID: []int64{euid}}),
			deny("container-uid-miss", "uname", fullpolicy.Actor{Container: []string{container}, UID: []int64{4242}}),
		}}
	}

	ia, ib := startSharedPipeInit(t, cgroupA, "ig-product-load-init-a"), startSharedPipeInit(t, cgroupB, "ig-product-load-init-b")
	a, err := node.Bind(ctx, SharedBindingConfig{CgroupID: ia.ino, InitHostPID: uint32(ia.cmd.Process.Pid), Acquire: ia.acquire})
	if err != nil {
		t.Fatalf("Bind A: %v", err)
	}
	b, err := node.Bind(ctx, SharedBindingConfig{CgroupID: ib.ino, InitHostPID: uint32(ib.cmd.Process.Pid), Acquire: ib.acquire})
	if err != nil {
		t.Fatalf("Bind B: %v", err)
	}
	if _, err := a.Publish(ctx, SharedBindingPolicy{Source: policy("container-a", fullpolicy.Enforce, "a"), Container: "a"}); err != nil {
		t.Fatalf("publish A: %v", err)
	}
	if _, err := b.Publish(ctx, SharedBindingPolicy{Source: policy("container-b", fullpolicy.Audit, "b"), Container: "b"}); err != nil {
		t.Fatalf("publish B: %v", err)
	}
	type outcome struct {
		code   int
		events []anchorRootVerdict
	}
	exec1 := func(p *sharedPipeInit, target, line string) outcome {
		t.Helper()
		from := ev.mark()
		_, code, err := p.run(ctx, line)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		time.Sleep(200 * time.Millisecond) // the ring is read asynchronously
		o := outcome{code: code}
		for _, e := range ev.since(from, p.ino) {
			if e.path == target {
				o.events = append(o.events, e)
			}
		}
		return o
	}
	for _, c := range []struct {
		name, target, args string
		match              bool
	}{
		{"container match", "echo", "container-case", true},
		{"container miss", "true", "", false},
		{"container and uid match", "id", "-u", true},
		{"container match, uid miss", "uname", "", false},
	} {
		line := strings.TrimSpace(bin[c.target] + " " + c.args)
		oa, ob := exec1(ia, bin[c.target], line), exec1(ib, bin[c.target], line)
		t.Logf("container-case %s: A code %d events %+v; B code %d events %+v", c.name, oa.code, oa.events, ob.code, ob.events)
		strict := 0
		if c.match {
			strict = 126
		}
		if oa.code != strict {
			t.Errorf("%s: Strict A code %d, want %d", c.name, oa.code, strict)
		}
		if ob.code != 0 {
			t.Errorf("%s: Audit B code %d, want 0 (Audit never blocks)", c.name, ob.code)
		}
		for _, o := range []struct {
			binding string
			mode    uint32
			events  []anchorRootVerdict
		}{{"Strict A", 2, oa.events}, {"Audit B", 1, ob.events}} {
			if len(o.events) == 0 {
				t.Errorf("%s: %s has no verdict event for %s", c.name, o.binding, bin[c.target])
			}
			for _, e := range o.events {
				if e.errorCode != 0 || e.uncertain != 0 || (e.deny == 1) != c.match || (c.match && e.mode != o.mode) {
					t.Errorf("%s: %s event %+v, want error 0, uncertain 0, deny %v (mode %d on a match)", c.name, o.binding, e, c.match, o.mode)
				}
			}
		}
	}
	if err := node.Ready(gc); err != nil {
		t.Fatalf("Ready after the container cases: %v", err)
	}
}
