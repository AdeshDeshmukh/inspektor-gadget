// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf && !enforce_exec_shared_qualification

package fullruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestSharedProductUnpublishedSlotReuseAttached (IG #54): bindings removed
// before publishing (both pure Bind -> Remove and Bind -> refused Compile ->
// Remove, e.g. D1 argv) must free their route slot and scope immediately on
// Remove. Running more than profile.Bindings (2) such rounds on the same node
// must leave both slots available and allow a normal Strict container to bind,
// be enforced and be removed cleanly afterwards.
//
//	IG_SHARED_PRODUCT_LAYOUT, IG_SHARED_PRODUCT_IMAGE, IG_SHARED_PRODUCT_PROFILE
//	                  as for TestSharedProductNodeReadyAttached
//	IG54_CGROUP_ROOT  a dedicated parent cgroup (basename ig54-*); the test
//	                  creates and removes its children
//	IG54_ROUNDS       unpublished bind+remove rounds (default 4, min 3)
func TestSharedProductUnpublishedSlotReuseAttached(t *testing.T) {
	layout, image, profile := sharedProductAttachedEnv(t)
	root := os.Getenv("IG54_CGROUP_ROOT")
	if root == "" || !strings.HasPrefix(filepath.Base(root), "ig54-") {
		t.Skip("set IG54_CGROUP_ROOT to a dedicated ig54-* parent cgroup")
	}
	rounds := 4
	if v := os.Getenv("IG54_ROUNDS"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &rounds); err != nil || rounds < 3 {
			t.Fatalf("IG54_ROUNDS %q (want >= 3)", v)
		}
	}
	if err := checkSharedInitNamespaces(); err != nil {
		t.Fatalf("design 13.8: %v", err)
	}
	host, gcOf := sharedProductHost(t, layout, image)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	node, err := StartNode(WithSharedNodeHost(ctx, host), SharedNodeConfig{Profile: profile, ABI3Development: true, Image: image})
	if err != nil {
		t.Fatalf("StartNode: %v", err)
	}
	stopped := false
	defer func() {
		if !stopped {
			_ = node.StopNode(context.WithoutCancel(ctx))
		}
	}()
	if err := node.Ready(gcOf()); err != nil {
		t.Fatalf("Ready: %v", err)
	}

	n := 0
	cgroup := func(name string) string {
		n++
		path := filepath.Join(root, fmt.Sprintf("ig54-%s-%d", name, n))
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.WriteFile(filepath.Join(path, "cgroup.kill"), []byte("1"), 0)
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				if os.Remove(path) == nil {
					return
				}
			}
		})
		return path
	}
	empty := func(path string) {
		_ = os.WriteFile(filepath.Join(path, "cgroup.kill"), []byte("1"), 0)
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			raw, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
			if err != nil || strings.TrimSpace(string(raw)) == "" {
				return
			}
		}
		t.Errorf("cgroup %s not empty", path)
	}
	slotFree := func(slot uint32) bool {
		node.mu.Lock()
		defer node.mu.Unlock()
		return node.host.scopeSlots[slot] == nil
	}

	for r := 1; r <= rounds; r++ {
		path := cgroup("unpublished")
		init := startSharedPipeInit(t, path, fmt.Sprintf("ig54-unpub-%d", r))
		s, err := node.Bind(ctx, SharedBindingConfig{
			CgroupID:    init.ino,
			InitHostPID: uint32(init.cmd.Process.Pid),
			Acquire:     init.acquire,
		})
		if err != nil {
			t.Fatalf("round %d: Bind: %v", r, err)
		}
		slot := s.Inspect().RouteSlot
		if r%2 == 1 {
			argvPolicy := sharedM4Policy(fmt.Sprintf("ig54-argv-%d", r), "1", fullpolicy.Enforce, fullpolicy.Allow)
			argvPolicy.Rules[0].Target.Argv = &fullpolicy.Argv{Contains: []string{"needle"}}
			if _, err := s.Compile(SharedBindingPolicy{Source: argvPolicy, Container: "unpub"}); !errors.Is(err, ErrSharedPredicateUnsupported) {
				t.Fatalf("round %d: Compile argv = %v, want ErrSharedPredicateUnsupported", r, err)
			}
		}
		if err := s.Remove(ctx, 0); err != nil {
			t.Fatalf("round %d: Remove: %v", r, err)
		}
		init.stop()
		empty(path)

		node.mu.Lock()
		owner := node.host.scopeSlots[slot]
		scope := node.scopes[init.ino]
		node.mu.Unlock()
		if owner != nil || scope != nil {
			t.Fatalf("round %d: slot %d or scope %d still retained after unpublished Remove (owner=%v scope=%v)",
				r, slot, init.ino, owner != nil, scope != nil)
		}
	}

	okPath := cgroup("ok")
	okInit := startSharedPipeInit(t, okPath, "ig54-ok-init")
	ok, err := node.Bind(ctx, SharedBindingConfig{
		CgroupID:    okInit.ino,
		InitHostPID: uint32(okInit.cmd.Process.Pid),
		Acquire:     okInit.acquire,
	})
	if err != nil {
		t.Fatalf("normal Bind after %d unpublished removals: %v", rounds, err)
	}
	if _, err := ok.Publish(ctx, SharedBindingPolicy{
		Source:    sharedM4Policy("ig54-ok", "1", fullpolicy.Enforce, fullpolicy.Deny),
		Container: "ok",
	}); err != nil {
		t.Fatalf("normal Publish: %v", err)
	}
	if err := ok.Inspect().Protected(1); err != nil {
		t.Fatalf("normal Protected: %v", err)
	}
	if verdict := okInit.smoke(t, ctx); verdict != "r0=0 r1000=126" {
		t.Fatalf("normal container verdict = %q, want %q", verdict, "r0=0 r1000=126")
	}
	okSlot := ok.Inspect().RouteSlot
	if err := ok.Remove(ctx, ok.Inspect().Generation); err != nil {
		t.Fatalf("normal Remove: %v", err)
	}
	okInit.stop()
	empty(okPath)
	for deadline := time.Now().Add(30 * time.Second); !slotFree(okSlot) && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
	}
	if !slotFree(okSlot) {
		t.Fatalf("normal slot %d still occupied after removal", okSlot)
	}
	if err := node.StopNode(context.WithoutCancel(ctx)); err != nil {
		t.Fatalf("StopNode: %v", err)
	}
	stopped = true
}
