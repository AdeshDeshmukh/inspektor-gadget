// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

func TestSharedPolicyPrepareFailureInvalidatesView(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../full")
	if err != nil {
		t.Fatal(err)
	}
	for _, optimization := range []string{"-O0", "-O2"} {
		t.Run(optimization, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "policy-prepare")
			args := []string{
				"-std=gnu11", optimization, "-Wall", "-Wextra", "-Werror",
				"-iquote", root, "-iquote", filepath.Join(root, "../fullpolicy/bpf"),
				"testdata/shared_policy_prepare.c", "-o", binary,
			}
			if out, err := exec.CommandContext(t.Context(), cc, args...).CombinedOutput(); err != nil {
				t.Fatalf("compile policy prepare: %v\n%s", err, out)
			}
			if out, err := exec.CommandContext(t.Context(), binary).CombinedOutput(); err != nil {
				t.Fatalf("policy prepare: %v\n%s", err, out)
			}
		})
	}
}

// Runs the existing evaluator/matcher over both unchanged native union blobs
// and shared objects, including the GLOBAL matcher refetch path and the
// product object's staged, bounded evaluator over the shared view. This is
// host helper parity, not verifier, retained-map lifetime or kernel readiness
// proof.
func TestSharedPolicyLookupActualEvaluator(t *testing.T) {
	binaries := buildSharedLookupRunners(t)
	if out, err := exec.Command(binaries["context"], "--layout").CombinedOutput(); err != nil {
		t.Fatal(err)
	} else {
		t.Log(string(out))
	}
	base := func(id string) fullpolicy.Policy {
		return fullpolicy.Policy{ID: id, Revision: "r", Mode: fullpolicy.Enforce, RootRole: "agent", Default: fullpolicy.Deny}
	}
	rule := func(name string, action fullpolicy.Action) fullpolicy.Rule {
		return fullpolicy.Rule{Name: name, Action: action, Target: fullpolicy.Target{Path: []string{"/allowed"}}}
	}
	type fixture struct {
		name      string
		policies  []fullpolicy.Policy
		container string
		scenario  uint32
	}
	a, b := base("p0"), base("p1")
	b.Rules = []fullpolicy.Rule{rule("allow", fullpolicy.Allow)}
	cases := []fixture{{"known-allow-suppresses-union-default", []fullpolicy.Policy{a, b}, "app", 0}}
	cases = append(cases, fixture{"defaults-only-no-selected-object", []fullpolicy.Policy{base("p0"), base("p1")}, "app", 0})
	a.Rules = []fullpolicy.Rule{rule("allow", fullpolicy.Allow)}
	b.Rules = []fullpolicy.Rule{rule("deny", fullpolicy.Deny)}
	cases = append(cases, fixture{"known-deny-wins", []fullpolicy.Policy{a, b}, "app", 0})
	b.Mode = fullpolicy.Audit
	cases = append(cases, fixture{"audit-deny-not-enforced", []fullpolicy.Policy{a, b}, "app", 0})
	a = base("p0")
	b = base("p1")
	b.Mode = fullpolicy.Audit
	b.Rules = []fullpolicy.Rule{rule("audit-path", fullpolicy.Allow)}
	cases = append(cases, fixture{"audit-object-data-fault", []fullpolicy.Policy{a, b}, "app", 32})
	truth := true
	b.Rules = []fullpolicy.Rule{{Name: "audit-image", Action: fullpolicy.Allow, Target: fullpolicy.Target{FromImage: &truth}}}
	cases = append(cases, fixture{"audit-unknown-not-known-match", []fullpolicy.Policy{a, b}, "app", 16})
	a = base("p0")
	b = base("p1")
	b.Default = fullpolicy.Allow
	a.Rules = []fullpolicy.Rule{{Name: "role", Action: fullpolicy.Allow, Actor: fullpolicy.Actor{Role: []string{"agent"}}}}
	cases = append(cases, fixture{"unknown-role-no-bootstrap", []fullpolicy.Policy{a, b}, "app", 1})
	a.Rules = []fullpolicy.Rule{{
		Name: "all", Action: fullpolicy.Allow,
		Actor:  fullpolicy.Actor{Path: []string{"/act*"}, Container: []string{"app"}, Role: []string{"agent"}, UID: []int64{1000}, FromImage: &truth},
		Target: fullpolicy.Target{Path: []string{"/allow?d"}, FromImage: &truth, FSType: []string{"memfd"}, Argv: &fullpolicy.Argv{Contains: []string{"arg"}, Prefix: []string{"ar"}, StdinIsPipe: &truth}, SetRole: "child"},
	}}
	b = base("p1")
	b.Rules = []fullpolicy.Rule{rule("miss-one", fullpolicy.Deny), rule("miss-two", fullpolicy.Allow)}
	b.Rules[0].Target.Path = []string{"/different"}
	b.Rules[1].Target.Path = []string{"/other"}
	for _, variant := range []struct {
		name, container string
		scenario        uint32
	}{{"match", "app", 0}, {"container-miss", "sidecar", 0}, {"uid-miss", "app", 8}, {"actor-unknown", "app", 4}} {
		cases = append(cases, fixture{"local-pattern-numeric-string-" + variant.name, []fullpolicy.Policy{a, b}, variant.container, variant.scenario})
	}
	eight := make([]fullpolicy.Policy, 8)
	for i := range eight {
		eight[i] = base(fmt.Sprintf("p%d", i))
		if i%2 == 1 {
			eight[i].Rules = []fullpolicy.Rule{rule("match", fullpolicy.Allow)}
		}
	}
	cases = append(cases, fixture{"eight-objects-with-empty-rule-ranges", eight, "app", 0})
	writer := func(name, role string) fullpolicy.Rule {
		r := rule(name, fullpolicy.Allow)
		r.Target.SetRole = role
		return r
	}
	a, b = base("p0"), base("p1")
	a.Rules = []fullpolicy.Rule{writer("known", "first")}
	cases = append(cases, fixture{"enforced-write-and-witness", []fullpolicy.Policy{a, b}, "app", 64})
	a.Rules = []fullpolicy.Rule{writer("first", "first"), writer("second", "second")}
	cases = append(cases, fixture{"enforced-role-conflict", []fullpolicy.Policy{a, b}, "app", 128})
	a.Mode = fullpolicy.Audit
	cases = append(cases, fixture{"audit-role-conflict", []fullpolicy.Policy{a, b}, "app", 512})
	a = base("p0")
	a.Rules = []fullpolicy.Rule{writer("known", "first")}
	b.Mode = fullpolicy.Audit
	b.Rules = []fullpolicy.Rule{{Name: "unknown-deny", Action: fullpolicy.Deny, Actor: fullpolicy.Actor{Path: []string{"/actor"}}}}
	cases = append(cases, fixture{"audit-unknown-suppresses-known-proposal", []fullpolicy.Policy{a, b}, "app", 256 | 4})
	b.Mode = fullpolicy.Enforce
	cases = append(cases, fixture{"enforced-unknown-suppresses-known-proposal", []fullpolicy.Policy{a, b}, "app", 1024 | 4})
	b.Mode = fullpolicy.Audit
	b.Rules = []fullpolicy.Rule{{Name: "unknown-write", Action: fullpolicy.Allow, Target: fullpolicy.Target{FromImage: &truth, SetRole: "uncertain"}}}
	cases = append(cases, fixture{"audit-uncertain-write-preserves-known-witness", []fullpolicy.Policy{a, b}, "app", 2048 | 16})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runSharedLookup(t, binaries, tc.policies, tc.container, tc.scenario)
		})
	}
}

// buildSharedLookupRunners builds the harness in each lookup mode: oracle (the
// union blobs), context and global (the shared view) and staged (the shared
// view under the product object's evaluator knobs and stage driver).
func buildSharedLookupRunners(t *testing.T) map[string]string {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../full")
	if err != nil {
		t.Fatal(err)
	}
	// The staged mode uses the product's evaluator knobs (#pragma unroll,
	// always_inline rule step): clang, as for the E1 runner.
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Fatal("the staged product evaluator needs clang")
	}
	binaries := map[string]string{}
	for _, mode := range []string{"oracle", "context", "global", "staged"} {
		binary := filepath.Join(t.TempDir(), mode)
		compiler := cc
		args := []string{"-std=gnu11", "-DENFORCE_EXEC_ABI3_DEVELOPMENT", "-O2", "-Wall", "-Wextra", "-Werror", "-iquote", root, "-iquote", filepath.Join(root, "../fullpolicy/bpf")}
		if mode == "oracle" {
			args = append(args, "-DSE_LOOKUP_ORACLE")
		}
		if mode == "global" {
			args = append(args, "-DSE_LOOKUP_GLOBAL")
		}
		if mode == "staged" {
			compiler = clang
			args = append(args, "-Wno-pass-failed", "-DSE_LOOKUP_STAGED")
		}
		args = append(args, "testdata/shared_policy_lookup.c", "-o", binary)
		if out, err := exec.Command(compiler, args...).CombinedOutput(); err != nil {
			t.Fatalf("compile %s: %v\n%s", mode, err, out)
		}
		binaries[mode] = binary
	}
	return binaries
}

// runSharedLookup runs one input through every mode, fails unless the shared
// view modes print the oracle's decision, and returns that decision.
func runSharedLookup(t *testing.T, binaries map[string]string, policies []fullpolicy.Policy, container string, scenario uint32) string {
	t.Helper()
	union, err := fullpolicy.CompileKernel(policies, 9, container)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "input")
	if err != nil {
		t.Fatal(err)
	}
	write := func(value any) {
		t.Helper()
		if err := binary.Write(file, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	write(uint32(len(policies)))
	write(scenario)
	for _, policy := range policies {
		object, err := fullpolicy.CompileSharedPolicy(policy)
		if err != nil {
			t.Fatal(err)
		}
		entries := object.Entries()
		write(uint32(len(entries)))
		write(entries)
	}
	write(uint32(len(union.Entries)))
	write(union.Entries)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	expected, err := exec.Command(binaries["oracle"], file.Name()).CombinedOutput()
	if err != nil {
		t.Fatalf("oracle: %v\n%s", err, expected)
	}
	for _, mode := range []string{"context", "global", "staged"} {
		got, err := exec.Command(binaries[mode], file.Name()).CombinedOutput()
		if err != nil || string(got) != string(expected) {
			t.Fatalf("%s shared evaluator mismatch: %v\ngot %s\nwant %s", mode, err, got, expected)
		}
	}
	return string(expected)
}

// TestSharedPolicyLookupStagedContainerUIDReference: the product's staged
// evaluator over the shared view decides actor.container and actor.uid rules
// (alone and together, match and miss, Strict and Audit, deny and allow) as
// IG's reference evaluator does, with error 0. The facts are the harness's
// (uid 1000, or 99 with scenario bit 8).
func TestSharedPolicyLookupStagedContainerUIDReference(t *testing.T) {
	binaries := buildSharedLookupRunners(t)
	truth := true
	predicates := map[string]fullpolicy.Actor{
		"container":     {Container: []string{"other", "app"}},
		"uid":           {UID: []int64{1000}},
		"container-uid": {Container: []string{"app"}, UID: []int64{7, 1000}},
	}
	for name, actor := range predicates {
		for _, mode := range []fullpolicy.Mode{fullpolicy.Enforce, fullpolicy.Audit} {
			for _, action := range []fullpolicy.Action{fullpolicy.Deny, fullpolicy.Allow} {
				for _, facts := range []struct {
					name, container string
					scenario        uint32
				}{{"match", "app", 0}, {"container-miss", "sidecar", 0}, {"uid-miss", "app", 8}} {
					t.Run(fmt.Sprintf("%s/%s/%s/%s", name, mode, action, facts.name), func(t *testing.T) {
						fallback := fullpolicy.Allow
						if action == fullpolicy.Allow {
							fallback = fullpolicy.Deny
						}
						policies := []fullpolicy.Policy{{
							ID: "p0", Revision: "r", Mode: mode, RootRole: "agent", Default: fallback,
							Rules: []fullpolicy.Rule{{Name: "r", Action: action, Actor: actor}},
						}}
						uid := uint32(1000)
						if facts.scenario&8 != 0 {
							uid = 99
						}
						program, err := fullpolicy.CompileReference(policies)
						if err != nil {
							t.Fatal(err)
						}
						want, err := program.Evaluate(fullpolicy.Facts{
							ActorPath: "/actor", TargetPath: "/allowed", ActorFromImage: &truth, TargetFromImage: &truth,
							EffectiveUID: &uid, Container: facts.container, Roles: map[string]string{"p0": "agent"},
							AncestorsComplete: true, FileKinds: []string{"memfd"}, FileKindsKnown: []string{"memfd"},
							Argv: []string{"arg"}, ArgvComplete: true, StdinIsPipe: &truth,
						})
						if err != nil || len(want.AuditUnknown) != 0 {
							t.Fatalf("reference does not decide: %v %v", err, want.AuditUnknown)
						}
						var result int
						var deny, cmode, cerror uint32
						got := runSharedLookup(t, binaries, policies, facts.container, facts.scenario)
						if _, err := fmt.Sscan(got, &result, &deny, &cmode, &cerror); err != nil {
							t.Fatalf("parse %q: %v", got, err)
						}
						if result != 0 || cerror != 0 || (deny == 1) != (want.Action == fullpolicy.Deny) ||
							(deny == 1 && cmode == 2) != want.Block {
							t.Fatalf("staged decision %q, reference action %s block %v", got, want.Action, want.Block)
						}
					})
				}
			}
		}
	}
}
