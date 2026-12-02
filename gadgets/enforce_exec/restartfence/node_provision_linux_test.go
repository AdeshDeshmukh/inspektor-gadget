//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

const provisionBoot = "903609d8-c786-407b-bcdf-6c00cb064325"

var provisionObject = []byte("fence object")

// fakeNodeRecords is an in-memory record directory that logs every write.
type fakeNodeRecords struct {
	log                  *[]string
	prepareErr, readErr  error
	fleet                bool
	enrollment           *fenceretire.NodeEnrollment
	writeErr, reclaimErr error
	outcomes             []NodeProvisionOutcome
	reclaims             []NodeReclaim
	// evidence holds reclaim evidence by name, with the store's contract:
	// identical bytes are accepted again, different bytes are EEXIST.
	evidence                 map[[32]byte][]byte
	appearDuringConfirmation bool
	// onWriteReclaim and onRemoveEnrollment run inside those writes.
	onWriteReclaim, onRemoveEnrollment func()
	// retiredMarked is the retired-reclaim marker of this boot.
	retiredMarked          bool
	markErr, markedReadErr error
	// bootOverride is the kernel tests' real boot.
	bootOverride string
}

func (r *fakeNodeRecords) boot() string {
	if r.bootOverride != "" {
		return r.bootOverride
	}
	return provisionBoot
}

func (r *fakeNodeRecords) Prepare() error { return r.prepareErr }
func (r *fakeNodeRecords) Enrollment(boot string) (fenceretire.NodeEnrollment, []byte, error) {
	if boot != r.boot() {
		panic("record read for another boot")
	}
	if r.readErr != nil {
		return fenceretire.NodeEnrollment{}, nil, r.readErr
	}
	if r.enrollment == nil {
		return fenceretire.NodeEnrollment{}, nil, fenceretire.ErrNodeEnrollmentAbsent
	}
	return *r.enrollment, []byte("record"), nil
}
func (r *fakeNodeRecords) FleetManaged() (bool, error) { return r.fleet, nil }
func (r *fakeNodeRecords) WriteEnrollment(e fenceretire.NodeEnrollment) error {
	*r.log = append(*r.log, "write-record")
	if r.writeErr != nil {
		return r.writeErr
	}
	if r.enrollment != nil {
		return unix.EEXIST
	}
	r.enrollment = &e
	return nil
}
func (r *fakeNodeRecords) RemoveEnrollment(string) error {
	*r.log = append(*r.log, "remove-record")
	if r.onRemoveEnrollment != nil {
		r.onRemoveEnrollment()
	}
	r.enrollment = nil
	return nil
}
func (r *fakeNodeRecords) WriteOutcome(boot string, raw []byte) error {
	var o NodeProvisionOutcome
	if boot != r.boot() || json.Unmarshal(raw, &o) != nil {
		panic("invalid outcome write")
	}
	r.outcomes = append(r.outcomes, o)
	return nil
}
func (r *fakeNodeRecords) MarkRetiredReclaim(boot string) error {
	*r.log = append(*r.log, "mark-retired")
	if boot != r.boot() {
		panic("marker for another boot")
	}
	if r.markErr != nil {
		return r.markErr
	}
	r.retiredMarked = true
	return nil
}
func (r *fakeNodeRecords) RetiredReclaimMarked(boot string) (bool, error) {
	if boot != r.boot() {
		panic("marker read for another boot")
	}
	return r.retiredMarked, r.markedReadErr
}
func (r *fakeNodeRecords) WriteReclaim(boot string, id [32]byte, raw []byte) error {
	*r.log = append(*r.log, "write-reclaim")
	if r.onWriteReclaim != nil {
		r.onWriteReclaim()
	}
	if r.reclaimErr != nil {
		return r.reclaimErr
	}
	var e NodeReclaim
	if boot != r.boot() || id == ([32]byte{}) || json.Unmarshal(raw, &e) != nil {
		panic("invalid reclaim write")
	}
	if prev, ok := r.evidence[id]; ok {
		if string(prev) != string(raw) {
			return unix.EEXIST
		}
		return nil
	}
	if r.evidence == nil {
		r.evidence = map[[32]byte][]byte{}
	}
	r.evidence[id] = slices.Clone(raw)
	r.reclaims = append(r.reclaims, e)
	return nil
}

// fakeNodeGraph is the parent directory seen under the lock.
type fakeNodeGraph struct {
	log                  *[]string
	names                []string
	graph, pending       nodeGraphView
	graphErr, pendingErr error
	reclaimErr           error
	createErr            error
	created              enrolledGraphReceipt
	closed               bool
}

func (g *fakeNodeGraph) entries() ([]string, error) { return slices.Clone(g.names), nil }
func (g *fakeNodeGraph) inspectGraph() (nodeGraphView, error) {
	*g.log = append(*g.log, "inspect-graph")
	return g.graph, g.graphErr
}
func (g *fakeNodeGraph) inspectPending() (nodeGraphView, error) {
	*g.log = append(*g.log, "inspect-pending")
	return g.pending, g.pendingErr
}
func (g *fakeNodeGraph) reclaim(ctx context.Context, set string) error {
	*g.log = append(*g.log, "reclaim "+set)
	if err := ctx.Err(); err != nil {
		return err
	}
	if g.reclaimErr != nil {
		return g.reclaimErr
	}
	g.names = slices.DeleteFunc(g.names, func(n string) bool { return n == set })
	return nil
}
func (g *fakeNodeGraph) create(ctx context.Context, confirm func() error) (enrolledGraphReceipt, error) {
	*g.log = append(*g.log, "create")
	if len(g.names) != 0 {
		return enrolledGraphReceipt{}, errors.New("create over an existing entry")
	}
	if err := confirm(); err != nil {
		return enrolledGraphReceipt{}, err
	}
	if g.createErr != nil {
		return enrolledGraphReceipt{}, g.createErr
	}
	g.names = []string{enrolledFenceDirectory}
	return g.created, nil
}
func (g *fakeNodeGraph) close() error { g.closed = true; return nil }

type provisionFixture struct {
	log     []string
	env     nodeProvisionEnv
	records *fakeNodeRecords
	graph   *fakeNodeGraph
	opened  bool
	// reclaimRetired is the request flag for table cases.
	reclaimRetired bool
}

func newProvisionFixture() *provisionFixture {
	f := &provisionFixture{}
	f.records = &fakeNodeRecords{log: &f.log}
	f.graph = &fakeNodeGraph{log: &f.log, created: provisionReceipt(0x10)}
	f.env = nodeProvisionEnv{
		euid:     func() int { return 0 },
		bootID:   func() (string, error) { return provisionBoot, nil },
		object:   func() ([]byte, error) { return provisionObject, nil },
		bpfLSM:   func() error { return nil },
		cgroupV2: func() error { return nil },
		records:  f.records,
		open: func(object []byte, boot string) (nodeGraphSession, error) {
			if string(object) != string(provisionObject) || boot != provisionBoot {
				panic("graph opened for another object or boot")
			}
			f.opened = true
			return f.graph, nil
		},
	}
	return f
}

func provisionReceipt(seed byte) enrolledGraphReceipt {
	return enrolledGraphReceipt{birth: graphGeneration{seed, 1}, bootID: provisionBoot,
		objectSHA256: sha256.Sum256(provisionObject), manifestSHA256: [32]byte{seed, 2}}
}

func recordFor(r enrolledGraphReceipt) *fenceretire.NodeEnrollment {
	return &fenceretire.NodeEnrollment{BootID: r.bootID, Birth: r.birth, ObjectSHA256: r.objectSHA256, ManifestSHA256: r.manifestSHA256}
}

func (f *provisionFixture) run(t *testing.T, req NodeProvisionRequest) NodeProvisionOutcome {
	t.Helper()
	out := runNodeProvision(context.Background(), req, f.env)
	if f.opened && !f.graph.closed {
		t.Fatal("graph lock not released")
	}
	if out.Recorded {
		if len(f.records.outcomes) != 1 || f.records.outcomes[0].Outcome != out.Outcome || f.records.outcomes[0].Reason != out.Reason {
			t.Fatalf("recorded outcome %+v differs from returned %+v", f.records.outcomes, out)
		}
	} else if len(f.records.outcomes) != 0 {
		t.Fatal("outcome recorded but reported as not recorded")
	}
	return out
}

func requireRefused(t *testing.T, out NodeProvisionOutcome, reason NodeProvisionReason) {
	t.Helper()
	if out.Outcome != NodeProvisionRefused || out.Reason != reason {
		t.Fatalf("outcome = %s/%s (%s), want refused/%s", out.Outcome, out.Reason, out.Detail, reason)
	}
}

func TestNodeProvisionCreatesPristineGraphAndRecord(t *testing.T) {
	f := newProvisionFixture()
	out := f.run(t, NodeProvisionRequest{Node: "node-a", Namespace: "kubescape", Release: "kubescape"})
	if out.Outcome != NodeProvisionCreated || out.Reason != "" || !out.Recorded || out.Err() != nil {
		t.Fatalf("outcome = %+v", out)
	}
	want := f.graph.created
	if rec := f.records.enrollment; rec == nil || rec.BootID != provisionBoot || rec.Birth != want.birth ||
		rec.ObjectSHA256 != want.objectSHA256 || rec.ManifestSHA256 != want.manifestSHA256 ||
		rec.Node != "node-a" || rec.Namespace != "kubescape" || rec.Release != "kubescape" {
		t.Fatalf("record = %+v", f.records.enrollment)
	}
	if out.Birth == "" || out.ObjectSHA256 == "" || out.ManifestSHA256 == "" || out.BootID != provisionBoot {
		t.Fatalf("outcome lacks the graph identity: %+v", out)
	}
	if !slices.Equal(f.log, []string{"create", "write-record"}) {
		t.Fatalf("operations = %v", f.log)
	}

	// The same boot, graph and record: the second run is a no-op.
	f.graph.graph = nodeGraphView{receipt: want, links: true, complete: true}
	f.records.outcomes, f.log, f.graph.closed, f.opened = nil, nil, false, false
	again := f.run(t, NodeProvisionRequest{})
	if again.Outcome != NodeProvisionNoOp || again.Err() != nil || again.Birth != out.Birth {
		t.Fatalf("second run = %+v", again)
	}
	if !slices.Equal(f.log, []string{"inspect-graph"}) {
		t.Fatalf("no-op run changed something: %v", f.log)
	}
}

func TestNodeProvisionRegisteredGraphWithRecordIsNoOp(t *testing.T) {
	f := newProvisionFixture()
	receipt := provisionReceipt(0x20)
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: receipt, lastIncarnation: 3, census: 5, links: true, complete: true}
	f.records.enrollment = recordFor(receipt)
	if out := f.run(t, NodeProvisionRequest{ReclaimRetired: true}); out.Outcome != NodeProvisionNoOp {
		t.Fatalf("armed adopted graph not left alone: %+v", out)
	}
	if !slices.Equal(f.log, []string{"inspect-graph"}) {
		t.Fatalf("operations = %v", f.log)
	}
}

func TestNodeProvisionPrechecksCreateNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mutate   func(*provisionFixture)
		reason   NodeProvisionReason
		recorded bool
		sentinel error
	}{
		{"invalid diagnostics", func(f *provisionFixture) {}, ReasonInvalidRequest, false, nil},
		{"not root", func(f *provisionFixture) { f.env.euid = func() int { return 1000 } }, ReasonNotRoot, false, nil},
		{"boot unknown", func(f *provisionFixture) { f.env.bootID = func() (string, error) { return "", errors.New("no boot") } }, ReasonBootUnknown, false, nil},
		{"record directory untrusted", func(f *provisionFixture) { f.records.prepareErr = errors.New("group-writable") }, ReasonRecordDirUntrusted, false, nil},
		{"no object for the architecture", func(f *provisionFixture) {
			f.env.object = func() ([]byte, error) { return nil, fmt.Errorf("%w: arm64", ErrUnsupportedNode) }
		}, ReasonUnsupportedArch, true, ErrUnsupportedNode},
		{"BPF LSM inactive", func(f *provisionFixture) {
			f.env.bpfLSM = func() error { return bpfInLSMList("lockdown,capability,yama\n") }
		}, ReasonBPFLSMInactive, true, ErrUnsupportedNode},
		{"LSM list unreadable", func(f *provisionFixture) {
			f.env.bpfLSM = func() error { return errors.New("securityfs not mounted") }
		}, ReasonNodeCheckFailed, true, nil},
		{"cgroup v1", func(f *provisionFixture) {
			f.env.cgroupV2 = func() error { return fmt.Errorf("%w: v1", ErrUnsupportedNode) }
		}, ReasonCgroupV1, true, ErrUnsupportedNode},
		{"fleet-managed node", func(f *provisionFixture) { f.records.fleet = true }, ReasonFleetManaged, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvisionFixture()
			tc.mutate(f)
			req := NodeProvisionRequest{}
			if tc.reason == ReasonInvalidRequest {
				req.Node = "Not_A_Node"
			}
			out := f.run(t, req)
			requireRefused(t, out, tc.reason)
			if f.opened || len(f.log) != 0 {
				t.Fatalf("refusal before the graph opened the parent or acted: %v", f.log)
			}
			if out.Recorded != tc.recorded {
				t.Fatalf("recorded = %v, want %v (%s)", out.Recorded, tc.recorded, out.RecordError)
			}
			if tc.sentinel != nil && !errors.Is(out.Err(), tc.sentinel) {
				t.Fatalf("Err() = %v, want %v", out.Err(), tc.sentinel)
			}
			if tc.sentinel == nil && (errors.Is(out.Err(), ErrUnsupportedNode) || out.Err() == nil) {
				t.Fatalf("Err() = %v", out.Err())
			}
		})
	}
	if err := bpfInLSMList("lockdown,capability,landlock,yama,bpf\n"); err != nil {
		t.Fatalf("active BPF LSM refused: %v", err)
	}
	if err := bpfInLSMList("capability,bpfilter"); !errors.Is(err, ErrUnsupportedNode) {
		t.Fatalf("substring accepted as BPF LSM: %v", err)
	}
}

// hostFleetRecords is the fake store with the production fleet check.
type hostFleetRecords struct {
	*fakeNodeRecords
	host nodeRecordStore
}

func (r hostFleetRecords) FleetManaged() (bool, error) { return r.host.FleetManaged() }

// node-agent does not mount the fleet directory; the provisioner, its child
// process, inherits HOST_ROOT and is refused on the host's fleet directory.
func TestNodeProvisionRefusesHostFleetEnrollment(t *testing.T) {
	host := t.TempDir()
	t.Setenv("HOST_ROOT", host)
	f := newProvisionFixture()
	f.env.records = hostFleetRecords{fakeNodeRecords: f.records, host: hostNodeProvisionEnv().records}
	if out := f.run(t, NodeProvisionRequest{}); out.Outcome != NodeProvisionCreated {
		t.Fatalf("node without a fleet enrollment = %+v", out)
	}

	if err := os.MkdirAll(filepath.Join(host, "etc/kubescape/fence-retirement"), 0o755); err != nil {
		t.Fatal(err)
	}
	f = newProvisionFixture()
	f.env.records = hostFleetRecords{fakeNodeRecords: f.records, host: hostNodeProvisionEnv().records}
	requireRefused(t, f.run(t, NodeProvisionRequest{}), ReasonFleetManaged)
	if f.opened || len(f.log) != 0 {
		t.Fatalf("operations on a host fleet-managed node: opened %v, %v", f.opened, f.log)
	}

	// A host fleet path that cannot be checked is refused, not taken as absent.
	t.Setenv("HOST_ROOT", filepath.Join(host, "missing"))
	f = newProvisionFixture()
	f.env.records = hostFleetRecords{fakeNodeRecords: f.records, host: hostNodeProvisionEnv().records}
	out := f.run(t, NodeProvisionRequest{})
	requireRefused(t, out, ReasonFleetManaged)
	if !strings.Contains(out.Detail, "host fleet enrollment directory") || f.opened {
		t.Fatalf("unchecked host fleet path = %+v", out)
	}
}

func TestNodeProvisionRefusals(t *testing.T) {
	pending := enrolledFenceDirectory + "_tmp"
	for _, tc := range []struct {
		name   string
		mutate func(*provisionFixture)
		reason NodeProvisionReason
		log    []string
	}{
		{"graph locked", func(f *provisionFixture) {
			f.env.open = func([]byte, string) (nodeGraphSession, error) {
				return nil, fmt.Errorf("lock fence parent: %w", unix.EWOULDBLOCK)
			}
		}, ReasonGraphLocked, nil},
		{"parent outside bpffs", func(f *provisionFixture) {
			f.env.open = func([]byte, string) (nodeGraphSession, error) {
				return nil, errors.New("refuse to create fence parent outside bpffs")
			}
		}, ReasonGraphParent, nil},
		{"legacy graph", func(f *provisionFixture) { f.graph.names = []string{"fence-v3"} }, ReasonForeignEntry, nil},
		{"unknown version", func(f *provisionFixture) { f.graph.names = []string{enrolledFenceDirectory, "fence-v4-enrolled-v1"} }, ReasonForeignEntry, nil},
		{"pending beside graph", func(f *provisionFixture) { f.graph.names = []string{enrolledFenceDirectory, pending} }, ReasonForeignEntry, nil},
		{"unadoptable graph (object skew)", func(f *provisionFixture) {
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graphErr = errors.New("fence manifest object digest mismatch")
		}, ReasonUnadoptableGraph, []string{"inspect-graph"}},
		{"retired without reclaim", func(f *provisionFixture) {
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: provisionReceipt(1), state: retired, lastIncarnation: 2, links: true, complete: true}
			f.records.enrollment = recordFor(provisionReceipt(1))
		}, ReasonRetired, []string{"inspect-graph"}},
		{"record names another graph", func(f *provisionFixture) {
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: provisionReceipt(1), links: true, complete: true}
			f.records.enrollment = recordFor(provisionReceipt(2))
		}, ReasonRecordMismatch, []string{"inspect-graph"}},
		{"retired graph, record names another", func(f *provisionFixture) {
			f.reclaimRetired = true
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: provisionReceipt(1), state: retired, links: true, complete: true}
			f.records.enrollment = recordFor(provisionReceipt(2))
		}, ReasonRecordMismatch, []string{"inspect-graph"}},
		{"graph without record has registered", func(f *provisionFixture) {
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: provisionReceipt(1), lastIncarnation: 1, links: true, complete: true}
		}, ReasonGraphNoRecord, []string{"inspect-graph"}},
		{"graph without record has census rows", func(f *provisionFixture) {
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: provisionReceipt(1), census: 1, links: true, complete: true}
		}, ReasonGraphNoRecord, []string{"inspect-graph"}},
		{"graph without record has a live owner", func(f *provisionFixture) {
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: provisionReceipt(1), state: 4, lastIncarnation: 4, links: true, complete: true}
		}, ReasonGraphNoRecord, []string{"inspect-graph"}},
		{"record without graph", func(f *provisionFixture) { f.records.enrollment = recordFor(provisionReceipt(1)) }, ReasonStaleRecord, nil},
		{"pending set unreadable", func(f *provisionFixture) {
			f.graph.names = []string{pending}
			f.graph.pendingErr = errors.New("unexpected pending fence pin")
		}, ReasonPendingSet, []string{"inspect-pending"}},
		{"pending set with a link but no proof maps", func(f *provisionFixture) {
			f.graph.names = []string{pending}
			f.graph.pending = nodeGraphView{links: true, complete: false}
		}, ReasonPendingSet, []string{"inspect-pending"}},
		{"pending set registered", func(f *provisionFixture) {
			f.graph.names = []string{pending}
			f.graph.pending = nodeGraphView{lastIncarnation: 1, links: true, complete: true}
		}, ReasonPendingSet, []string{"inspect-pending"}},
		{"pending retired set without reclaim", func(f *provisionFixture) {
			f.graph.names = []string{pending}
			f.graph.pending = nodeGraphView{state: retired, lastIncarnation: 1, links: true, complete: true}
		}, ReasonPendingSet, []string{"inspect-pending"}},
		{"pending set and a record", func(f *provisionFixture) {
			f.graph.names = []string{pending}
			f.records.enrollment = recordFor(provisionReceipt(1))
		}, ReasonStaleRecord, []string{"inspect-pending"}},
		{"create failed", func(f *provisionFixture) { f.graph.createErr = errors.New("load fence: verifier") }, ReasonCreateFailed, []string{"create"}},
		{"record appeared under the lock", func(f *provisionFixture) {
			f.graph.createErr = nil
			f.records.appearDuringConfirmation = true
		}, ReasonCreateFailed, []string{"create"}},
		{"record write failed", func(f *provisionFixture) { f.records.writeErr = errors.New("ENOSPC") }, ReasonRecordFailed, []string{"create", "write-record"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvisionFixture()
			tc.mutate(f)
			if f.records.appearDuringConfirmation {
				inner := f.env.records
				f.env.records = &appearingRecords{nodeRecordStore: inner, fake: f.records}
			}
			out := f.run(t, NodeProvisionRequest{ReclaimRetired: f.reclaimRetired})
			requireRefused(t, out, tc.reason)
			if !out.Recorded || out.Detail == "" {
				t.Fatalf("refusal not recorded with a reason: %+v", out)
			}
			if !slices.Equal(f.log, tc.log) {
				t.Fatalf("operations = %v, want %v", f.log, tc.log)
			}
			if tc.reason == ReasonRetired && !errors.Is(out.Err(), ErrRetired) {
				t.Fatalf("retired refusal Err() = %v", out.Err())
			}
		})
	}
}

// appearingRecords makes a record appear once creation confirms under the lock.
type appearingRecords struct {
	nodeRecordStore
	fake  *fakeNodeRecords
	reads int
}

func (r *appearingRecords) Enrollment(boot string) (fenceretire.NodeEnrollment, []byte, error) {
	r.reads++
	if r.reads > 1 {
		r.fake.enrollment = recordFor(provisionReceipt(9))
	}
	return r.nodeRecordStore.Enrollment(boot)
}

func TestNodeProvisionReclaimsRetiredTombstoneInOrder(t *testing.T) {
	for _, withRecord := range []bool{true, false} {
		t.Run(fmt.Sprintf("record=%v", withRecord), func(t *testing.T) {
			f := newProvisionFixture()
			old := provisionReceipt(1)
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: old, state: retired, lastIncarnation: 7, census: 2,
				counts: map[uint64]Totals{0: {Lost: 1}, 42: {Denied: 3, OutageDenied: 2}}, links: true, complete: true}
			if withRecord {
				f.records.enrollment = recordFor(old)
			}
			out := f.run(t, NodeProvisionRequest{ReclaimRetired: true})
			if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil {
				t.Fatalf("outcome = %+v", out)
			}
			want := []string{"inspect-graph", "mark-retired", "write-reclaim", "remove-record", "reclaim " + enrolledFenceDirectory, "create", "write-record"}
			if !withRecord {
				want = slices.DeleteFunc(want, func(s string) bool { return s == "remove-record" })
			}
			if !slices.Equal(f.log, want) {
				t.Fatalf("operations = %v, want %v", f.log, want)
			}
			ev := f.records.reclaims[0]
			if ev.Kind != reclaimRetired || ev.LastIncarnation != 7 || ev.CensusRows != 2 || ev.Birth == "" ||
				len(ev.Counters) != 2 || ev.Counters[1].CgroupID != 42 || ev.Counters[1].Denied != 3 || ev.Counters[1].OutageDenied != 2 {
				t.Fatalf("reclaim evidence = %+v", ev)
			}
			if rec := f.records.enrollment; rec == nil || rec.Birth != f.graph.created.birth {
				t.Fatalf("fresh graph not enrolled: %+v", rec)
			}
		})
	}
}

func TestNodeProvisionReclaimStopsBeforeRemovalWhenEvidenceFails(t *testing.T) {
	f := newProvisionFixture()
	old := provisionReceipt(1)
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: old, state: retired, links: true, complete: true}
	f.records.enrollment = recordFor(old)
	f.records.reclaimErr = errors.New("ENOSPC")
	out := f.run(t, NodeProvisionRequest{ReclaimRetired: true})
	requireRefused(t, out, ReasonReclaimFailed)
	if !slices.Equal(f.log, []string{"inspect-graph", "mark-retired", "write-reclaim"}) || f.records.enrollment == nil {
		t.Fatalf("removed something without evidence: %v", f.log)
	}

	f = newProvisionFixture()
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: old, state: retired, links: true, complete: true}
	f.records.enrollment = recordFor(old)
	f.graph.reclaimErr = errors.New("EBUSY")
	out = f.run(t, NodeProvisionRequest{ReclaimRetired: true})
	requireRefused(t, out, ReasonReclaimFailed)
	// The record went first; the retired graph left behind stays reclaimable.
	if f.records.enrollment != nil || slices.Contains(f.log, "create") {
		t.Fatalf("operations = %v, record %+v", f.log, f.records.enrollment)
	}
}

func TestNodeProvisionReclaimsOnlyProvablyNeverRegisteredSets(t *testing.T) {
	pending := enrolledFenceDirectory + "_tmp"
	for _, tc := range []struct {
		name  string
		names []string
		graph nodeGraphView
		pend  nodeGraphView
		req   NodeProvisionRequest
		set   string
		kind  string
		first string
	}{
		{"published graph without record", []string{enrolledFenceDirectory},
			nodeGraphView{receipt: provisionReceipt(1), links: true, complete: true}, nodeGraphView{}, NodeProvisionRequest{},
			enrolledFenceDirectory, reclaimNeverRegistered, "inspect-graph"},
		{"empty pending directory", []string{pending}, nodeGraphView{}, nodeGraphView{}, NodeProvisionRequest{},
			pending, reclaimNeverRegistered, "inspect-pending"},
		{"pending maps only", []string{pending}, nodeGraphView{}, nodeGraphView{complete: true}, NodeProvisionRequest{},
			pending, reclaimNeverRegistered, "inspect-pending"},
		{"complete pending set", []string{pending}, nodeGraphView{}, nodeGraphView{links: true, complete: true}, NodeProvisionRequest{},
			pending, reclaimNeverRegistered, "inspect-pending"},
		{"interrupted reclaim of a retired graph", []string{pending}, nodeGraphView{},
			nodeGraphView{state: retired, lastIncarnation: 3, links: true, complete: true}, NodeProvisionRequest{ReclaimRetired: true},
			pending, reclaimRetired, "inspect-pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvisionFixture()
			f.graph.names, f.graph.graph, f.graph.pending = tc.names, tc.graph, tc.pend
			out := f.run(t, tc.req)
			if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Kind != tc.kind || out.Reclaimed.Set != tc.set {
				t.Fatalf("outcome = %+v", out)
			}
			want := []string{tc.first, "write-reclaim", "reclaim " + tc.set, "create", "write-record"}
			if tc.kind == reclaimRetired {
				want = slices.Insert(want, 1, "mark-retired")
			}
			if !slices.Equal(f.log, want) {
				t.Fatalf("operations = %v, want %v", f.log, want)
			}
		})
	}
}

func TestNodeProvisionOutcomeJSON(t *testing.T) {
	f := newProvisionFixture()
	f.env.bpfLSM = func() error { return bpfInLSMList("capability") }
	out := f.run(t, NodeProvisionRequest{Node: "node-a"})
	raw, err := json.Marshal(f.records.outcomes[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"format":1`, `"outcome":"refused"`, `"reason":"bpf-lsm-inactive"`, `"bootID":"` + provisionBoot + `"`, `"node":"node-a"`, `"recorded":true`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("outcome %s lacks %s", raw, want)
		}
	}
	if !out.Recorded {
		t.Fatal("outcome not recorded")
	}
}

// Another provisioner creates and records a graph after this run's early
// checks and before it takes the lock: the decision must use the record read
// under the lock, so the fresh recorded graph is left alone.
func TestNodeProvisionReadsRecordUnderTheLock(t *testing.T) {
	f := newProvisionFixture()
	fresh := provisionReceipt(0x40)
	open := f.env.open
	f.env.open = func(object []byte, boot string) (nodeGraphSession, error) {
		f.graph.names = []string{enrolledFenceDirectory}
		f.graph.graph = nodeGraphView{receipt: fresh, links: true, complete: true}
		f.records.enrollment = recordFor(fresh)
		return open(object, boot)
	}
	out := f.run(t, NodeProvisionRequest{})
	if out.Outcome != NodeProvisionNoOp || out.Reclaimed != nil {
		t.Fatalf("concurrently provisioned graph = %+v", out)
	}
	if !slices.Equal(f.log, []string{"inspect-graph"}) || f.records.enrollment == nil {
		t.Fatalf("operations = %v, record %+v", f.log, f.records.enrollment)
	}

	// The fleet-wide enrollment appearing before the lock is also seen.
	f = newProvisionFixture()
	open = f.env.open
	f.env.open = func(object []byte, boot string) (nodeGraphSession, error) {
		f.records.fleet = true
		return open(object, boot)
	}
	requireRefused(t, f.run(t, NodeProvisionRequest{}), ReasonFleetManaged)
	if len(f.log) != 0 {
		t.Fatalf("operations on a fleet-managed node = %v", f.log)
	}
}

// A retired reclaim interrupted after its evidence was written (here, the
// set removal fails) is resumed by the next run: the evidence it writes again
// is identical, so the store accepts it.
func TestNodeProvisionResumesInterruptedReclaim(t *testing.T) {
	f := newProvisionFixture()
	old := provisionReceipt(0x50)
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: old, state: retired, lastIncarnation: 2, census: 1,
		counts: map[uint64]Totals{7: {Denied: 3}}, links: true, complete: true}
	f.records.enrollment = recordFor(old)
	f.graph.reclaimErr = errors.New("interrupted")
	requireRefused(t, f.run(t, NodeProvisionRequest{ReclaimRetired: true}), ReasonReclaimFailed)
	if !slices.Equal(f.log, []string{"inspect-graph", "mark-retired", "write-reclaim", "remove-record", "reclaim " + enrolledFenceDirectory}) ||
		len(f.records.evidence) != 1 {
		t.Fatalf("first run operations = %v, evidence %d", f.log, len(f.records.evidence))
	}

	f.graph.reclaimErr = nil
	f.records.outcomes, f.log, f.graph.closed, f.opened = nil, nil, false, false
	out := f.run(t, NodeProvisionRequest{ReclaimRetired: true})
	if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Kind != reclaimRetired {
		t.Fatalf("resumed reclaim = %+v", out)
	}
	if !slices.Equal(f.log, []string{"inspect-graph", "mark-retired", "write-reclaim", "reclaim " + enrolledFenceDirectory, "create", "write-record"}) ||
		len(f.records.evidence) != 1 || len(f.records.reclaims) != 1 {
		t.Fatalf("resumed operations = %v, evidence %d", f.log, len(f.records.evidence))
	}

	// Different evidence under the same birth is never overwritten.
	f = newProvisionFixture()
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: old, state: retired, links: true, complete: true}
	f.records.evidence = map[[32]byte][]byte{[32]byte(old.birth): []byte(`{"kind":"other"}`)}
	out = f.run(t, NodeProvisionRequest{ReclaimRetired: true})
	requireRefused(t, out, ReasonReclaimFailed)
	if slices.Contains(f.log, "reclaim "+enrolledFenceDirectory) {
		t.Fatalf("set removed without its evidence: %v", f.log)
	}
}

func TestNodeProvisionBootMismatchHasItsOwnReason(t *testing.T) {
	f := newProvisionFixture()
	f.env.open = func([]byte, string) (nodeGraphSession, error) {
		return nil, fmt.Errorf("%w: test", errNodeBootMismatch)
	}
	requireRefused(t, f.run(t, NodeProvisionRequest{}), ReasonBootMismatch)
}

// The record is read under the lock: an untrusted one is refused there,
// before anything is inspected or changed.
func TestNodeProvisionUntrustedRecordRefusedUnderLock(t *testing.T) {
	f := newProvisionFixture()
	f.graph.names = []string{enrolledFenceDirectory}
	f.records.readErr = errors.New("other-writable")
	out := f.run(t, NodeProvisionRequest{})
	requireRefused(t, out, ReasonRecordUntrusted)
	if !out.Recorded || !f.opened || len(f.log) != 0 {
		t.Fatalf("untrusted record: recorded %v opened %v operations %v", out.Recorded, f.opened, f.log)
	}
}

// A retired reclaim interrupted after the proof maps went (or after the set
// went, before the create) leaves nothing that reads as retired. The marker
// written before the first removal keeps the caller's opt-in required for the
// rest of the boot; ordinary first-time creation never needs it.
func TestNodeProvisionRetiredReclaimKeepsOptInAcrossInterruptions(t *testing.T) {
	pending := enrolledFenceDirectory + "_tmp"
	reset := func(f *provisionFixture) {
		f.records.outcomes, f.log, f.graph.closed, f.opened = nil, nil, false, false
	}

	f := newProvisionFixture()
	old := provisionReceipt(0x60)
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: old, state: retired, links: true, complete: true}
	f.records.enrollment = recordFor(old)
	f.graph.reclaimErr = errors.New("interrupted")
	requireRefused(t, f.run(t, NodeProvisionRequest{ReclaimRetired: true}), ReasonReclaimFailed)
	if !f.records.retiredMarked {
		t.Fatal("retired reclaim started without its marker")
	}

	// What the interruption left: a pending set whose state, owner and
	// census pins are gone, which alone would prove never-registered.
	f.graph.reclaimErr = nil
	f.graph.names, f.graph.pending = []string{pending}, nodeGraphView{}
	reset(f)
	out := f.run(t, NodeProvisionRequest{})
	requireRefused(t, out, ReasonRetired)
	if !errors.Is(out.Err(), ErrRetired) || !slices.Equal(f.log, []string{"inspect-pending"}) {
		t.Fatalf("pending set after a retired reclaim, no opt-in: %v (%v)", f.log, out.Err())
	}

	// The same with nothing left (removal finished, the create did not).
	f.graph.names = nil
	reset(f)
	requireRefused(t, f.run(t, NodeProvisionRequest{}), ReasonRetired)
	if len(f.log) != 0 {
		t.Fatalf("created after a retired reclaim without opt-in: %v", f.log)
	}

	// A never-registered published graph later this boot needs it too.
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: provisionReceipt(0x61), links: true, complete: true}
	reset(f)
	requireRefused(t, f.run(t, NodeProvisionRequest{}), ReasonRetired)
	if !slices.Equal(f.log, []string{"inspect-graph"}) {
		t.Fatalf("reclaimed after a retired reclaim without opt-in: %v", f.log)
	}

	// A fresh opt-in completes it.
	f.graph.names, f.graph.pending = []string{pending}, nodeGraphView{}
	reset(f)
	out = f.run(t, NodeProvisionRequest{ReclaimRetired: true})
	if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || out.Reclaimed.Set != pending {
		t.Fatalf("opted-in resume = %+v", out)
	}

	// An unreadable marker is never taken as absent; a failed marker write
	// stops the reclaim before its evidence and any removal.
	f = newProvisionFixture()
	f.records.markedReadErr = errors.New("EIO")
	requireRefused(t, f.run(t, NodeProvisionRequest{}), ReasonRecordUntrusted)
	if len(f.log) != 0 {
		t.Fatalf("operations with an unreadable marker = %v", f.log)
	}
	f = newProvisionFixture()
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: old, state: retired, links: true, complete: true}
	f.records.markErr = errors.New("ENOSPC")
	requireRefused(t, f.run(t, NodeProvisionRequest{ReclaimRetired: true}), ReasonReclaimFailed)
	if !slices.Equal(f.log, []string{"inspect-graph", "mark-retired"}) {
		t.Fatalf("operations after a failed marker write = %v", f.log)
	}
}

// An expired run is refused "canceled", not "invalid-request", and removes
// nothing once its context is done, even after the graph was inspected.
func TestNodeProvisionCanceledRemovesNothing(t *testing.T) {
	f := newProvisionFixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := runNodeProvision(ctx, NodeProvisionRequest{}, f.env)
	requireRefused(t, out, ReasonCanceled)
	if f.opened || len(f.log) != 0 {
		t.Fatalf("cancelled run touched the graph: %v", f.log)
	}

	f = newProvisionFixture()
	f.graph.names = []string{enrolledFenceDirectory}
	f.graph.graph = nodeGraphView{receipt: provisionReceipt(0x70), state: retired, links: true, complete: true}
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	open := f.env.open
	f.env.open = func(object []byte, boot string) (nodeGraphSession, error) {
		cancel()
		return open(object, boot)
	}
	out = runNodeProvision(ctx, NodeProvisionRequest{ReclaimRetired: true}, f.env)
	requireRefused(t, out, ReasonCanceled)
	if !slices.Equal(f.log, []string{"inspect-graph"}) || f.records.retiredMarked || !f.graph.closed {
		t.Fatalf("operations after cancellation = %v (marked %v)", f.log, f.records.retiredMarked)
	}
}

// Cancellation during the evidence write or the record removal stops before
// the next removal step; the next run resumes the same reclaim.
func TestNodeProvisionCanceledDuringReclaimStopsBeforeNextRemoval(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook func(*fakeNodeRecords, context.CancelFunc)
		want []string
	}{
		{"during evidence write", func(r *fakeNodeRecords, cancel context.CancelFunc) { r.onWriteReclaim = cancel },
			[]string{"inspect-graph", "mark-retired", "write-reclaim"}},
		{"during record removal", func(r *fakeNodeRecords, cancel context.CancelFunc) { r.onRemoveEnrollment = cancel },
			[]string{"inspect-graph", "mark-retired", "write-reclaim", "remove-record"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvisionFixture()
			old := provisionReceipt(0x80)
			f.graph.names = []string{enrolledFenceDirectory}
			f.graph.graph = nodeGraphView{receipt: old, state: retired, links: true, complete: true}
			f.records.enrollment = recordFor(old)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tc.hook(f.records, cancel)
			requireRefused(t, runNodeProvision(ctx, NodeProvisionRequest{ReclaimRetired: true}, f.env), ReasonCanceled)
			if !slices.Equal(f.log, tc.want) || !slices.Contains(f.graph.names, enrolledFenceDirectory) {
				t.Fatalf("operations after cancellation = %v, entries %v", f.log, f.graph.names)
			}

			f.records.onWriteReclaim, f.records.onRemoveEnrollment = nil, nil
			f.records.outcomes, f.log, f.graph.closed, f.opened = nil, nil, false, false
			out := f.run(t, NodeProvisionRequest{ReclaimRetired: true})
			if out.Outcome != NodeProvisionCreated || out.Reclaimed == nil || len(f.records.evidence) != 1 {
				t.Fatalf("resumed reclaim = %+v (evidence %d)", out, len(f.records.evidence))
			}
		})
	}
}
