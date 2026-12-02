//go:build linux && fence_retirement_helper && fence_retirement_provisioner && go1.27

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/restartfence/internal/fenceretire"
)

// Node-local provisioning outcomes. A refusal is an outcome, not a failure of
// the provisioner: the caller decides what to do with it.
const (
	NodeProvisionCreated = "created"
	NodeProvisionNoOp    = "no-op"
	NodeProvisionRefused = "refused"
)

// NodeProvisionReason says why node-local provisioning refused.
type NodeProvisionReason string

const (
	ReasonInvalidRequest     NodeProvisionReason = "invalid-request"
	ReasonNotRoot            NodeProvisionReason = "not-root"
	ReasonBootUnknown        NodeProvisionReason = "boot-unknown"
	ReasonRecordDirUntrusted NodeProvisionReason = "record-dir-untrusted"
	// Unsupported node (ErrUnsupportedNode): nothing was created.
	ReasonUnsupportedArch NodeProvisionReason = "unsupported-arch"
	ReasonBPFLSMInactive  NodeProvisionReason = "bpf-lsm-inactive"
	ReasonCgroupV1        NodeProvisionReason = "cgroup-v1"
	ReasonNodeCheckFailed NodeProvisionReason = "node-check-failed"
	ReasonFleetManaged    NodeProvisionReason = "fleet-managed"
	ReasonRecordUntrusted NodeProvisionReason = "record-untrusted"
	ReasonGraphLocked     NodeProvisionReason = "graph-locked"
	ReasonGraphParent     NodeProvisionReason = "graph-parent"
	// The boot ID read when the fence input is prepared differs from the one
	// read at the start of the run (both are runtime reads, never the object's).
	ReasonBootMismatch     NodeProvisionReason = "boot-mismatch"
	ReasonForeignEntry     NodeProvisionReason = "foreign-entry"
	ReasonPendingSet       NodeProvisionReason = "pending-set"
	ReasonUnadoptableGraph NodeProvisionReason = "unadoptable-graph"
	ReasonRetired          NodeProvisionReason = "retired"
	ReasonRecordMismatch   NodeProvisionReason = "record-mismatch"
	ReasonGraphNoRecord    NodeProvisionReason = "graph-without-record"
	ReasonStaleRecord      NodeProvisionReason = "stale-record"
	ReasonReclaimFailed    NodeProvisionReason = "reclaim-failed"
	ReasonCreateFailed     NodeProvisionReason = "create-failed"
	ReasonRecordFailed     NodeProvisionReason = "record-write-failed"
	// The run's context was cancelled or its deadline expired.
	ReasonCanceled NodeProvisionReason = "canceled"
)

// NodeProvisionRequest carries only diagnostics and the caller's reclaim
// decision. The root, object, boot and record directory are fixed.
type NodeProvisionRequest struct {
	Node, Namespace, Release string
	// ReclaimRetired allows removing a retired tombstone of this object and
	// boot before creating a fresh graph. A fresh graph adopted by an agent
	// that is then deleted is armed with no owner, so the caller passes it
	// only when no FenceRetirement request exists for its namespace and
	// release (API unreachable: not passed), its own DaemonSet has no
	// deletionTimestamp, and its retirement consumer retires any adopted
	// graph whenever a request for its release exists. See the README.
	ReclaimRetired bool
}

// NodeProvisionOutcome is returned to the caller on every run. It is written
// to the record directory only once that directory is trusted (not, for
// example, for a non-root run); Recorded reports whether the write happened
// and RecordError why it did not.
type NodeProvisionOutcome struct {
	Format         int                 `json:"format"`
	Outcome        string              `json:"outcome"`
	Reason         NodeProvisionReason `json:"reason,omitempty"`
	Detail         string              `json:"detail,omitempty"`
	BootID         string              `json:"bootID,omitempty"`
	Node           string              `json:"node,omitempty"`
	Namespace      string              `json:"namespace,omitempty"`
	Release        string              `json:"release,omitempty"`
	Birth          string              `json:"birth,omitempty"`
	ObjectSHA256   string              `json:"objectSHA256,omitempty"`
	ManifestSHA256 string              `json:"manifestSHA256,omitempty"`
	Reclaimed      *NodeReclaim        `json:"reclaimed,omitempty"`
	// Recorded is true when this outcome was written to the record
	// directory; RecordError says why it was not.
	Recorded    bool   `json:"recorded"`
	RecordError string `json:"recordError,omitempty"`
}

// Err maps the outcome to the package sentinels: nil when a graph is
// enrolled for this boot, ErrUnsupportedNode or ErrRetired where they apply,
// otherwise a plain error naming the reason.
func (o NodeProvisionOutcome) Err() error {
	switch {
	case o.Outcome == NodeProvisionCreated || o.Outcome == NodeProvisionNoOp:
		return nil
	case o.Reason == ReasonUnsupportedArch || o.Reason == ReasonBPFLSMInactive || o.Reason == ReasonCgroupV1:
		return fmt.Errorf("%w: %s", ErrUnsupportedNode, o.Detail)
	case o.Reason == ReasonRetired:
		return fmt.Errorf("%w: %s", ErrRetired, o.Detail)
	default:
		return fmt.Errorf("node-local fence provisioning refused (%s): %s", o.Reason, o.Detail)
	}
}

// NodeReclaim is the evidence of a removed set, written before removal.
type NodeReclaim struct {
	// Kind is "retired" (state read back as retired) or "never-registered"
	// (last issued incarnation 0, no live owner, empty census).
	Kind            string        `json:"kind"`
	Set             string        `json:"set"`
	Birth           string        `json:"birth,omitempty"`
	ObjectSHA256    string        `json:"objectSHA256,omitempty"`
	ManifestSHA256  string        `json:"manifestSHA256,omitempty"`
	LastIncarnation uint64        `json:"lastIncarnation"`
	CensusRows      int           `json:"censusRows"`
	Counters        []NodeCounter `json:"counters,omitempty"`
}

// NodeCounter is one cgroup's cumulative counters at reclaim time.
type NodeCounter struct {
	CgroupID uint64 `json:"cgroupID"`
	Totals
}

const (
	reclaimRetired         = "retired"
	reclaimNeverRegistered = "never-registered"
)

// ProvisionNodeLocal is the node-local (per-boot) provisioning entry run by
// node-agent as a separate process before OpenDesignated. It derives the boot
// and object itself, never adopts or registers, and never changes an armed or
// registered graph. Every run returns an outcome; it is also recorded once the
// record directory is trusted (see NodeProvisionOutcome.Recorded).
func ProvisionNodeLocal(ctx context.Context, req NodeProvisionRequest) NodeProvisionOutcome {
	return runNodeProvision(ctx, req, hostNodeProvisionEnv())
}

// The record store and graph backend are seams for tests; production binds
// fixed host paths in hostNodeProvisionEnv.
type nodeRecordStore interface {
	Prepare() error
	Enrollment(boot string) (fenceretire.NodeEnrollment, []byte, error)
	FleetManaged() (bool, error)
	WriteEnrollment(fenceretire.NodeEnrollment) error
	RemoveEnrollment(boot string) error
	WriteOutcome(boot string, raw []byte) error
	WriteReclaim(boot string, id [32]byte, raw []byte) error
	MarkRetiredReclaim(boot string) error
	RetiredReclaimMarked(boot string) (bool, error)
}

// nodeGraphSession runs with the enrolled graph's parent lock held.
type nodeGraphSession interface {
	entries() ([]string, error)
	inspectGraph() (nodeGraphView, error)
	inspectPending() (nodeGraphView, error)
	// reclaim removes the inspected enrolled graph or pending set; it refuses
	// if the directory is not the one last inspected, and stops between
	// removal steps once ctx is done (the next run resumes).
	reclaim(ctx context.Context, set string) error
	create(ctx context.Context, confirm func() error) (enrolledGraphReceipt, error)
	close() error
}

// nodeGraphView is what a reclaim decision may rely on, read under the lock.
type nodeGraphView struct {
	receipt         enrolledGraphReceipt
	state           uint64
	lastIncarnation uint64
	census          int
	counts          map[uint64]Totals
	// Pending sets only: whether a link pin exists, and whether every map
	// the proof reads (state, owner, census) is pinned.
	links, complete bool
}

func (v nodeGraphView) neverRegistered() bool {
	return v.state == 0 && v.lastIncarnation == 0 && v.census == 0 && (!v.links || v.complete)
}

func (v nodeGraphView) retired() bool { return v.state == retired && (!v.links || v.complete) }

type nodeProvisionEnv struct {
	euid     func() int
	bootID   func() (string, error)
	object   func() ([]byte, error)
	bpfLSM   func() error
	cgroupV2 func() error
	records  nodeRecordStore
	open     func(object []byte, boot string) (nodeGraphSession, error)
}

func hostNodeProvisionEnv() nodeProvisionEnv {
	return nodeProvisionEnv{
		euid: os.Geteuid, bootID: fenceretire.LocalBootID, object: Object,
		bpfLSM: hostBPFLSMActive, cgroupV2: checkCgroupV2,
		records: fenceretire.HostNodeRecords(),
		open: func(object []byte, boot string) (nodeGraphSession, error) {
			return openKernelNodeGraph(EnrolledGraphRoot, object, boot)
		},
	}
}

func runNodeProvision(ctx context.Context, req NodeProvisionRequest, env nodeProvisionEnv) (out NodeProvisionOutcome) {
	out = NodeProvisionOutcome{Format: 1, Outcome: NodeProvisionRefused, Node: req.Node, Namespace: req.Namespace, Release: req.Release}
	recordable := false
	defer func() {
		if !recordable {
			if out.RecordError == "" {
				out.RecordError = "no trusted record directory for this boot"
			}
			return
		}
		out.Recorded = true
		raw, err := json.Marshal(out)
		if err == nil {
			err = env.records.WriteOutcome(out.BootID, raw)
		}
		if err != nil {
			out.Recorded, out.RecordError = false, err.Error()
		}
	}()
	refuse := func(reason NodeProvisionReason, err error) NodeProvisionOutcome {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			reason = ReasonCanceled
		}
		out.Outcome, out.Reason = NodeProvisionRefused, reason
		if err != nil {
			out.Detail = err.Error()
		}
		return out
	}
	if ctx == nil || env.records == nil || env.open == nil {
		return refuse(ReasonInvalidRequest, errors.New("incomplete provisioning request"))
	}
	if !fenceretire.ValidNodeDiagnostics(req.Node, req.Namespace, req.Release) {
		return refuse(ReasonInvalidRequest, errors.New("node, namespace or release is not a valid name"))
	}
	if env.euid() != 0 {
		return refuse(ReasonNotRoot, errors.New("node-local provisioning requires root"))
	}
	boot, err := env.bootID()
	if err != nil {
		return refuse(ReasonBootUnknown, err)
	}
	out.BootID = boot
	if err := env.records.Prepare(); err != nil {
		return refuse(ReasonRecordDirUntrusted, err)
	}
	recordable = true

	// Node support is checked before anything under bpffs is created.
	object, err := env.object()
	if err != nil {
		if errors.Is(err, ErrUnsupportedNode) {
			return refuse(ReasonUnsupportedArch, err)
		}
		return refuse(ReasonNodeCheckFailed, err)
	}
	digest := sha256.Sum256(object)
	out.ObjectSHA256 = hex.EncodeToString(digest[:])
	for _, check := range []struct {
		run    func() error
		reason NodeProvisionReason
	}{{env.bpfLSM, ReasonBPFLSMInactive}, {env.cgroupV2, ReasonCgroupV1}} {
		if err := check.run(); err != nil {
			if errors.Is(err, ErrUnsupportedNode) {
				return refuse(check.reason, err)
			}
			return refuse(ReasonNodeCheckFailed, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return refuse(ReasonCanceled, err)
	}
	// The fleet-wide qualification enrollment owns its nodes' graphs. This
	// early check only keeps the parent from being created on such a node;
	// the decision below uses what is read under the lock.
	fleetManaged := func() error {
		if managed, err := env.records.FleetManaged(); err != nil || managed {
			return errors.Join(errors.New("node has the fleet-wide enrollment directory"), err)
		}
		return nil
	}
	if err := fleetManaged(); err != nil {
		return refuse(ReasonFleetManaged, err)
	}

	session, err := env.open(object, boot)
	if err != nil {
		switch {
		case errors.Is(err, unix.EWOULDBLOCK):
			return refuse(ReasonGraphLocked, err)
		case errors.Is(err, errNodeBootMismatch):
			return refuse(ReasonBootMismatch, err)
		}
		return refuse(ReasonGraphParent, err)
	}
	defer func() {
		if err := session.close(); err != nil {
			out.Detail = strings.TrimSpace(out.Detail + "; unlock: " + err.Error())
		}
	}()
	// Another provisioner may have created and recorded a graph between the
	// checks above and the lock: the record and the fleet check are read
	// only now.
	if err := fleetManaged(); err != nil {
		return refuse(ReasonFleetManaged, err)
	}
	record, recorded, err := readNodeRecord(env.records, boot)
	if err != nil {
		return refuse(ReasonRecordUntrusted, err)
	}
	// A retired reclaim this boot (complete or interrupted) keeps the
	// caller's opt-in required for every later reclaim or create this boot:
	// an interrupted one can leave a set, or nothing, that no longer reads as
	// retired.
	retiredReclaimed, err := env.records.RetiredReclaimMarked(boot)
	if err != nil {
		return refuse(ReasonRecordUntrusted, err)
	}
	optInMissing := func() bool { return retiredReclaimed && !req.ReclaimRetired }
	errRetiredReclaimed := fmt.Errorf("%w: a retired graph was reclaimed this boot; a fresh graph needs ReclaimRetired again", ErrRetired)
	names, err := session.entries()
	if err != nil {
		return refuse(ReasonGraphParent, err)
	}
	pending := enrolledFenceDirectory + "_tmp"
	var hasGraph, hasPending bool
	for _, name := range names {
		switch name {
		case enrolledFenceDirectory:
			hasGraph = true
		case pending:
			hasPending = true
		default:
			return refuse(ReasonForeignEntry, fmt.Errorf("unreconciled fence entry %q (retained)", name))
		}
	}

	reclaim := func(set string, view nodeGraphView, kind string) error {
		// Nothing is removed once the run is cancelled.
		if err := ctx.Err(); err != nil {
			return err
		}
		evidence := &NodeReclaim{Kind: kind, Set: set, LastIncarnation: view.lastIncarnation, CensusRows: view.census}
		id := [32]byte(view.receipt.birth)
		if view.receipt.complete() {
			evidence.Birth = hex.EncodeToString(view.receipt.birth[:])
			evidence.ObjectSHA256 = hex.EncodeToString(view.receipt.objectSHA256[:])
			evidence.ManifestSHA256 = hex.EncodeToString(view.receipt.manifestSHA256[:])
		} else if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		for _, cgroup := range slices.Sorted(maps.Keys(view.counts)) {
			evidence.Counters = append(evidence.Counters, NodeCounter{CgroupID: cgroup, Totals: view.counts[cgroup]})
		}
		raw, err := json.Marshal(evidence)
		if err != nil {
			return err
		}
		// Dump the evidence, then drop the record, then the set: a crash in
		// between leaves a set without a record, which stays reclaimable.
		if kind == reclaimRetired {
			if err := env.records.MarkRetiredReclaim(boot); err != nil {
				return fmt.Errorf("mark retired reclaim: %w", err)
			}
		}
		if err := env.records.WriteReclaim(boot, id, raw); err != nil {
			return fmt.Errorf("record reclaim evidence: %w", err)
		}
		// Each removal step rechecks the context; a stop in between is
		// resumed by the next run (identical evidence is accepted).
		if err := ctx.Err(); err != nil {
			return err
		}
		if recorded {
			if err := env.records.RemoveEnrollment(boot); err != nil {
				return fmt.Errorf("remove node enrollment: %w", err)
			}
			recorded = false
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := session.reclaim(ctx, set); err != nil {
			return fmt.Errorf("remove %s: %w", set, err)
		}
		out.Reclaimed = evidence
		return nil
	}

	switch {
	case hasGraph && hasPending:
		return refuse(ReasonForeignEntry, fmt.Errorf("pending set %q beside the enrolled graph (retained)", pending))
	case hasPending:
		view, err := session.inspectPending()
		if err != nil {
			return refuse(ReasonPendingSet, err)
		}
		kind := ""
		switch {
		case view.neverRegistered():
			kind = reclaimNeverRegistered
		case view.retired() && req.ReclaimRetired:
			kind = reclaimRetired
		default:
			return refuse(ReasonPendingSet, fmt.Errorf("pending set %q has no never-registered proof (retained; reboot required)", pending))
		}
		if recorded {
			return refuse(ReasonStaleRecord, errors.New("node enrollment exists without a published graph"))
		}
		if optInMissing() {
			return refuse(ReasonRetired, errRetiredReclaimed)
		}
		if err := reclaim(pending, view, kind); err != nil {
			return refuse(ReasonReclaimFailed, err)
		}
	case hasGraph:
		view, err := session.inspectGraph()
		if err != nil {
			return refuse(ReasonUnadoptableGraph, err)
		}
		out.Birth = hex.EncodeToString(view.receipt.birth[:])
		out.ManifestSHA256 = hex.EncodeToString(view.receipt.manifestSHA256[:])
		matches := recorded && nodeRecordMatches(record, view.receipt)
		switch {
		case view.retired():
			if !req.ReclaimRetired {
				return refuse(ReasonRetired, ErrRetired)
			}
			if recorded && !matches {
				return refuse(ReasonRecordMismatch, errors.New("retired graph does not match this boot's node enrollment"))
			}
			if err := reclaim(enrolledFenceDirectory, view, reclaimRetired); err != nil {
				return refuse(ReasonReclaimFailed, err)
			}
		case matches:
			out.Outcome = NodeProvisionNoOp
			return out
		case recorded:
			return refuse(ReasonRecordMismatch, errors.New("enrolled graph does not match this boot's node enrollment"))
		case view.neverRegistered():
			if optInMissing() {
				return refuse(ReasonRetired, errRetiredReclaimed)
			}
			if err := reclaim(enrolledFenceDirectory, view, reclaimNeverRegistered); err != nil {
				return refuse(ReasonReclaimFailed, err)
			}
		default:
			return refuse(ReasonGraphNoRecord, errors.New("enrolled graph without a node enrollment has registered (retained; reboot required)"))
		}
		out.Birth, out.ManifestSHA256 = "", ""
	}

	if recorded {
		return refuse(ReasonStaleRecord, errors.New("node enrollment exists without a published graph"))
	}
	if optInMissing() {
		return refuse(ReasonRetired, errRetiredReclaimed)
	}
	if err := ctx.Err(); err != nil {
		return refuse(ReasonCanceled, err)
	}
	receipt, err := session.create(ctx, func() error {
		// Under the lock, between the two absence checks: still no record
		// for this boot and still not fleet-managed.
		if _, present, err := readNodeRecord(env.records, boot); err != nil || present {
			return errors.Join(errors.New("node enrollment appeared during provisioning"), err)
		}
		if managed, err := env.records.FleetManaged(); err != nil || managed {
			return errors.Join(errors.New("fleet enrollment appeared during provisioning"), err)
		}
		return nil
	})
	if err != nil {
		return refuse(ReasonCreateFailed, err)
	}
	if !receipt.complete() || receipt.bootID != boot || receipt.objectSHA256 != digest {
		return refuse(ReasonCreateFailed, errEnrolledGraphIdentity)
	}
	out.Birth = hex.EncodeToString(receipt.birth[:])
	out.ManifestSHA256 = hex.EncodeToString(receipt.manifestSHA256[:])
	// A graph without a record is never adopted and, never registered, is
	// reclaimed by the next run.
	if err := env.records.WriteEnrollment(fenceretire.NodeEnrollment{
		BootID: boot, Node: req.Node, Namespace: req.Namespace, Release: req.Release,
		Birth: receipt.birth, ObjectSHA256: receipt.objectSHA256, ManifestSHA256: receipt.manifestSHA256,
	}); err != nil {
		return refuse(ReasonRecordFailed, err)
	}
	out.Outcome, out.Reason, out.Detail = NodeProvisionCreated, "", ""
	return out
}

func readNodeRecord(records nodeRecordStore, boot string) (fenceretire.NodeEnrollment, bool, error) {
	got, _, err := records.Enrollment(boot)
	if errors.Is(err, fenceretire.ErrNodeEnrollmentAbsent) {
		return fenceretire.NodeEnrollment{}, false, nil
	}
	if err != nil {
		return fenceretire.NodeEnrollment{}, false, err
	}
	return got, true, nil
}

func nodeRecordMatches(record fenceretire.NodeEnrollment, receipt enrolledGraphReceipt) bool {
	return receipt.complete() && record.BootID == receipt.bootID && record.Birth == [32]byte(receipt.birth) &&
		record.ObjectSHA256 == receipt.objectSHA256 && record.ManifestSHA256 == receipt.manifestSHA256
}

// hostBPFLSMActive reads the active LSM list on the host. A list without
// "bpf" is ErrUnsupportedNode; an unreadable list is a plain error.
func hostBPFLSMActive() error {
	paths := []string{"/sys/kernel/security/lsm"}
	if host := os.Getenv("HOST_ROOT"); host != "" && host != "/" {
		paths = append([]string{filepath.Join(host, "sys/kernel/security/lsm")}, paths...)
	}
	var errs error
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		return bpfInLSMList(string(raw))
	}
	return fmt.Errorf("read the active LSM list: %w", errs)
}

func bpfInLSMList(list string) error {
	for _, name := range strings.Split(strings.TrimSpace(list), ",") {
		if strings.TrimSpace(name) == "bpf" {
			return nil
		}
	}
	return fmt.Errorf("%w: BPF LSM is not active (lsm list %q)", ErrUnsupportedNode, strings.TrimSpace(list))
}
