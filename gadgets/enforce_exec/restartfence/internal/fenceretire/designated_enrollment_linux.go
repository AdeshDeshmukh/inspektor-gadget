//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	projectedEnrollmentPath = "/var/run/kubescape-fence-retirement/enrollment.json"
	maxAuthorityRecord      = 4096
	maxEnrollmentRecord     = 1 << 20
	graphBoundScopeFormat   = 2
)

// The host-provisioned, read-only anchor selects this node's one release
// scope by pinning the exact detached document before the document is parsed.
// The document is allowed to be delivered by an otherwise untrusted volume.
type authorityRecord struct {
	Format           int    `json:"format"`
	EnrollmentSHA256 string `json:"enrollmentSHA256"`
	LocalNode        string `json:"localNode"`
}

type enrollmentRecord struct {
	Format            int                `json:"format"`
	Namespace         string             `json:"namespace"`
	Release           string             `json:"release"`
	ReleaseUID        string             `json:"releaseUID"`
	Revision          int                `json:"revision"`
	ServiceAccount    string             `json:"serviceAccount"`
	ServiceAccountUID string             `json:"serviceAccountUID"`
	CA                string             `json:"caSHA256"`
	Selector          string             `json:"selector"`
	Targets           []enrollmentTarget `json:"targets"`
}

type enrollmentTarget struct {
	Node        string                `json:"node"`
	UID         string                `json:"nodeUID"`
	Boot        string                `json:"bootID"`
	Hook        string                `json:"hook"`
	Manifest    string                `json:"hookSHA256"`
	AdmittedJob string                `json:"admittedJobSHA256"`
	AdmittedPod string                `json:"admittedPodSHA256"`
	Graph       graphEnrollmentRecord `json:"graph"`
}

// The birth and both digests come from independent pristine provisioning; the boot
// is inherited from precisely this target's independently enrolled identity.
// The manifest digest is over the frozen pin manifest, not the Helm manifest.
type graphEnrollmentRecord struct {
	Birth          string `json:"birth"`
	ObjectSHA256   string `json:"objectSHA256"`
	ManifestSHA256 string `json:"manifestSHA256"`
}

type enrolledGraphIdentity struct {
	bootID                              string
	birth, objectSHA256, manifestSHA256 [32]byte
}

func parseGraphEnrollment(bootID string, raw graphEnrollmentRecord) (enrolledGraphIdentity, bool) {
	birth, birthOK := parseEnrollmentDigest(raw.Birth)
	object, objectOK := parseEnrollmentDigest(raw.ObjectSHA256)
	manifest, manifestOK := parseEnrollmentDigest(raw.ManifestSHA256)
	if !birthOK || !objectOK || !manifestOK {
		return enrolledGraphIdentity{}, false
	}
	return enrolledGraphIdentity{bootID: bootID, birth: birth, objectSHA256: object, manifestSHA256: manifest}, true
}

type designatedScope struct {
	local            enrollment
	api              apiEnrollment
	fleet            fleetEnrollment
	admitted         admittedDigests
	graph            enrolledGraphIdentity
	authoritySHA256  [32]byte
	enrollmentSHA256 [32]byte
}

// This is evidence, not authority to perform retirement or to self-enroll.
// It joins the observed invocation with the expected original local graph;
// the graph identity must never be filled from a graph the helper inspects.
type designatedObservation struct {
	intent readback
	graph  enrolledGraphIdentity
}

// decodeEnrollmentJSON requires the exact record representation produced by
// this version's schema. A round trip rejects ambiguity (case aliases,
// duplicate or unknown names, reordered members, or trailing bytes).
func decodeEnrollmentJSON[T any](raw []byte, record *T, limit int) bool {
	if len(raw) == 0 || len(raw) > limit || json.Unmarshal(raw, record) != nil {
		return false
	}
	exact, err := json.Marshal(record)
	return err == nil && bytes.Equal(raw, exact)
}

func parseEnrollmentDigest(field string) ([32]byte, bool) {
	if len(field) != 64 || field != strings.ToLower(field) {
		return [32]byte{}, false
	}
	raw, err := hex.DecodeString(field)
	if err != nil || len(raw) != 32 || [32]byte(raw) == ([32]byte{}) {
		return [32]byte{}, false
	}
	return [32]byte(raw), true
}

func exactOpaqueUID(uid string) bool {
	if len(uid) == 0 || len(uid) > 128 {
		return false
	}
	for _, c := range uid {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func bindDesignatedScope(anchorRaw, scopeRaw []byte) (designatedScope, error) {
	var anchor authorityRecord
	if !decodeEnrollmentJSON(anchorRaw, &anchor, maxAuthorityRecord) || anchor.Format != 1 ||
		len(validation.IsDNS1123Subdomain(anchor.LocalNode)) != 0 {
		return designatedScope{}, fmt.Errorf("%w: invalid node authority anchor", errEnrollment)
	}
	hash, ok := parseEnrollmentDigest(anchor.EnrollmentSHA256)
	if !ok || len(scopeRaw) == 0 || len(scopeRaw) > maxEnrollmentRecord ||
		hash != sha256.Sum256(scopeRaw) {
		return designatedScope{}, fmt.Errorf("%w: detached release enrollment does not match local authority", errEnrollment)
	}
	var rec enrollmentRecord
	if !decodeEnrollmentJSON(scopeRaw, &rec, maxEnrollmentRecord) || rec.Format != graphBoundScopeFormat ||
		len(validation.IsDNS1123Label(rec.Namespace)) != 0 ||
		len(rec.Release) > 53 || len(validation.IsDNS1123Subdomain(rec.Release)) != 0 ||
		len(validation.IsDNS1123Subdomain(rec.ServiceAccount)) != 0 || rec.Revision <= 0 ||
		!exactOpaqueUID(rec.ReleaseUID) || !exactOpaqueUID(rec.ServiceAccountUID) ||
		len(rec.Targets) == 0 || len(rec.Targets) > maxFleetTargets {
		return designatedScope{}, fmt.Errorf("%w: invalid designated release enrollment", errEnrollment)
	}
	ca, ok := parseEnrollmentDigest(rec.CA)
	if !ok {
		return designatedScope{}, fmt.Errorf("%w: invalid enrolled API trust digest", errEnrollment)
	}

	scope := designatedScope{
		local:            enrollment{namespace: rec.Namespace, release: rec.Release, releaseUID: rec.ReleaseUID, revision: rec.Revision},
		api:              apiEnrollment{serviceAccount: rec.ServiceAccount, serviceAccountUID: rec.ServiceAccountUID, caDigest: ca},
		fleet:            fleetEnrollment{selector: rec.Selector, targets: make([]fleetTarget, 0, len(rec.Targets))},
		authoritySHA256:  sha256.Sum256(anchorRaw),
		enrollmentSHA256: hash,
	}
	births := make(map[[32]byte]struct{}, len(rec.Targets))
	for _, target := range rec.Targets {
		hash, ok := parseEnrollmentDigest(target.Manifest)
		if !ok || !exactOpaqueUID(target.UID) || !canonicalBootID(target.Boot) {
			return designatedScope{}, fmt.Errorf("%w: invalid enrolled target identity", errEnrollment)
		}
		job, jobOK := parseEnrollmentDigest(target.AdmittedJob)
		pod, podOK := parseEnrollmentDigest(target.AdmittedPod)
		if !jobOK || !podOK {
			return designatedScope{}, fmt.Errorf("%w: no exact admitted workload fingerprints for an enrolled target", errEnrollment)
		}
		graph, ok := parseGraphEnrollment(target.Boot, target.Graph)
		if !ok {
			return designatedScope{}, fmt.Errorf("%w: no complete original graph identity for an enrolled target", errEnrollment)
		}
		if _, duplicate := births[graph.birth]; duplicate {
			return designatedScope{}, fmt.Errorf("%w: enrolled targets share a graph birth", errEnrollment)
		}
		births[graph.birth] = struct{}{}
		member := fleetTarget{node: target.Node, nodeUID: target.UID, bootID: target.Boot,
			hook: target.Hook, manifestDigest: hash}
		scope.fleet.targets = append(scope.fleet.targets, member)
		if target.Node == anchor.LocalNode {
			scope.local.node, scope.local.nodeUID, scope.local.bootID = member.node, member.nodeUID, member.bootID
			scope.local.hook, scope.local.manifestDigest = member.hook, member.manifestDigest
			scope.admitted = admittedDigests{job: job, pod: pod}
			scope.graph = graph
		}
	}
	if err := validateFleet(scope.fleet); err != nil {
		return designatedScope{}, err
	}
	if scope.local.node == "" {
		return designatedScope{}, fmt.Errorf("%w: local authority node is not enrolled", errEnrollment)
	}
	return scope, nil
}

type enrollmentObserver func(context.Context, enrollment, apiEnrollment, fleetEnrollment, admittedDigests) (readback, error)

func observeWithEnrollment(ctx context.Context, anchorRead func() ([]byte, error), projectedRead func(string, int64) ([]byte, error), observe enrollmentObserver) (designatedObservation, error) {
	if observe == nil {
		return designatedObservation{}, errEnrollment
	}
	return withProtectedScope(ctx, anchorRead, projectedRead, func(ctx context.Context, scope designatedScope) (designatedObservation, error) {
		return observeBoundScope(ctx, scope, observe)
	})
}

func observeBoundScope(ctx context.Context, scope designatedScope, observe enrollmentObserver) (designatedObservation, error) {
	got, err := observe(ctx, scope.local, scope.api, scope.fleet, scope.admitted)
	if err != nil {
		return designatedObservation{}, err
	}
	if err := ctx.Err(); err != nil {
		return designatedObservation{}, err
	}
	if got.node != scope.local.node || got.podNode != scope.local.node || got.nodeUID != scope.local.nodeUID ||
		got.localBootID != scope.graph.bootID {
		return designatedObservation{}, errNode
	}
	return designatedObservation{intent: got, graph: scope.graph}, nil
}

func withProtectedScope[T any](ctx context.Context, anchorRead func() ([]byte, error), projectedRead func(string, int64) ([]byte, error), use func(context.Context, designatedScope) (T, error)) (T, error) {
	var zero T
	if ctx == nil || anchorRead == nil || projectedRead == nil || use == nil {
		return zero, errEnrollment
	}
	ctx, cancel := context.WithTimeout(ctx, intentReadTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	anchor, err := anchorRead()
	if err != nil {
		return zero, err
	}
	// Keep the exact first sampled bytes even if providers reuse a buffer.
	anchor = bytes.Clone(anchor)
	projected, err := projectedRead(projectedEnrollmentPath, maxEnrollmentRecord)
	if err != nil {
		return zero, errEnrollment
	}
	scope, err := bindDesignatedScope(anchor, projected)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	got, err := use(ctx, scope)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	last, err := anchorRead()
	if err != nil || !bytes.Equal(anchor, last) {
		return zero, fmt.Errorf("%w: local authority changed during observation", errEnrollment)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return got, nil
}
