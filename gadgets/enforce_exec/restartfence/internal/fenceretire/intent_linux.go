//go:build linux && fence_retirement_helper && go1.27

// Package fenceretire implements the node-local boundary for Helm uninstall.
// It is not an ordinary node-agent lifecycle or policy-removal path.
package fenceretire

import (
	"errors"
	"time"
)

// releaseUID is the UID of the exact Helm storage record, not a release name
// or chart annotation. manifestDigest binds the enrolled pre-delete hook for
// this node. The enrollment must come from an independent, trusted source.
type enrollment struct {
	namespace      string
	release        string
	releaseUID     string
	revision       int
	hook           string
	manifestDigest [32]byte
	node           string
	nodeUID        string
	bootID         string
}

// These are readbacks from the authenticated release record and the API's
// exact Job/Pod/Node objects, plus the node-local boot identity. None may
// be constructed from caller arguments, labels, or hook annotations alone.
type readback struct {
	namespace      string
	release        string
	releaseUID     string
	revision       int
	releaseStatus  string
	hook           string
	hookPhase      string
	preDeleteOnly  bool
	manifestDigest [32]byte
	hookStarted    time.Time
	hookCompleted  time.Time

	jobNamespace string
	jobName      string
	jobUID       string
	jobCreated   time.Time
	jobDeleting  bool

	podNamespace string
	podUID       string
	podJobName   string
	podJobUID    string
	podCreated   time.Time
	podDeleting  bool
	podNode      string
	node         string
	nodeUID      string
	nodeDeleting bool
	localBootID  string
}

// Bound a crashed/stale Uninstalling record. The reader must also hold a
// current lifecycle readback up to the authenticated retirement operation.
const intentLifetime = 5 * time.Minute

var (
	errEnrollment = errors.New("fence retirement requires complete trusted enrollment")
	errRelease    = errors.New("fence retirement release is not in the enrolled pre-delete hook")
	errJob        = errors.New("fence retirement Job does not match the current pre-delete run")
	errPod        = errors.New("fence retirement Pod is not owned by the current Job")
	errNode       = errors.New("fence retirement node identity or boot does not match enrollment")
)

// checkIntent validates one local readback. ownPodUID must come from the
// authenticated invocation's own Pod. The Job owner fields must come from its
// exact controller OwnerReference. This check does not authenticate the
// reader, prove fleet coverage, or serve as a reusable authorization token.
func checkIntent(want enrollment, ownPodUID string, got readback, now time.Time) error {
	if want.namespace == "" || want.release == "" || want.releaseUID == "" || want.revision <= 0 ||
		want.hook == "" || want.manifestDigest == ([32]byte{}) ||
		want.node == "" || want.nodeUID == "" || want.bootID == "" {
		return errEnrollment
	}
	if now.IsZero() || got.namespace != want.namespace || got.release != want.release ||
		got.releaseUID != want.releaseUID || got.revision != want.revision ||
		got.releaseStatus != "uninstalling" || got.hook != want.hook ||
		got.hookPhase != "Running" || !got.preDeleteOnly || got.manifestDigest != want.manifestDigest ||
		got.hookStarted.IsZero() || !got.hookCompleted.IsZero() ||
		now.Before(got.hookStarted) || !now.Before(got.hookStarted.Add(intentLifetime)) {
		return errRelease
	}
	// Kubernetes API creationTimestamp has second precision. This is only a
	// stale-object screen; same-second times cannot prove creation authority.
	if got.jobNamespace != want.namespace || got.jobName != want.hook || got.jobUID == "" ||
		got.jobDeleting || got.jobCreated.IsZero() ||
		got.jobCreated.Before(got.hookStarted.Truncate(time.Second)) || got.jobCreated.After(now) {
		return errJob
	}
	if ownPodUID == "" || got.podUID != ownPodUID || got.podNamespace != want.namespace || got.podJobName != got.jobName ||
		got.podJobUID != got.jobUID || got.podDeleting || got.podCreated.IsZero() ||
		got.podCreated.Before(got.jobCreated) || got.podCreated.After(now) {
		return errPod
	}
	if got.podNode != want.node || got.node != want.node || got.nodeUID != want.nodeUID ||
		got.nodeDeleting || got.localBootID != want.bootID {
		return errNode
	}
	return nil
}
