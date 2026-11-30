//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

const ownPod = "own-current-pod"

func exactIntent() (enrollment, readback, time.Time) {
	when := time.Unix(1_700_000_000, 0)
	digest := sha256.Sum256([]byte("exact enrolled Helm hook manifest"))
	want := enrollment{
		namespace: "fence-system", release: "node-policy", releaseUID: "release-storage-uid", revision: 3,
		hook: "node-policy-retire-node-a", manifestDigest: digest,
		node: "node-a", nodeUID: "node-api-uid-a", bootID: "node-current-boot",
	}
	got := readback{
		namespace: want.namespace, release: want.release, releaseUID: want.releaseUID, revision: want.revision,
		releaseStatus: "uninstalling", hook: want.hook, hookPhase: "Running", preDeleteOnly: true, manifestDigest: digest,
		hookStarted: when, jobNamespace: want.namespace, jobName: want.hook, jobUID: "current-job-uid",
		jobCreated: when.Add(time.Second), podNamespace: want.namespace, podUID: ownPod,
		podJobName: want.hook, podJobUID: "current-job-uid", podCreated: when.Add(2 * time.Second),
		podNode: want.node, node: want.node, nodeUID: want.nodeUID, localBootID: want.bootID,
	}
	return want, got, when.Add(3 * time.Second)
}

func TestCheckIntent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*enrollment, *readback, *time.Time)
		err    error
	}{
		{"exact current pre-delete", nil, nil},
		{"absent enrollment", func(e *enrollment, _ *readback, _ *time.Time) { *e = enrollment{} }, errEnrollment},
		{"still deployed", func(_ *enrollment, r *readback, _ *time.Time) { r.releaseStatus = "deployed" }, errRelease},
		{"ordinary upgrade", func(_ *enrollment, r *readback, _ *time.Time) { r.releaseStatus = "pending-upgrade" }, errRelease},
		{"release recreated", func(_ *enrollment, r *readback, _ *time.Time) { r.releaseUID = "recreated-uid" }, errRelease},
		{"wrong release revision", func(_ *enrollment, r *readback, _ *time.Time) { r.revision++ }, errRelease},
		{"hook missing", func(_ *enrollment, r *readback, _ *time.Time) { r.hook = "" }, errRelease},
		{"hook has another lifecycle trigger", func(_ *enrollment, r *readback, _ *time.Time) { r.preDeleteOnly = false }, errRelease},
		{"hook no longer running", func(_ *enrollment, r *readback, _ *time.Time) { r.hookPhase = "Succeeded" }, errRelease},
		{"hook already completed", func(_ *enrollment, r *readback, n *time.Time) { r.hookCompleted = *n }, errRelease},
		{"stored hook differs", func(_ *enrollment, r *readback, _ *time.Time) { r.manifestDigest[0] ^= 1 }, errRelease},
		{"exact stale boundary", func(_ *enrollment, r *readback, n *time.Time) { *n = r.hookStarted.Add(intentLifetime) }, errRelease},
		{"future hook", func(_ *enrollment, r *readback, n *time.Time) { r.hookStarted = n.Add(time.Second) }, errRelease},
		{"leftover named Job", func(_ *enrollment, r *readback, _ *time.Time) { r.jobCreated = r.hookStarted.Add(-time.Second) }, errJob},
		{"same API timestamp second", func(_ *enrollment, r *readback, _ *time.Time) {
			r.jobCreated = r.hookStarted
			r.hookStarted = r.hookStarted.Add(time.Millisecond)
		}, nil},
		{"deleting Job", func(_ *enrollment, r *readback, _ *time.Time) { r.jobDeleting = true }, errJob},
		{"Job missing", func(_ *enrollment, r *readback, _ *time.Time) { r.jobUID = "" }, errJob},
		{"Pod owns prior Job UID", func(_ *enrollment, r *readback, _ *time.Time) { r.podJobUID = "some-other-uid" }, errPod},
		{"different Pod in same Job", func(_ *enrollment, r *readback, _ *time.Time) { r.podUID = "sibling-pod" }, errPod},
		{"Pod from wrong namespace", func(_ *enrollment, r *readback, _ *time.Time) { r.podNamespace = "default" }, errPod},
		{"Pod already stopping", func(_ *enrollment, r *readback, _ *time.Time) { r.podDeleting = true }, errPod},
		{"wrong selected node", func(_ *enrollment, r *readback, _ *time.Time) { r.podNode = "node-b" }, errNode},
		{"same node name different UID", func(_ *enrollment, r *readback, _ *time.Time) { r.nodeUID = "node-replacement" }, errNode},
		{"node being deleted", func(_ *enrollment, r *readback, _ *time.Time) { r.nodeDeleting = true }, errNode},
		{"prior boot enrollment", func(_ *enrollment, r *readback, _ *time.Time) { r.localBootID = "boot-that-was-not-enrolled" }, errNode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, r, now := exactIntent()
			if tc.change != nil {
				tc.change(&e, &r, &now)
			}
			if err := checkIntent(e, ownPod, r, now); !errors.Is(err, tc.err) {
				t.Errorf("intent result %v, want %v", err, tc.err)
			}
		})
	}
	t.Run("missing authenticated Pod", func(t *testing.T) {
		e, r, now := exactIntent()
		if err := checkIntent(e, "", r, now); !errors.Is(err, errPod) {
			t.Errorf("intent result %v, want %v", err, errPod)
		}
	})
}
