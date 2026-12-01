//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"fmt"
	"slices"
	"time"

	"k8s.io/client-go/kubernetes"
)

const intentReadTimeout = 10 * time.Second

// observeIntent joins exact GET snapshots, only through the client's expected
// authenticated transport and independently held invocation/enrollment. The
// bracket detects a changed Helm record during this read; it cannot establish
// continuous authority, trusted launch or graph custody. No effect follows.
func observeIntent(ctx context.Context, kube kubernetes.Interface, want enrollment, ownPodName, ownPodUID, localBootID string, now func() time.Time) (readback, error) {
	return observeIntentWithFleet(ctx, kube, want, ownPodName, ownPodUID, localBootID, now, nil, nil)
}

type workloadCheck func(context.Context, readback) error

// observeFleetIntent verifies the frozen fleet in the same release bracket as
// the local association. Node listing is not proof of enrollment enforcement
// or of continuous reachability. It does not issue claims or perform effects.
func observeFleetIntent(ctx context.Context, kube kubernetes.Interface, want enrollment, ownPodName, ownPodUID, localBootID string, now func() time.Time, fleet fleetEnrollment) (readback, error) {
	return observeFleetIntentChecking(ctx, kube, want, ownPodName, ownPodUID, localBootID, now, fleet, nil)
}

func observeFleetIntentChecking(ctx context.Context, kube kubernetes.Interface, want enrollment, ownPodName, ownPodUID, localBootID string, now func() time.Time, fleet fleetEnrollment, check workloadCheck) (readback, error) {
	// Keep the single verified input set through both storage reads and the
	// Node snapshot. Endpoints do not get a reference to this copy.
	if len(fleet.targets) > maxFleetTargets {
		return readback{}, errFleet
	}
	fleet.targets = slices.Clone(fleet.targets)
	return observeIntentWithFleet(ctx, kube, want, ownPodName, ownPodUID, localBootID, now, &fleet, check)
}

func observeIntentWithFleet(ctx context.Context, kube kubernetes.Interface, want enrollment, ownPodName, ownPodUID, localBootID string, now func() time.Time, fleet *fleetEnrollment, check workloadCheck) (readback, error) {
	if kube == nil || now == nil || want.namespace == "" {
		return readback{}, errEnrollment
	}
	if ownPodName == "" || ownPodUID == "" {
		return readback{}, errPod
	}
	if localBootID == "" || localBootID != want.bootID {
		return readback{}, errNode
	}
	var hooks map[string][32]byte
	if fleet != nil {
		var err error
		hooks, err = enrolledFleetHooks(*fleet, want)
		if err != nil {
			return readback{}, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, intentReadTimeout)
	defer cancel()
	secrets := kube.CoreV1().Secrets(want.namespace)
	first, err := readHelmRecord(ctx, secrets, want, hooks)
	if err != nil {
		return readback{}, err
	}
	if first.releaseStatus != "uninstalling" || first.hookPhase != "Running" || !first.preDeleteOnly {
		return readback{}, errRelease
	}
	got, err := readObjectFields(ctx, kube, want, ownPodName, ownPodUID, localBootID, first.readback)
	if err != nil {
		return readback{}, err
	}
	if fleet != nil {
		if err := readFleetNodes(ctx, kube.CoreV1().Nodes(), *fleet); err != nil {
			return readback{}, err
		}
	}
	// Expected live specs must match before the closing Helm read. Matching
	// here is not control over subsequent admissions or a continuous lease.
	if check != nil {
		if err := check(ctx, got); err != nil {
			return readback{}, err
		}
	}
	last, err := readHelmRecord(ctx, secrets, want, hooks)
	if err != nil {
		return readback{}, err
	}
	if first != last {
		return readback{}, fmt.Errorf("%w: Helm storage changed during observation", errRelease)
	}
	if err := checkIntent(want, ownPodUID, got, now()); err != nil {
		return readback{}, err
	}
	if err := ctx.Err(); err != nil {
		return readback{}, err
	}
	return got, nil
}
