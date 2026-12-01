//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"encoding/hex"
	"strings"
	"time"
)

const (
	projectedPodName = "/var/run/kubescape-fence-retirement/pod-name"
	projectedPodUID  = "/var/run/kubescape-fence-retirement/pod-uid"
	localBootPath    = "/proc/sys/kernel/random/boot_id"
)

// The enrolled account and CA are provided by the authenticated enrollment,
// not read from Job arguments, token claims, or the downward API projection.
type apiEnrollment struct {
	serviceAccount, serviceAccountUID string
	caDigest                          [32]byte
}

func readInvocationFiles(read func(string, int64) ([]byte, error), namespace string, account apiEnrollment) (invocationIdentity, string, error) {
	name, err := read(projectedPodName, 253)
	if err != nil {
		return invocationIdentity{}, "", errOwnPod
	}
	uid, err := read(projectedPodUID, 128)
	if err != nil {
		return invocationIdentity{}, "", errOwnPod
	}
	id := invocationIdentity{namespace: namespace, serviceAccount: account.serviceAccount,
		serviceAccountUID: account.serviceAccountUID, podName: string(name), podUID: string(uid)}
	if !id.valid() || strings.TrimSpace(id.podUID) != id.podUID {
		return invocationIdentity{}, "", errOwnPod
	}
	bootRaw, err := read(localBootPath, 64)
	boot := strings.TrimSuffix(string(bootRaw), "\n")
	if err != nil || !canonicalBootID(boot) {
		return invocationIdentity{}, "", errNode
	}
	return id, boot, nil
}

func canonicalBootID(boot string) bool {
	if len(boot) != 36 || boot[8] != '-' || boot[13] != '-' || boot[18] != '-' || boot[23] != '-' ||
		strings.ToLower(boot) != boot {
		return false
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(boot, "-", ""))
	return err == nil && len(raw) == 16 && [16]byte(raw) != [16]byte{}
}

// observeLocalFleet is the fixed local observation entry, not an executable
// command or authority to retire. It must only be reached from the intended
// admitted helper with trusted mount/spec and independent enrolled inputs.
func observeLocalFleet(ctx context.Context, want enrollment, account apiEnrollment, fleet fleetEnrollment, admitted admittedDigests) (readback, error) {
	if admitted.job == ([32]byte{}) || admitted.pod == ([32]byte{}) {
		return readback{}, errWorkload
	}
	if account.caDigest == ([32]byte{}) {
		return readback{}, errEnrollment
	}
	if err := ctx.Err(); err != nil {
		return readback{}, err
	}
	id, boot, err := readInvocationFiles(readRetirementProjection, want.namespace, account)
	if err != nil {
		return readback{}, err
	}
	if boot != want.bootID {
		return readback{}, errNode
	}
	api, err := openRetirementAPI(account.caDigest)
	if err != nil {
		return readback{}, err
	}
	return observeBoundFleet(ctx, api, want, id, boot, time.Now, fleet, admitted)
}
