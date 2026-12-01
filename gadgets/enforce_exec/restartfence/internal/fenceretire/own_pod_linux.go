//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
)

var errOwnPod = errors.New("fence retirement requires the enrolled Pod-bound Kubernetes identity")

const (
	extraPodName = "authentication.kubernetes.io/pod-name"
	extraPodUID  = "authentication.kubernetes.io/pod-uid"
)

// The account is independently enrolled. The Pod must be projected by
// the fixed admitted Job, not provided by arguments or inferred from a Job
// label. No identity source here is a substitute for privileged launch custody.
type invocationIdentity struct {
	namespace, serviceAccount, serviceAccountUID string
	podName, podUID                              string
}

func (id invocationIdentity) valid() bool {
	return len(validation.IsDNS1123Label(id.namespace)) == 0 &&
		len(validation.IsDNS1123Subdomain(id.serviceAccount)) == 0 && id.serviceAccountUID != "" &&
		len(validation.IsDNS1123Subdomain(id.podName)) == 0 && id.podUID != ""
}

type selfReviewer interface {
	Create(context.Context, *authv1.SelfSubjectReview, metav1.CreateOptions) (*authv1.SelfSubjectReview, error)
}

func requireOwnPod(ctx context.Context, source selfReviewer, want invocationIdentity) error {
	if source == nil || !want.valid() {
		return errOwnPod
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// An empty SelfSubjectReview asks the API server which already-authenticated
	// identity made this request. It creates no persistent API object.
	result, err := source.Create(ctx, &authv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err := ctx.Err(); err != nil {
		return err
	}
	if err != nil || result == nil {
		return fmt.Errorf("%w: self identity review unavailable", errOwnPod)
	}
	who := result.Status.UserInfo
	if who.Username != "system:serviceaccount:"+want.namespace+":"+want.serviceAccount ||
		who.UID != want.serviceAccountUID || len(who.Groups) != 3 ||
		!slices.Contains(who.Groups, "system:authenticated") ||
		!slices.Contains(who.Groups, "system:serviceaccounts") ||
		!slices.Contains(who.Groups, "system:serviceaccounts:"+want.namespace) ||
		!onlyExtra(who.Extra[extraPodName], want.podName) ||
		!onlyExtra(who.Extra[extraPodUID], want.podUID) {
		return errOwnPod
	}
	return nil
}

func onlyExtra(got authv1.ExtraValue, want string) bool {
	return len(got) == 1 && got[0] == want
}

// observeBoundFleet brackets the prior read-only fleet observation with the
// same authenticated client. With the fixed transport, the client's token
// snapshot cannot change between requests. This is sampled identity only, not
// proof of container/privileged spec custody, continuity or ability to retire.
func observeBoundFleet(ctx context.Context, api kubernetes.Interface, want enrollment, identity invocationIdentity, localBootID string, now func() time.Time, fleet fleetEnrollment, admitted admittedDigests) (readback, error) {
	return observeBoundFleetWith(ctx, api, want, identity, localBootID, now, fleet, admitted, verifyAdmittedWorkload)
}

type workloadVerifier func(context.Context, kubernetes.Interface, readback, string, admittedDigests) error

func observeBoundFleetWith(ctx context.Context, api kubernetes.Interface, want enrollment, identity invocationIdentity, localBootID string, now func() time.Time, fleet fleetEnrollment, admitted admittedDigests, verify workloadVerifier) (readback, error) {
	if verify == nil || admitted.job == ([32]byte{}) || admitted.pod == ([32]byte{}) {
		return readback{}, errWorkload
	}
	if api == nil || now == nil || !identity.valid() || identity.namespace != want.namespace {
		return readback{}, errOwnPod
	}
	ctx, cancel := context.WithTimeout(ctx, intentReadTimeout)
	defer cancel()
	reviews := api.AuthenticationV1().SelfSubjectReviews()
	if err := requireOwnPod(ctx, reviews, identity); err != nil {
		return readback{}, err
	}
	got, err := observeFleetIntentChecking(ctx, api, want, identity.podName, identity.podUID, localBootID, now, fleet,
		func(ctx context.Context, observed readback) error {
			return verify(ctx, api, observed, identity.podName, admitted)
		})
	if err != nil {
		return readback{}, err
	}
	if err := requireOwnPod(ctx, reviews, identity); err != nil {
		return readback{}, err
	}
	if err := checkIntent(want, identity.podUID, got, now()); err != nil {
		return readback{}, err
	}
	if err := ctx.Err(); err != nil {
		return readback{}, err
	}
	return got, nil
}
