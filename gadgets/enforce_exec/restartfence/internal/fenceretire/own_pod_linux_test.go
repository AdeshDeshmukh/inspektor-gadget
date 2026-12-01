//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

type reviewOwnPod func(context.Context, *authv1.SelfSubjectReview, metav1.CreateOptions) (*authv1.SelfSubjectReview, error)

func (fn reviewOwnPod) Create(ctx context.Context, rev *authv1.SelfSubjectReview, opts metav1.CreateOptions) (*authv1.SelfSubjectReview, error) {
	return fn(ctx, rev, opts)
}

func exactInvocation() (invocationIdentity, *authv1.SelfSubjectReview) {
	id := invocationIdentity{namespace: "fence-system", serviceAccount: "fence-retirement", serviceAccountUID: "sa-uid",
		podName: "own-pod-name", podUID: ownPod}
	return id, &authv1.SelfSubjectReview{Status: authv1.SelfSubjectReviewStatus{UserInfo: authv1.UserInfo{
		Username: "system:serviceaccount:fence-system:fence-retirement",
		UID:      id.serviceAccountUID,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:fence-system", "system:authenticated"},
		Extra: map[string]authv1.ExtraValue{
			extraPodName: {id.podName},
			extraPodUID:  {id.podUID},
		},
	}}}
}

func TestRequireOwnPod(t *testing.T) {
	for _, tc := range []struct {
		name   string
		update func(*authv1.UserInfo)
		want   error
	}{
		{"exact", nil, nil},
		{"legacy unbound credentials", func(u *authv1.UserInfo) { u.Extra = nil }, errOwnPod},
		{"namespace", func(u *authv1.UserInfo) { u.Username = "system:serviceaccount:other:fence-retirement" }, errOwnPod},
		{"account", func(u *authv1.UserInfo) { u.Username = "system:serviceaccount:fence-system:other" }, errOwnPod},
		{"recreated account", func(u *authv1.UserInfo) { u.UID = "replacement" }, errOwnPod},
		{"auth group missing", func(u *authv1.UserInfo) { u.Groups = u.Groups[:2] }, errOwnPod},
		{"auth groups duplicated", func(u *authv1.UserInfo) { u.Groups[2] = u.Groups[0] }, errOwnPod},
		{"privilege-bearing additional group", func(u *authv1.UserInfo) { u.Groups = append(u.Groups, "system:masters") }, errOwnPod},
		{"wrong Pod name", func(u *authv1.UserInfo) { u.Extra[extraPodName] = []string{"other-pod"} }, errOwnPod},
		{"Pod reused name", func(u *authv1.UserInfo) { u.Extra[extraPodUID] = []string{"replacement"} }, errOwnPod},
		{"multiple Pod names", func(u *authv1.UserInfo) { u.Extra[extraPodName] = []string{"own-pod-name", "spare"} }, errOwnPod},
		{"absence of Pod UID", func(u *authv1.UserInfo) { delete(u.Extra, extraPodUID) }, errOwnPod},
		{"later-version optional metadata ignored safely", func(u *authv1.UserInfo) {
			u.Extra["authentication.kubernetes.io/node-uid"] = []string{"not-used-to-attest-node"}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, response := exactInvocation()
			if tc.update != nil {
				tc.update(&response.Status.UserInfo)
			}
			api := reviewOwnPod(func(_ context.Context, r *authv1.SelfSubjectReview, opts metav1.CreateOptions) (*authv1.SelfSubjectReview, error) {
				if !reflect.DeepEqual(r, &authv1.SelfSubjectReview{}) || !reflect.DeepEqual(opts, metav1.CreateOptions{}) {
					t.Fatalf("self review had request-supplied identity: %+v %+v", r, opts)
				}
				return response, nil
			})
			if err := requireOwnPod(t.Context(), api, id); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRequireOwnPodRequestRefusal(t *testing.T) {
	id, response := exactInvocation()
	private := errors.New("credential-should-not-leak")
	api := reviewOwnPod(func(context.Context, *authv1.SelfSubjectReview, metav1.CreateOptions) (*authv1.SelfSubjectReview, error) {
		return nil, private
	})
	err := requireOwnPod(t.Context(), api, id)
	if !errors.Is(err, errOwnPod) || strings.Contains(err.Error(), private.Error()) {
		t.Fatalf("unexpected error: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	api = reviewOwnPod(func(context.Context, *authv1.SelfSubjectReview, metav1.CreateOptions) (*authv1.SelfSubjectReview, error) {
		cancel()
		return response, nil
	})
	if err := requireOwnPod(ctx, api, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if err := requireOwnPod(t.Context(), nil, id); !errors.Is(err, errOwnPod) {
		t.Fatalf("nil reviewer got %v", err)
	}
}

func TestObserveBoundFleet(t *testing.T) {
	full := []string{"create selfsubjectreviews", "get secrets", "get jobs", "get pods",
		"get nodes", "list nodes", "get secrets", "create selfsubjectreviews"}
	for _, tc := range []struct {
		name      string
		mismatch  int
		nowExpire bool
		want      error
		order     []string
	}{
		{"exact", 0, false, nil, full},
		{"identity wrong before reads", 1, false, errOwnPod, full[:1]},
		{"identity changed after reads", 2, false, errOwnPod, full},
		{"intent expires at closing sample", 0, true, errRelease, full},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, expected, job, pod, node := exactObjects()
			expected.hookStarted = expected.hookStarted.UTC()
			_, _, observedTime := exactIntent()
			enrolled := fleetEnrollment{selector: "fence.example/enrolled=yes", targets: []fleetTarget{{
				node: want.node, nodeUID: want.nodeUID, bootID: want.bootID, hook: want.hook, manifestDigest: want.manifestDigest,
			}}}
			node.Labels = map[string]string{"fence.example/enrolled": "yes"}
			node.Status.NodeInfo.BootID = want.bootID
			id, review := exactInvocation()
			client := fake.NewClientset(job, pod, node, helmSecret(t, want, helmPayload))
			client.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
				return true, &corev1.NodeList{ListMeta: metav1.ListMeta{ResourceVersion: "43"}, Items: []corev1.Node{*node}}, nil
			})
			requests := 0
			client.PrependReactor("create", "selfsubjectreviews", func(a ktesting.Action) (bool, runtime.Object, error) {
				requests++
				if a.GetNamespace() != "" || a.GetSubresource() != "" ||
					!reflect.DeepEqual(a.(ktesting.CreateAction).GetObject(), &authv1.SelfSubjectReview{}) {
					t.Fatalf("unexpected review API action: %+v", a)
				}
				response := review.DeepCopy()
				if requests == tc.mismatch {
					response.Status.UserInfo.Extra[extraPodUID] = []string{"different-pod"}
				}
				return true, response, nil
			})
			digests := admittedDigests{job: [32]byte{1}, pod: [32]byte{2}}
			got, err := observeBoundFleetWith(t.Context(), client, want, id, want.bootID, func() time.Time {
				if requests == 2 && tc.nowExpire {
					return expected.hookStarted.Add(intentLifetime)
				}
				return observedTime
			}, enrolled, digests, func(ctx context.Context, api kubernetes.Interface, observed readback, podName string, shape admittedDigests) error {
				if _, bounded := ctx.Deadline(); !bounded || api != client || observed != expected ||
					podName != pod.Name || shape != digests {
					t.Fatal("workload verifier did not receive exact preceding identity and enrolled scope")
				}
				return nil
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.want == nil && got != expected || tc.want != nil && got != (readback{}) {
				t.Fatalf("unexpected result: %+v", got)
			}
			var steps []string
			for _, a := range client.Actions() {
				steps = append(steps, a.GetVerb()+" "+a.GetResource().Resource)
			}
			if !reflect.DeepEqual(steps, tc.order) {
				t.Fatalf("steps %v, want %v", steps, tc.order)
			}
		})
	}
}
