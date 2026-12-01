//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestObserveIntent(t *testing.T) {
	for _, tc := range []struct {
		name       string
		payload    string
		update     func(*corev1.Secret)
		actualBoot string
		err        error
		order      []string
		deadline   bool
	}{
		{"exact bracket", helmPayload, nil, "", nil, []string{"secrets", "jobs", "pods", "nodes", "secrets"}, false},
		{"deployed, no object lookups", strings.Replace(helmPayload, "uninstalling", "deployed", 1), nil,
			"", errRelease, []string{"secrets"}, false},
		{"extra event", strings.Replace(helmPayload, `"pre-delete"`, `"pre-delete","pre-upgrade"`, 1), nil,
			"", errRelease, []string{"secrets"}, false},
		{"storage revision changes", helmPayload, func(o *corev1.Secret) { o.ResourceVersion = "43" },
			"", errRelease, []string{"secrets", "jobs", "pods", "nodes", "secrets"}, false},
		{"record replaced", helmPayload, func(o *corev1.Secret) { o.UID = "replacement" },
			"", errRelease, []string{"secrets", "jobs", "pods", "nodes", "secrets"}, false},
		{"boot changed before read", helmPayload, nil, "replacement-boot",
			errNode, nil, false},
		{"hook expires during read", helmPayload, nil, "",
			errRelease, []string{"secrets", "jobs", "pods", "nodes", "secrets"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, expected, job, pod, node := exactObjects()
			expected.hookStarted = expected.hookStarted.UTC()
			_, _, now := exactIntent()
			if tc.deadline {
				now = expected.hookStarted.Add(intentLifetime)
			}
			store := helmSecret(t, want, tc.payload)
			client := fake.NewClientset(store, job, pod, node)
			reads := 0
			client.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
				reads++
				got := store.DeepCopy()
				if a.(ktesting.GetAction).GetName() != store.Name || a.GetNamespace() != want.namespace {
					t.Fatalf("unexpected storage read: %+v", a)
				}
				if reads == 2 && tc.update != nil {
					tc.update(got)
				}
				return true, got, nil
			})
			boot := tc.actualBoot
			if boot == "" {
				boot = want.bootID
			}
			got, err := observeIntent(t.Context(), client, want, pod.Name, ownPod, boot, func() time.Time { return now })
			if !errors.Is(err, tc.err) {
				t.Fatalf("got %v, want %v", err, tc.err)
			}
			if tc.err == nil && got != expected {
				t.Fatalf("wrong successful projection: %+v", got)
			}
			if tc.err != nil && got != (readback{}) {
				t.Fatal("usable partial readback on error")
			}
			var order []string
			for _, a := range client.Actions() {
				if a.GetVerb() != "get" || a.GetSubresource() != "" {
					t.Fatalf("unexpected non-GET action: %+v", a)
				}
				order = append(order, a.GetResource().Resource)
			}
			if !reflect.DeepEqual(order, tc.order) {
				t.Fatalf("reads %v, want %v", order, tc.order)
			}
		})
	}
}

func TestObserveIntentCanceledAtFinalClockSample(t *testing.T) {
	want, _, job, pod, node := exactObjects()
	_, _, now := exactIntent()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := fake.NewClientset(job, pod, node, helmSecret(t, want, helmPayload))
	got, err := observeIntent(ctx, client, want, pod.Name, ownPod, want.bootID, func() time.Time {
		cancel()
		return now
	})
	if got != (readback{}) || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %+v, %v", got, err)
	}
}
