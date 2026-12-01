//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

const secondHook = `{"name":"node-policy-retire-node-b","kind":"Job","events":["pre-delete"],"manifest":"enrolled Job for node b"}`

func TestObserveFleetIntent(t *testing.T) {
	payload := strings.Replace(helmPayload, `{"name":"unrelated","kind":"Secret"},`, secondHook+",", 1)
	full := []string{"get secrets", "get jobs", "get pods", "get nodes", "list nodes", "get secrets"}
	for _, tc := range []struct {
		name        string
		change      func(string) string
		second      func(string) string
		localFleet  func(*fleetEnrollment)
		listChange  func(*corev1.NodeList)
		mutateInput bool
		want        error
		order       []string
	}{
		{"includes node without agent Pod or running hook", nil, nil, nil, nil, false, nil, full},
		{"enrollment frozen across reads", nil, nil, nil, nil, true, nil, full},
		{"missing remote hook", func(s string) string { return strings.Replace(s, secondHook+",", "", 1) },
			nil, nil, nil, false, errRelease, full[:1]},
		{"duplicate remote hook", func(s string) string { return strings.Replace(s, secondHook, secondHook+","+secondHook, 1) },
			nil, nil, nil, false, errRelease, full[:1]},
		{"remote hook uses extra event", func(s string) string {
			return strings.Replace(s, secondHook, strings.Replace(secondHook, `"pre-delete"`, `"pre-delete","pre-upgrade"`, 1), 1)
		}, nil, nil, nil, false, errRelease, full[:1]},
		{"wrong remote hook spec", func(s string) string { return strings.Replace(s, "enrolled Job for node b", "different Job", 1) },
			nil, nil, nil, false, errRelease, full[:1]},
		{"remote hook changed before second release read", nil, func(s string) string {
			return strings.Replace(s, "enrolled Job for node b", "different Job", 1)
		}, nil, nil, false, errRelease, full},
		{"agent-absent node missing from API", nil, nil, nil, func(list *corev1.NodeList) { list.Items = list.Items[:1] },
			false, errFleet, full[:5]},
		{"local enrollment disagrees", nil, nil, func(f *fleetEnrollment) { f.targets[0].bootID = "different-boot" },
			nil, false, errFleet, nil},
		{"duplicate enrolled hook name", nil, nil, func(f *fleetEnrollment) { f.targets[1].hook = f.targets[0].hook },
			nil, false, errFleet, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, expected, job, pod, node := exactObjects()
			expected.hookStarted = expected.hookStarted.UTC()
			_, _, now := exactIntent()
			node.Labels = map[string]string{"fence.example/enrolled": "yes"}
			node.Status.NodeInfo.BootID = want.bootID
			remote := node.DeepCopy()
			remote.Name, remote.UID, remote.Status.NodeInfo.BootID = "node-b", "node-uid-b", "node-b-boot"
			fleet := fleetEnrollment{
				selector: "fence.example/enrolled=yes",
				targets: []fleetTarget{
					{node: want.node, nodeUID: want.nodeUID, bootID: want.bootID, hook: want.hook, manifestDigest: want.manifestDigest},
					{node: remote.Name, nodeUID: string(remote.UID), bootID: remote.Status.NodeInfo.BootID,
						hook: "node-policy-retire-node-b", manifestDigest: sha256.Sum256([]byte("enrolled Job for node b"))},
				},
			}
			if tc.localFleet != nil {
				tc.localFleet(&fleet)
			}
			in := payload
			if tc.change != nil {
				in = tc.change(in)
				if in == payload {
					t.Fatal("test mutation was inert")
				}
			}
			client := fake.NewClientset(job, pod, node, remote)
			reads := 0
			client.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
				reads++
				p := in
				if reads == 1 && tc.mutateInput {
					fleet.targets[1].bootID = "caller-aliased-slice"
				}
				if reads == 2 && tc.second != nil {
					p = tc.second(in)
				}
				store := helmSecret(t, want, p)
				if a.GetNamespace() != want.namespace || a.(ktesting.GetAction).GetName() != store.Name {
					t.Fatalf("unexpected storage read: %+v", a)
				}
				return true, store, nil
			})
			client.PrependReactor("list", "nodes", func(a ktesting.Action) (bool, runtime.Object, error) {
				if a.(ktesting.ListAction).GetListRestrictions().Labels.String() != fleet.selector {
					t.Fatalf("unexpected fleet selector: %+v", a)
				}
				list := &corev1.NodeList{ListMeta: metav1.ListMeta{ResourceVersion: "43"}, Items: []corev1.Node{*node, *remote}}
				if tc.listChange != nil {
					tc.listChange(list)
				}
				return true, list, nil
			})
			got, err := observeFleetIntent(t.Context(), client, want, pod.Name, ownPod, want.bootID,
				func() time.Time { return now }, fleet)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.want == nil && got != expected {
				t.Fatalf("wrong successful projection: %+v", got)
			}
			if tc.want != nil && got != (readback{}) {
				t.Fatal("usable partial readback on error")
			}
			var order []string
			for _, a := range client.Actions() {
				order = append(order, a.GetVerb()+" "+a.GetResource().Resource)
			}
			if !reflect.DeepEqual(order, tc.order) {
				t.Fatalf("actions %v, want %v", order, tc.order)
			}
		})
	}
}
