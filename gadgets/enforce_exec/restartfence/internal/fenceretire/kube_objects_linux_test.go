//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"errors"
	"reflect"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func exactObjects() (enrollment, readback, *batchv1.Job, *corev1.Pod, *corev1.Node) {
	e, r, _ := exactIntent()
	controller := true
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: e.hook, UID: types.UID(r.jobUID), CreationTimestamp: metav1.NewTime(r.jobCreated)}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: "own-pod-name", UID: types.UID(ownPod), CreationTimestamp: metav1.NewTime(r.podCreated), OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: e.hook, UID: job.UID, Controller: &controller}}}, Spec: corev1.PodSpec{NodeName: e.node}}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: e.node, UID: types.UID(e.nodeUID)}}
	return e, r, job, pod, node
}

func TestReadObjectFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*batchv1.Job, *corev1.Pod, *corev1.Node)
		want   error
		calls  int
	}{
		{"exact", nil, nil, 3},
		{"Job wrong namespace", func(j *batchv1.Job, _ *corev1.Pod, _ *corev1.Node) { j.Namespace = "other" }, errJob, 1},
		{"Job wrong name", func(j *batchv1.Job, _ *corev1.Pod, _ *corev1.Node) { j.Name = "other" }, errJob, 1},
		{"Job missing UID", func(j *batchv1.Job, _ *corev1.Pod, _ *corev1.Node) { j.UID = "" }, errJob, 1},
		{"Job deleting", func(j *batchv1.Job, _ *corev1.Pod, _ *corev1.Node) { j.DeletionTimestamp = &j.CreationTimestamp }, errJob, 1},
		{"Job missing timestamp", func(j *batchv1.Job, _ *corev1.Pod, _ *corev1.Node) { j.CreationTimestamp = metav1.Time{} }, errJob, 1},
		{"Pod wrong name", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.Name = "other" }, errPod, 2},
		{"Pod wrong namespace", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.Namespace = "other" }, errPod, 2},
		{"Pod reused name", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.UID = "replacement" }, errPod, 2},
		{"Pod deleting", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.DeletionTimestamp = &p.CreationTimestamp }, errPod, 2},
		{"Pod missing timestamp", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.CreationTimestamp = metav1.Time{} }, errPod, 2},
		{"Pod wrong node", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.Spec.NodeName = "other" }, errPod, 2},
		{"no controller", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.OwnerReferences = nil }, errPod, 2},
		{"owner not controller", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.OwnerReferences[0].Controller = nil }, errPod, 2},
		{"false controller", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { *p.OwnerReferences[0].Controller = false }, errPod, 2},
		{"duplicate controller", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) {
			p.OwnerReferences = append(p.OwnerReferences, p.OwnerReferences[0])
		}, errPod, 2},
		{"wrong owner kind", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.OwnerReferences[0].Kind = "Deployment" }, errPod, 2},
		{"wrong owner API", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.OwnerReferences[0].APIVersion = "batch/v1beta1" }, errPod, 2},
		{"wrong owner name", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.OwnerReferences[0].Name = "other" }, errPod, 2},
		{"wrong owner UID", func(_ *batchv1.Job, p *corev1.Pod, _ *corev1.Node) { p.OwnerReferences[0].UID = "old-job" }, errPod, 2},
		{"Node wrong name", func(_ *batchv1.Job, _ *corev1.Pod, n *corev1.Node) { n.Name = "other" }, errNode, 3},
		{"Node wrong UID", func(_ *batchv1.Job, _ *corev1.Pod, n *corev1.Node) { n.UID = "replacement" }, errNode, 3},
		{"Node namespaced", func(_ *batchv1.Job, _ *corev1.Pod, n *corev1.Node) { n.Namespace = "other" }, errNode, 3},
		{"Node deleting", func(_ *batchv1.Job, _ *corev1.Pod, n *corev1.Node) { now := metav1.Now(); n.DeletionTimestamp = &now }, errNode, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, r, j, p, n := exactObjects()
			if tc.change != nil {
				tc.change(j, p, n)
			}
			client := fake.NewClientset()
			client.PrependReactor("get", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
				switch a.GetResource().Resource {
				case "jobs":
					return true, j, nil
				case "pods":
					return true, p, nil
				case "nodes":
					return true, n, nil
				default:
					t.Fatalf("unexpected action: %v", a)
					return true, nil, errors.New("unexpected action")
				}
			})
			got, err := readObjectFields(t.Context(), client, e, "own-pod-name", ownPod, e.bootID, r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if tc.want != nil && got != (readback{}) {
				t.Fatal("failure returned usable partial readback")
			}
			if tc.want == nil && got != r {
				t.Fatalf("got %+v, want %+v", got, r)
			}
			checkObjectActions(t, client.Actions(), e, tc.calls)
		})
	}
}

func checkObjectActions(t *testing.T, actions []ktesting.Action, e enrollment, count int) {
	t.Helper()
	if len(actions) != count {
		t.Fatalf("actions %d, want %d", len(actions), count)
	}
	want := []struct{ group, version, resource, namespace, name string }{
		{"batch", "v1", "jobs", e.namespace, e.hook},
		{"", "v1", "pods", e.namespace, "own-pod-name"},
		{"", "v1", "nodes", "", e.node},
	}
	for i, action := range actions {
		get, ok := action.(ktesting.GetAction)
		if !ok || action.GetVerb() != "get" {
			t.Fatalf("non-GET action: %+v", action)
		}
		r := action.GetResource()
		got := []string{r.Group, r.Version, r.Resource, action.GetNamespace(), get.GetName(), action.GetSubresource()}
		w := want[i]
		if !reflect.DeepEqual(got, []string{w.group, w.version, w.resource, w.namespace, w.name, ""}) {
			t.Fatalf("action %d: %v", i, got)
		}
	}
}

func TestReadObjectFieldsFailureAndCancellation(t *testing.T) {
	for failed := range 3 {
		t.Run([]string{"Job", "Pod", "Node"}[failed], func(t *testing.T) {
			e, r, j, p, n := exactObjects()
			client := fake.NewClientset(j, p, n)
			failure := errors.New("API unavailable")
			client.PrependReactor("get", []string{"jobs", "pods", "nodes"}[failed], func(ktesting.Action) (bool, runtime.Object, error) { return true, nil, failure })
			got, err := readObjectFields(t.Context(), client, e, "own-pod-name", ownPod, e.bootID, r)
			if !errors.Is(err, failure) || got != (readback{}) {
				t.Fatalf("got %+v, error %v", got, err)
			}
			checkObjectActions(t, client.Actions(), e, failed+1)
		})
	}
	for cancelAt := range 4 {
		t.Run([]string{"before GET", "after Job", "after Pod", "after Node"}[cancelAt], func(t *testing.T) {
			e, r, j, p, n := exactObjects()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := fake.NewClientset(j, p, n)
			calls := 0
			client.PrependReactor("get", "*", func(ktesting.Action) (bool, runtime.Object, error) {
				calls++
				if calls == cancelAt {
					cancel()
				}
				return false, nil, nil
			})
			if cancelAt == 0 {
				cancel()
			}
			got, err := readObjectFields(ctx, client, e, "own-pod-name", ownPod, e.bootID, r)
			if !errors.Is(err, context.Canceled) || got != (readback{}) {
				t.Fatalf("got %+v, error %v", got, err)
			}
			checkObjectActions(t, client.Actions(), e, cancelAt)
		})
	}
}

func TestReadObjectFieldsRequiresInvocation(t *testing.T) {
	for _, tc := range []struct {
		name, pod, uid, boot string
		want                 error
	}{
		{"missing Pod name", "", ownPod, "node-current-boot", errPod},
		{"missing Pod UID", "own-pod-name", "", "node-current-boot", errPod},
		{"missing local boot", "own-pod-name", ownPod, "", errNode},
		{"different local boot", "own-pod-name", ownPod, "other", errNode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, r, j, p, n := exactObjects()
			client := fake.NewClientset(j, p, n)
			got, err := readObjectFields(t.Context(), client, e, tc.pod, tc.uid, tc.boot, r)
			if !errors.Is(err, tc.want) || got != (readback{}) {
				t.Fatalf("got %+v, error %v", got, err)
			}
			checkObjectActions(t, client.Actions(), e, 0)
		})
	}
}

func TestReadObjectFieldsReplacesPriorObjectClaims(t *testing.T) {
	e, r, j, p, n := exactObjects()
	client := fake.NewClientset(j, p, n)
	stale := r
	stale.jobNamespace, stale.jobName, stale.jobUID = "other", "other", "other"
	stale.jobCreated, stale.jobDeleting = metav1.Time{}.Time, true
	stale.podNamespace, stale.podUID, stale.podJobName, stale.podJobUID = "other", "other", "other", "other"
	stale.podCreated, stale.podDeleting = metav1.Time{}.Time, true
	stale.podNode, stale.node, stale.nodeUID = "other", "other", "other"
	stale.nodeDeleting, stale.localBootID = true, "other"
	got, err := readObjectFields(t.Context(), client, e, "own-pod-name", ownPod, e.bootID, stale)
	if err != nil || got != r {
		t.Fatalf("got %+v, error %v", got, err)
	}
	checkObjectActions(t, client.Actions(), e, 3)
}

func TestReadObjectFieldsMissingEnrollment(t *testing.T) {
	e, r, j, p, n := exactObjects()
	client := fake.NewClientset(j, p, n)
	if got, err := readObjectFields(t.Context(), nil, e, "own-pod-name", ownPod, e.bootID, r); !errors.Is(err, errEnrollment) || got != (readback{}) {
		t.Fatalf("nil client: %+v, %v", got, err)
	}
	for _, change := range []func(*enrollment){
		func(e *enrollment) { e.namespace = "" },
		func(e *enrollment) { e.hook = "" },
		func(e *enrollment) { e.node = "" },
		func(e *enrollment) { e.nodeUID = "" },
		func(e *enrollment) { e.bootID = "" },
	} {
		missing := e
		change(&missing)
		if got, err := readObjectFields(t.Context(), client, missing, "own-pod-name", ownPod, e.bootID, r); !errors.Is(err, errEnrollment) || got != (readback{}) {
			t.Fatalf("missing enrollment: %+v, %v", got, err)
		}
	}
	checkObjectActions(t, client.Actions(), e, 0)
}
