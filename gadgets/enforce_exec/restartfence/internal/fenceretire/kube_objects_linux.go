//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// readObjectFields reads only the three exact objects associated with this
// invocation. kube must use the intended API server's authenticated transport;
// ownPodName/UID must come from the authenticated invocation, not request input.
// The snapshots are association evidence, not proof of privileged spec custody,
// a stable fleet, or continuous lifecycle authority. No mutation is performed.
// All previously supplied object fields are replaced, never used as fallback.
func readObjectFields(ctx context.Context, kube kubernetes.Interface, want enrollment, ownPodName, ownPodUID, localBootID string, got readback) (readback, error) {
	if kube == nil || want.namespace == "" || want.hook == "" || want.node == "" || want.nodeUID == "" || want.bootID == "" {
		return readback{}, errEnrollment
	}
	if ownPodName == "" || ownPodUID == "" {
		return readback{}, errPod
	}
	if localBootID == "" || localBootID != want.bootID {
		return readback{}, errNode
	}
	if err := ctx.Err(); err != nil {
		return readback{}, err
	}
	job, err := kube.BatchV1().Jobs(want.namespace).Get(ctx, want.hook, metav1.GetOptions{})
	if err != nil {
		return readback{}, fmt.Errorf("read enrolled retirement Job: %w", err)
	}
	if job == nil || job.Namespace != want.namespace || job.Name != want.hook || job.UID == "" || job.DeletionTimestamp != nil || job.CreationTimestamp.IsZero() {
		return readback{}, errJob
	}
	if err := ctx.Err(); err != nil {
		return readback{}, err
	}
	pod, err := kube.CoreV1().Pods(want.namespace).Get(ctx, ownPodName, metav1.GetOptions{})
	if err != nil {
		return readback{}, fmt.Errorf("read retirement invocation Pod: %w", err)
	}
	if pod == nil || pod.Namespace != want.namespace || pod.Name != ownPodName || string(pod.UID) != ownPodUID || pod.DeletionTimestamp != nil || pod.CreationTimestamp.IsZero() || pod.Spec.NodeName != want.node {
		return readback{}, errPod
	}
	var controller *metav1.OwnerReference
	for i := range pod.OwnerReferences {
		owner := &pod.OwnerReferences[i]
		if owner.Controller != nil && *owner.Controller {
			if controller != nil {
				return readback{}, errPod
			}
			controller = owner
		}
	}
	if controller == nil || controller.APIVersion != "batch/v1" || controller.Kind != "Job" || controller.Name != job.Name || controller.UID != job.UID {
		return readback{}, errPod
	}
	if err := ctx.Err(); err != nil {
		return readback{}, err
	}
	node, err := kube.CoreV1().Nodes().Get(ctx, want.node, metav1.GetOptions{})
	if err != nil {
		return readback{}, fmt.Errorf("read enrolled retirement Node: %w", err)
	}
	if node == nil || node.Namespace != "" || node.Name != want.node || string(node.UID) != want.nodeUID || node.DeletionTimestamp != nil {
		return readback{}, errNode
	}
	if err := ctx.Err(); err != nil {
		return readback{}, err
	}
	got.jobNamespace, got.jobName, got.jobUID = job.Namespace, job.Name, string(job.UID)
	got.jobCreated, got.jobDeleting = job.CreationTimestamp.Time, false
	got.podNamespace, got.podUID = pod.Namespace, string(pod.UID)
	got.podJobName, got.podJobUID = controller.Name, string(controller.UID)
	got.podCreated, got.podDeleting = pod.CreationTimestamp.Time, false
	got.podNode, got.node, got.nodeUID = pod.Spec.NodeName, node.Name, string(node.UID)
	got.nodeDeleting, got.localBootID = false, localBootID
	return got, nil
}
