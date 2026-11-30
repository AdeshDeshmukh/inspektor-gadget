//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

type nodeLister interface {
	List(context.Context, metav1.ListOptions) (*corev1.NodeList, error)
}

// readFleetNodes compares one complete, bounded, current API snapshot against
// independently trusted enrollment. Eligibility comes from its fixed selector,
// never from agent Pod presence. The authenticated client's Node reports are
// sampled identity evidence, not proof of live node reachability, local boot,
// privileged-launch custody, or continued fleet stability.
func readFleetNodes(ctx context.Context, source nodeLister, fleet fleetEnrollment) error {
	if err := validateFleet(fleet); err != nil {
		return err
	}
	if source == nil {
		return errFleet
	}
	selector, err := labels.Parse(fleet.selector)
	if err != nil || selector.Empty() {
		return errFleet
	}
	ctx, cancel := context.WithTimeout(ctx, intentReadTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	// An unset ResourceVersion requests Most Recent. Never follow a page:
	// an incomplete or over-cap snapshot is a refusal, not a smaller fleet.
	list, err := source.List(ctx, metav1.ListOptions{
		LabelSelector: fleet.selector,
		Limit:         int64(maxFleetTargets + 1),
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: cannot read enrolled Node inventory", errFleet)
	}
	if list == nil || list.ResourceVersion == "" || list.Continue != "" ||
		(list.RemainingItemCount != nil && *list.RemainingItemCount != 0) ||
		len(list.Items) != len(fleet.targets) {
		return errFleet
	}
	expected := make(map[string]fleetTarget, len(fleet.targets))
	for _, target := range fleet.targets {
		expected[target.node] = target
	}
	for i := range list.Items {
		if err := ctx.Err(); err != nil {
			return err
		}
		node := &list.Items[i]
		target, found := expected[node.Name]
		if !found || node.Namespace != "" || string(node.UID) != target.nodeUID ||
			node.DeletionTimestamp != nil || !selector.Matches(labels.Set(node.Labels)) ||
			node.Status.NodeInfo.BootID != target.bootID {
			return errFleet
		}
		delete(expected, node.Name)
	}
	if len(expected) != 0 {
		return errFleet
	}
	return ctx.Err()
}
