//go:build linux && fence_retirement_helper && go1.27

package fenceretire

import (
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
)

const maxFleetTargets = 1024

var errFleet = errors.New("fence retirement requires an exact enrolled fleet")

// The fleet and its eligibility selector must both come from independent
// enrollment. No present-or-absent Pod can add or remove a target.
type fleetEnrollment struct {
	selector string
	targets  []fleetTarget
}

type fleetTarget struct {
	node, nodeUID, bootID string
	hook                  string
	manifestDigest        [32]byte
}

func validateFleet(fleet fleetEnrollment) error {
	if len(fleet.targets) == 0 || len(fleet.targets) > maxFleetTargets ||
		len(fleet.selector) == 0 || len(fleet.selector) > 1024 {
		return fmt.Errorf("%w: incomplete or unbounded inventory", errFleet)
	}
	selector, err := labels.Parse(fleet.selector)
	if err != nil || selector.Empty() {
		return fmt.Errorf("%w: invalid explicit eligibility selector", errFleet)
	}
	nodes, uids, hooks := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, member := range fleet.targets {
		if len(validation.IsDNS1123Subdomain(member.node)) != 0 ||
			len(validation.IsDNS1123Subdomain(member.hook)) != 0 ||
			member.nodeUID == "" || member.bootID == "" || member.manifestDigest == ([32]byte{}) ||
			nodes[member.node] || uids[member.nodeUID] || hooks[member.hook] {
			return fmt.Errorf("%w: incomplete or duplicate target identity", errFleet)
		}
		nodes[member.node], uids[member.nodeUID], hooks[member.hook] = true, true, true
	}
	return nil
}

func enrolledFleetHooks(fleet fleetEnrollment, local enrollment) (map[string][32]byte, error) {
	if err := validateFleet(fleet); err != nil {
		return nil, err
	}
	hooks := make(map[string][32]byte, len(fleet.targets))
	foundLocal := false
	for _, member := range fleet.targets {
		hooks[member.hook] = member.manifestDigest
		if member.node == local.node {
			foundLocal = member.nodeUID == local.nodeUID && member.bootID == local.bootID &&
				member.hook == local.hook && member.manifestDigest == local.manifestDigest
		}
	}
	if !foundLocal {
		return nil, fmt.Errorf("%w: local enrollment does not match fleet", errFleet)
	}
	return hooks, nil
}
