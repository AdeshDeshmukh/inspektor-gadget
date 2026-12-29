// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"fmt"

	"github.com/cilium/ebpf"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// SharedBindingCountConstant names the product object's binding count
// (full/shared_binding_count.h, SE_PROFILE_BINDINGS_LOAD_TIME): the object is
// compiled for SharedProductMaxBindings and the node sets the count it runs
// with before load. Every slot bound and loop in the object reads it; unset
// (0) refuses every slot.
const SharedBindingCountConstant = "se_binding_count"

// withBindings returns p with n bindings and every pool scaled to n whole
// per-binding shares. A zero count, or a pool that is not a whole share per
// binding, is refused.
func (p SharedProfile) withBindings(n uint64) (SharedProfile, error) {
	if n == 0 || p.Bindings == 0 {
		return SharedProfile{}, fmt.Errorf("shared profile needs at least one binding")
	}
	out := p
	out.Bindings = n
	for _, pool := range []*uint64{&out.PolicySlots[0], &out.PolicySlots[1], &out.PolicySlots[2], &out.PolicySlots[3], &out.Tasks, &out.Scratch, &out.InodeFacts, &out.AcceptedUIDs, &out.Images, &out.ExitTombstones} {
		if *pool%p.Bindings != 0 {
			return SharedProfile{}, fmt.Errorf("shared profile pool %d is not a whole share for each of %d bindings", *pool, p.Bindings)
		}
		scaled, err := checkedSharedProduct(*pool/p.Bindings, n)
		if err != nil {
			return SharedProfile{}, err
		}
		*pool = scaled
	}
	return out, nil
}

// sharedBindingMapEntries is max_entries of every product map sized by the
// binding count, for profile p. The node installs it before load
// (operators.NativeMapEntriesKey) and product admission requires it
// (validateSharedBindingMaps), so the kernel allocates and the object bounds
// exactly p.Bindings slots.
func sharedBindingMapEntries(p SharedProfile) (map[string]uint32, error) {
	a, err := p.Validate()
	if err != nil {
		return nil, err
	}
	entries := map[string]uint32{
		"opaque_birth_receipts":     uint32(p.Tasks + p.Scratch),
		"se_failure_handler_frames": uint32(p.Tasks + p.Bindings),
		"se_failure_outer_frames":   uint32(p.Tasks + p.Bindings),
		"se_exit_tombstones":        uint32(p.exitTombstones()),
		"se_objects":                uint32(a.PolicyObjects),
		"se_arena":                  uint32(a.ArenaCells),
		sharedImageKeysMap:          uint32(p.Images),
		SharedVerdictRingMap:        uint32(p.verdictRing()),
	}
	// A slice, not a map keyed by count: two pools of equal size must not
	// drop one group.
	for _, g := range []struct {
		count uint64
		names []string
	}{
		{p.Bindings, []string{sharedExecMapCountersMap, "opaque_real_adopt_state", "opaque_real_exit_accounts", "opaque_real_exit_overflow", sharedBindingRootsMap, "se_bindings", sharedImageBindingsMap, "se_k3_routes", "se_opaque_accounts", "se_opaque_work_accounts", "se_route_index", "se_routes"}},
		{p.Tasks, []string{"opaque_real_adopted", "se_exec_terminal_receipts", "se_exit_held_watch", "se_exit_overflow_marks", "se_ol_visit_claims", "se_opaque_archive", "se_opaque_charges", "se_opaque_keys", "se_opaque_meta", "se_opaque_payload"}},
		{p.Scratch, []string{"se_opaque_work_charges", "se_opaque_work_meta", "se_opaque_work_payload", "se_owk_visit_claims"}},
		{p.AcceptedUIDs, []string{"se_epoch_bank", "se_epoch_index"}},
	} {
		for _, name := range g.names {
			entries[name] = uint32(g.count)
		}
	}
	return entries, nil
}

// sharedInstallBindingCount makes the product object load with p's binding
// count: the constant its bounds read (added to the constants already
// installed) and the size of every per-binding map. On any failure nothing is
// installed and admission refuses the object (validateSharedBindingMaps).
func sharedInstallBindingCount(gc operators.GadgetContext, p SharedProfile) {
	value, _ := gc.GetVar(operators.NativeConstantsKey)
	constants, ok := value.(map[string]any)
	entries, err := sharedBindingMapEntries(p)
	if !ok || err != nil {
		return
	}
	constants[SharedBindingCountConstant] = uint32(p.Bindings)
	gc.SetVar(operators.NativeMapEntriesKey, entries)
}

// SetSharedBindingCount makes spec, a product object, load with p's binding
// count, as a node does through StartNode: for the loaders that load the
// object themselves (the load check and the measurement tool). A spec without
// the count constant or without one of the sized maps, or a profile with
// more bindings than the object was compiled for (its se_routes entries), is
// refused and leaves spec unchanged. A spec is sized once: a spec whose count
// is already set is refused (its se_routes no longer shows the compiled
// limit), so size a fresh copy of the loaded spec instead.
func SetSharedBindingCount(spec *ebpf.CollectionSpec, p SharedProfile) error {
	v, ok := spec.Variables[SharedBindingCountConstant]
	if !ok || !v.Constant() || v.Size() != 4 {
		return fmt.Errorf("object has no 4-byte constant %s", SharedBindingCountConstant)
	}
	var set uint32
	if err := v.Get(&set); err != nil {
		return fmt.Errorf("reading %s: %w", SharedBindingCountConstant, err)
	}
	if set != 0 {
		return fmt.Errorf("spec already sized for %d bindings; size a fresh copy", set)
	}
	if routes := spec.Maps["se_routes"]; routes != nil && p.Bindings > uint64(routes.MaxEntries) {
		return fmt.Errorf("profile asks for %d bindings, the object was compiled for %d", p.Bindings, routes.MaxEntries)
	}
	entries, err := sharedBindingMapEntries(p)
	if err != nil {
		return err
	}
	for name := range entries {
		if spec.Maps[name] == nil {
			return fmt.Errorf("object has no map %s", name)
		}
	}
	for name, n := range entries {
		spec.Maps[name].MaxEntries = n
	}
	return v.Set(uint32(p.Bindings))
}

// validateSharedBindingMaps requires every map sized by the binding count to
// hold exactly the profile's entries in the final collection, and the count
// itself to be set as a constant with the profile's value. A product object
// whose maps and count disagree never loads.
func validateSharedBindingMaps(p SharedProfile, resources *operators.NativeResources) error {
	if got, ok := resources.Constants[SharedBindingCountConstant]; !ok || got != 4 {
		return fmt.Errorf("product object native constant %s not set as a 4-byte constant", SharedBindingCountConstant)
	}
	// The maps alone do not bound the slots the programs use: the count does.
	if got, ok := resources.ConstantValues[SharedBindingCountConstant]; !ok || got != p.Bindings {
		return fmt.Errorf("product object native constant %s is %d (reported %t), the profile has %d bindings", SharedBindingCountConstant, got, ok, p.Bindings)
	}
	entries, err := sharedBindingMapEntries(p)
	if err != nil {
		return err
	}
	for name, want := range entries {
		// The exact map name set is validateSharedProductManifest's.
		if m, ok := resources.Maps[name]; ok && m.MaxEntries != want {
			return fmt.Errorf("product map %s has %d entries, %d bindings need %d", name, m.MaxEntries, p.Bindings, want)
		}
	}
	return nil
}

// BindingSlots is the number of containers the node can bind at once: the
// count its object was loaded with (SharedNodeConfig.Profile.Bindings).
func (n *NodeEnforcer) BindingSlots() uint64 { return n.config.Profile.Bindings }
