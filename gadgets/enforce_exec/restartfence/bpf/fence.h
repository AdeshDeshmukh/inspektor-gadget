/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef UK_RESTART_FENCE_H
#define UK_RESTART_FENCE_H

#define FENCE_PRCTL 0x4b554246
#define FENCE_STRICT 1
#define FENCE_AUDIT 2
#define FENCE_SECTION_EXEC (1U << 0)
#define FENCE_MAX_PODS 4096
#define FENCE_MAX_CHILDREN 128
#define FENCE_INACTIVE 1

struct fence_identity {
	__u64 incarnation;
	__u64 start_boottime;
	__u32 tgid;
	__u32 reserved;
};

struct fence_challenge {
	__u64 incarnation;
	__u64 lo;
	__u64 hi;
};

/* One immutable HASH replacement publishes the entire pod and its children. */
struct fence_child {
	__u64 cgroup_id;
	__u64 binding_identity;
	__u64 exec_owner;
	__u64 exec_generation;
	__u32 strict_sections;
	__u32 audit_sections;
	__u32 off_sections;
	__u32 bound_sections;
	/* Accounting only; never substitutes for an exact native handover. */
	__u64 accounted_incarnation;
	__u64 reserved64[1];
};

struct fence_binding {
	__u64 pod_uid_hash;
	__u64 revision;
	/* Fallback for an unknown child, not readiness shared by siblings. */
	__u32 strict_sections;
	__u32 audit_sections;
	__u32 child_count;
	__u32 flags;
	__u64 fallback_accounted_incarnation;
	__u64 reserved64[3];
	struct fence_child children[FENCE_MAX_CHILDREN];
};

_Static_assert(sizeof(struct fence_child) == 64, "fence child ABI");
_Static_assert(sizeof(struct fence_binding) == 8256, "fence pod ABI");
_Static_assert(__builtin_offsetof(struct fence_child, accounted_incarnation) ==
		       48,
	       "fence child accounting ABI");
_Static_assert(__builtin_offsetof(struct fence_binding,
				  fallback_accounted_incarnation) == 32,
	       "fence pod accounting ABI");
_Static_assert(__builtin_offsetof(struct fence_binding, children) == 64,
	       "fence children ABI");

struct fence_totals {
	__u64 denied;
	__u64 audit;
	__u64 lost;
	__u64 outage_denied;
	__u64 outage_audit;
	__u64 outage_lost;
};

struct fence_event {
	__u64 ktime;
	__u64 cgroup_id;
	__u64 pod_uid_hash;
	__u32 tgid;
	__u32 mode;
};

/* Load ordering of fence_state before fence_owner (arm64 only).
 *
 * fence_reg publishes the owner and then CASes the state, so the writer is
 * ordered. A reader loads the state and then looks the owner up; on arm64
 * that second load may be satisfied first (no address dependency: a separate
 * map lookup) and pair a new incarnation with the previous owner. x86 (TSO)
 * keeps loads in order.
 *
 * Only the disagreeing path pays for the fix: when the owner disagrees with
 * the state, the state is re-read with a fully ordered atomic (BPF_FETCH: the
 * arm64 JIT emits ldsetal; BPF has no load-acquire before ~6.15 and the fence
 * loads on 6.12) and the owner is looked up after it, so a state written by
 * fence_reg's CAS comes with its owner.
 *
 * These are macros used on lines of fence.bpf.c that hold no x86 code, and
 * they expand to nothing on x86: BTF line info records each code line's number
 * and text, so any line added to fence.bpf.c would change the amd64 object's
 * bytes (6609d8ec...) although its code is the same. Keep it that way: an
 * arm64-only change must not add, remove or edit an x86 code line.
 */
#if defined(__TARGET_ARCH_arm64)
/* arm_owner: re-read; a consistent pair continues at FENCE_ORDERED_LABEL. */
#define FENCE_OWNER_REREAD(state, incarnation, owner, label)                  \
	{                                                                      \
		incarnation = __sync_fetch_and_or(state, 0);                   \
		if (!incarnation || incarnation == FENCE_RETIRED)              \
			return;                                                \
		owner = bpf_map_lookup_elem(&fence_owner, &zero);              \
		if (owner && owner->incarnation == incarnation)                \
			goto label;                                            \
	}
#define FENCE_ORDERED_LABEL(label) label:;
/* fence_exec: re-read a disagreeing pair, then retry the owner fast path. */
#define FENCE_EXEC_REREAD(state, live, owner, issued, handover_owner)          \
	if (state && live && issued != live) {                                 \
		live = __sync_fetch_and_or(state, 0);                          \
		if (live == FENCE_RETIRED)                                     \
			return 0;                                              \
		owner = bpf_map_lookup_elem(&fence_owner, &zero);              \
		issued = owner ? owner->incarnation : 0;                       \
		if (live && handover_owner == live && issued == live)          \
			return 0;                                              \
	}
#elif defined(__TARGET_ARCH_x86)
#define FENCE_OWNER_REREAD(state, incarnation, owner, label)
#define FENCE_ORDERED_LABEL(label)
#define FENCE_EXEC_REREAD(state, live, owner, issued, handover_owner)
#else
#error "fence: x86 and arm64 only"
#endif

#endif
