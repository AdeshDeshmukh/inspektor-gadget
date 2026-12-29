/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright 2026 The Inspektor Gadget authors */
/* The binding count of a shared object.
 *
 * Default: SE_PROFILE_BINDINGS and the pool totals are compile-time integers,
 * and each SE_MAX_* below is the same integer.
 *
 * With SE_PROFILE_BINDINGS_LOAD_TIME the -D values are the MAXIMUM geometry
 * (SE_MAX_*: map max_entries, static asserts). The loader sets
 * se_binding_count (1..SE_MAX_BINDINGS) before load and shrinks every
 * per-binding map to it; SE_PROFILE_BINDINGS and the pool totals then read
 * that constant, so every bound and loop in code uses the loaded count. The
 * verifier sees a frozen .rodata value as a known scalar. An unset count is
 * 0: every slot bound refuses.
 *
 * Include after vmlinux.h and after the SE_PROFILE_* definitions. */
#ifndef ENFORCE_EXEC_SHARED_BINDING_COUNT_H
#define ENFORCE_EXEC_SHARED_BINDING_COUNT_H
#ifdef SE_PROFILE_BINDINGS_LOAD_TIME
enum {
	SE_MAX_BINDINGS = SE_PROFILE_BINDINGS,
	SE_MAX_TASKS = SE_PROFILE_TASKS,
	SE_MAX_SCRATCH = SE_PROFILE_SCRATCH,
	SE_MAX_ACCEPTED_UIDS = SE_PROFILE_ACCEPTED_UIDS,
	SE_MAX_IMAGES = SE_PROFILE_IMAGES,
	SE_MAX_SLOTS_256 = SE_PROFILE_SLOTS_256,
	SE_MAX_EXIT_TOMBSTONES = SE_PROFILE_EXIT_TOMBSTONES,
};
/* Only the 256-cell policy objects scale with the count. */
_Static_assert(SE_PROFILE_SLOTS_1024 == 0 && SE_PROFILE_SLOTS_4096 == 0 &&
		       SE_PROFILE_SLOTS_16384 == 0,
	       "a load-time binding count needs 256-cell policy objects only");
_Static_assert(SE_MAX_BINDINGS > 0 && SE_MAX_TASKS % SE_MAX_BINDINGS == 0 &&
		       SE_MAX_SCRATCH % SE_MAX_BINDINGS == 0 &&
		       SE_MAX_ACCEPTED_UIDS % SE_MAX_BINDINGS == 0 &&
		       SE_MAX_IMAGES % SE_MAX_BINDINGS == 0 &&
		       SE_MAX_SLOTS_256 % SE_MAX_BINDINGS == 0 &&
		       SE_MAX_EXIT_TOMBSTONES % SE_MAX_BINDINGS == 0,
	       "every pool is a whole share per binding");
const volatile __u32 se_binding_count = 0;
/* The cast makes a use in #if a syntax error instead of a silent 0. */
#define SE_BINDING_COUNT ((__u32)se_binding_count)
#undef SE_PROFILE_BINDINGS
#define SE_PROFILE_BINDINGS SE_BINDING_COUNT
#undef SE_PROFILE_TASKS
#define SE_PROFILE_TASKS (SE_BINDING_COUNT * (SE_MAX_TASKS / SE_MAX_BINDINGS))
#undef SE_PROFILE_SCRATCH
#define SE_PROFILE_SCRATCH \
	(SE_BINDING_COUNT * (SE_MAX_SCRATCH / SE_MAX_BINDINGS))
#undef SE_PROFILE_ACCEPTED_UIDS
#define SE_PROFILE_ACCEPTED_UIDS \
	(SE_BINDING_COUNT * (SE_MAX_ACCEPTED_UIDS / SE_MAX_BINDINGS))
#undef SE_PROFILE_IMAGES
#define SE_PROFILE_IMAGES (SE_BINDING_COUNT * (SE_MAX_IMAGES / SE_MAX_BINDINGS))
#undef SE_PROFILE_SLOTS_256
#define SE_PROFILE_SLOTS_256 \
	(SE_BINDING_COUNT * (SE_MAX_SLOTS_256 / SE_MAX_BINDINGS))
#undef SE_PROFILE_EXIT_TOMBSTONES
#define SE_PROFILE_EXIT_TOMBSTONES \
	(SE_BINDING_COUNT * (SE_MAX_EXIT_TOMBSTONES / SE_MAX_BINDINGS))
/* The opaque TASK/WORK owner's pools (shared_pool_opaque_real_control_candidate.h). */
#define SE_OL_TASKS_MAX SE_MAX_TASKS
#define SE_OC_ACCOUNTS_MAX SE_MAX_BINDINGS
#define SE_OWK_ACCOUNTS_MAX SE_MAX_BINDINGS
#define SE_OWK_WORKS_MAX SE_MAX_SCRATCH
#define SE_ROUTE_CAPACITY_MAX SE_MAX_BINDINGS
#else
#define SE_MAX_BINDINGS SE_PROFILE_BINDINGS
#define SE_MAX_TASKS SE_PROFILE_TASKS
#define SE_MAX_SCRATCH SE_PROFILE_SCRATCH
#define SE_MAX_ACCEPTED_UIDS SE_PROFILE_ACCEPTED_UIDS
#define SE_MAX_IMAGES SE_PROFILE_IMAGES
#define SE_MAX_SLOTS_256 SE_PROFILE_SLOTS_256
#define SE_MAX_EXIT_TOMBSTONES SE_PROFILE_EXIT_TOMBSTONES
#define SE_OL_TASKS_MAX SE_OL_TASKS
#define SE_OC_ACCOUNTS_MAX SE_OC_ACCOUNTS
#define SE_OWK_ACCOUNTS_MAX SE_OWK_ACCOUNTS
#define SE_OWK_WORKS_MAX SE_OWK_WORKS
#define SE_ROUTE_CAPACITY_MAX SE_ROUTE_CAPACITY
#endif
#endif
