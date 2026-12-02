// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import "errors"

// Classification sentinels. Each is matched with errors.Is; the wrapped error
// keeps the underlying cause. None of them is permission to run without the
// fence by itself: OpenDesignated documents which ones a caller may treat as
// "no fence on this node".
var (
	// ErrGraphAbsent reports that no enrolled graph and no other fence-*
	// entry exists under the enrolled graph's parent (or the parent itself is
	// absent). A leftover pending, legacy or foreign fence-* entry is never
	// reported as absent.
	ErrGraphAbsent = errors.New("exec restart fence graph is absent")
	// ErrUnsupportedNode reports positive evidence that this node cannot run
	// the fence: no embedded object for the architecture, BPF LSM not active,
	// or a cgroup v1/hybrid host. A failure to read that evidence is not
	// reported as unsupported.
	ErrUnsupportedNode = errors.New("exec restart fence is not supported on this node")
	// ErrLiveIncarnation reports that another process incarnation owns the
	// fence. It may be transient (an overlapping old agent).
	ErrLiveIncarnation = errors.New("another fence incarnation is live")
)
