// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package containerhook

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-hook/gatekeeper"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/metrics"
)

// GatekeeperMode says who answers the fanotify permission events.
type GatekeeperMode string

const (
	// GatekeeperRunning: the gatekeeper answers them, with a deadline.
	GatekeeperRunning GatekeeperMode = "running"
	// GatekeeperInProcess: no gatekeeper could start; this process answers
	// them itself, without a deadline. A restart does not change that.
	GatekeeperInProcess GatekeeperMode = "in-process"
	// GatekeeperDisabled: disabled by IG_CONTAINER_HOOK_GATEKEEPER_DISABLE;
	// answered in-process, without a deadline.
	GatekeeperDisabled GatekeeperMode = "disabled"
	// GatekeeperLost: the gatekeeper went away while running. The fanotify
	// groups were closed, so nothing waits, and container detection is off
	// until the notifier is recreated (in practice: a restart).
	GatekeeperLost GatekeeperMode = "lost"
)

var allGatekeeperModes = []GatekeeperMode{GatekeeperRunning, GatekeeperInProcess, GatekeeperDisabled, GatekeeperLost}

// gkStallWindow is how long a watcher may spend on one event while another
// waits for it before Health reports it stuck. An iteration includes the
// container callbacks: the AddContainer wait is bounded (at most 5s), but the
// PreCreate callback is not, so a subscriber that blocks on PreCreate for
// longer than this makes Health fail. Subscribers must not block there.
var gkStallWindow = 30 * time.Second

// Status is a point-in-time view of the container hook's gatekeeper.
type Status struct {
	Gatekeeper GatekeeperMode
	// CgroupMoved: the gatekeeper runs in a cgroup of its own, outside this
	// process's memory and CPU limits.
	CgroupMoved bool
	// CgroupNotNeeded: it stayed in this process's cgroup because that one
	// has no memory limit. A running gatekeeper with neither set could not
	// leave a limited cgroup (e.g. cgroup v1), so memory pressure here can
	// still stall it.
	CgroupNotNeeded bool
	// Received counts events the gatekeeper forwarded to us.
	Received uint64
	// Dropped counts forwarded events nobody processed: a watcher was far
	// behind, or the event arrived without its fd. We release them at once.
	Dropped uint64
	// MissingFd counts forwarded events whose fd did not arrive (we could
	// not receive it, e.g. at RLIMIT_NOFILE). Included in Dropped.
	MissingFd uint64
	// Late counts events we finished more than the gatekeeper's bound after
	// receiving them, so it had already allowed them. A lower bound: the
	// gatekeeper's deadline starts when it reads the event, before we
	// receive it.
	Late uint64
}

var (
	gkEventsCounter, _ = metrics.Int64Counter("ig_container_hook_gatekeeper_events_total",
		metric.WithDescription("Fanotify permission events forwarded by the gatekeeper, by result (received, dropped, missing_fd, late)"))
	gkModeGauge, _ = metrics.Int64Gauge("ig_container_hook_gatekeeper_mode",
		metric.WithDescription("Live container notifiers per gatekeeper mode (running, in-process, disabled, lost)"))
	gkCgroupGauge, _ = metrics.Int64Gauge("ig_container_hook_gatekeeper_cgroup",
		metric.WithDescription("Live container notifiers with a running gatekeeper, by its cgroup: own (moved out of this process's cgroup), not_needed (this cgroup has no memory limit), shared (could not leave a limited cgroup, so memory pressure here can still stall it)"))
)

// Values of the state attribute of ig_container_hook_gatekeeper_cgroup.
const (
	gkCgroupOwn       = "own"
	gkCgroupNotNeeded = "not_needed"
	gkCgroupShared    = "shared"
)

// cgroupState returns the ig_container_hook_gatekeeper_cgroup state of a
// running gatekeeper.
func (s Status) cgroupState() string {
	switch {
	case s.CgroupMoved:
		return gkCgroupOwn
	case s.CgroupNotNeeded:
		return gkCgroupNotNeeded
	default:
		return gkCgroupShared
	}
}

func recordGatekeeperEvent(result string) {
	gkEventsCounter.Add(context.Background(), 1,
		metric.WithAttributes(attribute.String("result", result)))
}

// gkClockBase anchors gkNow, a monotonic clock in nanoseconds for the
// timestamps kept in atomics.
var gkClockBase = time.Now()

func gkNow() int64 { return int64(time.Since(gkClockBase)) }

// markBusy records that the watcher of group took an event; markIdle that it
// finished. Only the watcher writes it, so it cannot go stale.
func (n *ContainerNotifier) markBusy(group uint8) { n.busySince[group&1].Store(gkNow()) }
func (n *ContainerNotifier) markIdle(group uint8) { n.busySince[group&1].Store(0) }

// stalled returns how long the watcher of group has been on one event, if it
// is stuck: longer than gkStallWindow, and (with a gatekeeper) with another
// event waiting for it. In-process, the event it holds is itself blocking a
// runc exec, so no queue is needed.
func (n *ContainerNotifier) stalled(group uint8) (time.Duration, bool) {
	since := n.busySince[group&1].Load()
	if since == 0 {
		return 0, false
	}
	d := time.Duration(gkNow() - since)
	if d <= gkStallWindow {
		return 0, false
	}
	if g := n.gk; g != nil {
		ch := g.runtimeCh
		if group == gatekeeper.GroupPidFile {
			ch = g.pidCh
		}
		if len(ch) == 0 {
			return 0, false
		}
	}
	// The watcher may have finished that event and taken another between
	// the reads above; then the backlog is not behind the old event.
	if n.busySince[group&1].Load() != since {
		return 0, false
	}
	return d, true
}

// Status returns the gatekeeper's mode and counters. Safe to call at any time
// from any goroutine.
func (n *ContainerNotifier) Status() Status {
	s := Status{Gatekeeper: n.gatekeeperMode()}
	if g := n.gk; g != nil {
		s.CgroupMoved = g.cgroupDir.Load() != nil
		s.CgroupNotNeeded = g.cgroupNotNeeded
		s.Received = g.received.Load()
		s.Dropped = g.dropped.Load()
		s.MissingFd = g.missingFd.Load()
		s.Late = g.late.Load()
	}
	return s
}

func (n *ContainerNotifier) gatekeeperMode() GatekeeperMode {
	switch {
	case n.lostErr.Load() != nil:
		return GatekeeperLost
	case n.gk != nil:
		return GatekeeperRunning
	case !n.withGatekeeper:
		return GatekeeperDisabled
	default:
		return GatekeeperInProcess
	}
}

// Health returns an error when container detection is broken in a way a
// restart of this process fixes: the gatekeeper was lost, or a watcher is
// stuck (see gkStallWindow). With a gatekeeper both leave the node working
// but stop detecting containers; in-process, a stuck watcher also blocks
// runc. Running in-process (no gatekeeper could start) is not reported by
// itself, since a restart does not change it; see Status and the
// ig_container_hook_gatekeeper_mode metric.
func (n *ContainerNotifier) Health() error {
	if n.closed.Load() {
		return nil
	}
	if p := n.lostErr.Load(); p != nil {
		return fmt.Errorf("container-hook: gatekeeper lost, container detection is disabled: %w", *p)
	}
	var errs []error
	for _, w := range []struct {
		name  string
		group uint8
	}{{"runtime-binary", gatekeeper.GroupRuntime}, {"pid-file", gatekeeper.GroupPidFile}} {
		if d, stuck := n.stalled(w.group); stuck {
			errs = append(errs, fmt.Errorf("container-hook: %s watcher has been on one event for %s; container detection is stuck", w.name, d.Truncate(time.Second)))
		}
	}
	return errors.Join(errs...)
}

// notifiers are the live notifiers created by NewContainerNotifier, for the
// package-level Health and Statuses: embedders usually reach the notifier
// only through the container collection.
var notifiers struct {
	sync.Mutex
	set map[*ContainerNotifier]struct{}
}

func registerNotifier(n *ContainerNotifier) {
	notifiers.Lock()
	if notifiers.set == nil {
		notifiers.set = map[*ContainerNotifier]struct{}{}
	}
	notifiers.set[n] = struct{}{}
	notifiers.Unlock()
	recordModes()
}

func unregisterNotifier(n *ContainerNotifier) {
	notifiers.Lock()
	delete(notifiers.set, n)
	notifiers.Unlock()
	recordModes()
}

// recordModes records, for every mode, how many live notifiers are in it.
// Absolute values, computed under the registry lock from each notifier's
// current state, so concurrent changes cannot leave it wrong; refreshed on
// every change and on every package-level Health or Statuses call, so a
// metrics provider registered later catches up.
func recordModes() {
	notifiers.Lock()
	defer notifiers.Unlock()
	counts := map[GatekeeperMode]int64{}
	cgroups := map[string]int64{}
	for n := range notifiers.set {
		s := n.Status()
		counts[s.Gatekeeper]++
		if s.Gatekeeper == GatekeeperRunning {
			cgroups[s.cgroupState()]++
		}
	}
	for _, m := range allGatekeeperModes {
		gkModeGauge.Record(context.Background(), counts[m],
			metric.WithAttributes(attribute.String("mode", string(m))))
	}
	for _, c := range []string{gkCgroupOwn, gkCgroupNotNeeded, gkCgroupShared} {
		gkCgroupGauge.Record(context.Background(), cgroups[c],
			metric.WithAttributes(attribute.String("state", c)))
	}
}

// Health returns the joined Health errors of all live container notifiers, or
// nil. Embedders that use the container collection can wire it into a
// liveness probe: every condition it reports is fixed by a restart, which is
// safe (the kernel allows every event a dying process held).
func Health() error {
	defer recordModes()
	var errs []error
	for _, n := range liveNotifiers() {
		if err := n.Health(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Statuses returns the Status of every live container notifier.
func Statuses() []Status {
	defer recordModes()
	var s []Status
	for _, n := range liveNotifiers() {
		s = append(s, n.Status())
	}
	return s
}

func liveNotifiers() []*ContainerNotifier {
	notifiers.Lock()
	defer notifiers.Unlock()
	l := make([]*ContainerNotifier, 0, len(notifiers.set))
	for n := range notifiers.set {
		l = append(l, n)
	}
	return l
}

// bound returns this gatekeeper's deadline for a group, as it was started
// with (the configured bounds may have changed since).
func (g *gatekeeperProc) bound(group uint8) time.Duration {
	return g.bounds[group&1]
}
