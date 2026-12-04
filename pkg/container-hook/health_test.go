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
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-hook/gatekeeper"
)

// fakeGatekeeper is the parent side of a gatekeeper with no process: the test
// plays the gatekeeper on the other end of the socket. No root needed.
func fakeGatekeeper(t *testing.T, depth int) (*gatekeeperProc, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	g := &gatekeeperProc{
		sock:      fds[0],
		runtimeCh: make(chan *gkEvent, depth),
		pidCh:     make(chan *gkEvent, depth),
		exited:    make(chan struct{}),
		recvDone:  make(chan struct{}),
	}
	g.startReceive(nil)
	t.Cleanup(func() {
		unix.Close(fds[1])
		g.closeSock()
		g.drain()
	})
	return g, fds[1]
}

// sendEvent sends a forwarded event as the gatekeeper does; fd < 0 sends the
// header only, even with FlagHasFd set.
func sendEvent(t *testing.T, sock int, seq uint32, group, flags uint8, fd int) {
	t.Helper()
	msg := make([]byte, gatekeeper.HeaderLen)
	binary.NativeEndian.PutUint32(msg[0:], seq)
	msg[4] = group
	msg[5] = flags
	binary.NativeEndian.PutUint64(msg[8:], unix.FAN_OPEN_EXEC_PERM)
	binary.NativeEndian.PutUint32(msg[16:], 1)
	var oob []byte
	if fd >= 0 {
		oob = unix.UnixRights(fd)
	}
	require.NoError(t, unix.Sendmsg(sock, msg, oob, nil, 0))
}

// readDone reads one done reply, as the gatekeeper does.
func readDone(t *testing.T, sock int) uint32 {
	t.Helper()
	require.NoError(t, unix.SetNonblock(sock, false))
	tv := unix.NsecToTimeval(int64(5 * time.Second))
	require.NoError(t, unix.SetsockoptTimeval(sock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv))
	buf := make([]byte, 16)
	n, err := unix.Read(sock, buf)
	require.NoError(t, err)
	require.Equal(t, gatekeeper.DoneLen, n)
	return binary.NativeEndian.Uint32(buf)
}

func devNull(t *testing.T) int {
	t.Helper()
	f, err := os.Open(os.DevNull)
	require.NoError(t, err)
	t.Cleanup(func() { f.Close() })
	return int(f.Fd())
}

func setStallWindow(t *testing.T, d time.Duration) {
	old := gkStallWindow
	gkStallWindow = d
	t.Cleanup(func() { gkStallWindow = old })
}

func TestReceiveReleasesAnEventWithoutItsFd(t *testing.T) {
	g, sock := fakeGatekeeper(t, gkChanDepth)

	sendEvent(t, sock, 1, gatekeeper.GroupRuntime, gatekeeper.FlagHasFd, -1)
	require.Equal(t, uint32(1), readDone(t, sock), "an event that cannot be processed must be released at once")
	require.Eventually(t, func() bool { return g.missingFd.Load() == 1 }, 5*time.Second, time.Millisecond)

	sendEvent(t, sock, 2, gatekeeper.GroupRuntime, gatekeeper.FlagHasFd, devNull(t))
	select {
	case ev := <-g.runtimeCh:
		require.Equal(t, uint32(2), ev.seq, "the event without its fd must not reach the watcher")
		require.GreaterOrEqual(t, ev.data.Fd, int32(0))
		closeEventFd(ev.data)
	case <-time.After(5 * time.Second):
		t.Fatal("the event with its fd was not forwarded")
	}
	require.Equal(t, uint64(2), g.received.Load())
	require.Equal(t, uint64(1), g.missingFd.Load())
	require.Equal(t, uint64(1), g.dropped.Load())
}

func TestReceiveReleasesWhatAFullQueueDrops(t *testing.T) {
	g, sock := fakeGatekeeper(t, 1)

	sendEvent(t, sock, 1, gatekeeper.GroupPidFile, gatekeeper.FlagHasFd, devNull(t))
	sendEvent(t, sock, 2, gatekeeper.GroupPidFile, gatekeeper.FlagHasFd, devNull(t))
	require.Equal(t, uint32(2), readDone(t, sock), "the dropped event must be released at once")
	// receive replies before it counts the drop.
	require.Eventually(t, func() bool { return g.dropped.Load() == 1 }, 5*time.Second, time.Millisecond)
	require.Len(t, g.pidCh, 1)
}

func TestHealthReportsAStuckWatcher(t *testing.T) {
	setStallWindow(t, 100*time.Millisecond)
	g, sock := fakeGatekeeper(t, gkChanDepth)
	n := &ContainerNotifier{gk: g, withGatekeeper: true}

	// The watcher takes an event and gets stuck on it.
	sendEvent(t, sock, 1, gatekeeper.GroupPidFile, gatekeeper.FlagHasFd, devNull(t))
	ev, err := n.nextEvent(gatekeeper.GroupPidFile)
	require.NoError(t, err)
	defer closeEventFd(ev.data)

	time.Sleep(200 * time.Millisecond)
	require.NoError(t, n.Health(), "a slow handler with nothing waiting is not stuck")

	sendEvent(t, sock, 2, gatekeeper.GroupPidFile, gatekeeper.FlagHasFd, devNull(t))
	require.Eventually(t, func() bool { return n.Health() != nil }, 5*time.Second, 10*time.Millisecond)
	require.ErrorContains(t, n.Health(), "pid-file watcher")

	n.markIdle(gatekeeper.GroupPidFile)
	require.NoError(t, n.Health(), "Health must recover once the watcher finishes")
}

func TestHealthNeverFailsARunningWatcher(t *testing.T) {
	setStallWindow(t, 50*time.Millisecond)
	g, sock := fakeGatekeeper(t, gkChanDepth)
	n := &ContainerNotifier{gk: g, withGatekeeper: true}

	// A real watcher loop: bursts, then idle gaps longer than the window.
	go func() {
		for {
			ev, err := n.nextEvent(gatekeeper.GroupRuntime)
			if err != nil {
				return
			}
			n.respond(gatekeeper.GroupRuntime, ev)
			closeEventFd(ev.data)
			n.markIdle(gatekeeper.GroupRuntime)
		}
	}()
	seq := uint32(0)
	for round := 0; round < 5; round++ {
		for i := 0; i < 200; i++ {
			seq++
			sendEvent(t, sock, seq, gatekeeper.GroupRuntime, gatekeeper.FlagHasFd, devNull(t))
		}
		for i := uint32(0); i < 200; i++ {
			readDone(t, sock)
		}
		time.Sleep(100 * time.Millisecond)
		require.NoError(t, n.Health(), "an idle watcher is not stuck (round %d)", round)
	}
}

func TestHealthReportsAStuckInProcessWatcher(t *testing.T) {
	setStallWindow(t, 50*time.Millisecond)
	n := &ContainerNotifier{withGatekeeper: true}
	n.markBusy(gatekeeper.GroupRuntime)
	require.NoError(t, n.Health())
	// In-process, the event the watcher holds blocks runc by itself.
	require.Eventually(t, func() bool { return n.Health() != nil }, 5*time.Second, 10*time.Millisecond)
	require.ErrorContains(t, n.Health(), "runtime-binary watcher")
	n.markIdle(gatekeeper.GroupRuntime)
	require.NoError(t, n.Health())
}

func TestRespondCountsLateEvents(t *testing.T) {
	g, sock := fakeGatekeeper(t, gkChanDepth)
	g.bounds = [2]time.Duration{time.Second, time.Second}
	n := &ContainerNotifier{gk: g, withGatekeeper: true}
	// The bounds the gatekeeper started with count, not later settings.
	prev := configuredPermResponseBound.Load()
	t.Cleanup(func() { configuredPermResponseBound.Store(prev) })
	require.NoError(t, SetPermissionResponseBound(maxPermResponseBound))

	sendEvent(t, sock, 1, gatekeeper.GroupRuntime, gatekeeper.FlagHasFd, devNull(t))
	sendEvent(t, sock, 2, gatekeeper.GroupRuntime, gatekeeper.FlagHasFd, devNull(t))
	early, err := n.nextEvent(gatekeeper.GroupRuntime)
	require.NoError(t, err)
	late, err := n.nextEvent(gatekeeper.GroupRuntime)
	require.NoError(t, err)
	late.gk.recvAt -= int64(g.bound(gatekeeper.GroupRuntime) + time.Second)

	n.respond(gatekeeper.GroupRuntime, early)
	n.respond(gatekeeper.GroupRuntime, late)
	closeEventFd(early.data)
	closeEventFd(late.data)
	require.Equal(t, uint64(1), g.late.Load())
	require.Equal(t, uint32(1), readDone(t, sock))
	require.Equal(t, uint32(2), readDone(t, sock))
}

// registered returns the modes of the registered notifiers among ns.
func registeredModes(ns ...*ContainerNotifier) []GatekeeperMode {
	notifiers.Lock()
	defer notifiers.Unlock()
	var m []GatekeeperMode
	for _, n := range ns {
		if _, ok := notifiers.set[n]; ok {
			m = append(m, n.gatekeeperMode())
		}
	}
	return m
}

func TestHealthAndStatusesFollowTheRegistry(t *testing.T) {
	g, _ := fakeGatekeeper(t, gkChanDepth)
	n := &ContainerNotifier{gk: g, withGatekeeper: true}
	require.Equal(t, GatekeeperRunning, n.Status().Gatekeeper)

	registerNotifier(n)
	require.Equal(t, []GatekeeperMode{GatekeeperRunning}, registeredModes(n))
	require.NoError(t, Health())

	lost := error(errors.New("gatekeeper exited"))
	n.lostErr.Store(&lost)
	require.Equal(t, GatekeeperLost, n.Status().Gatekeeper)
	require.ErrorContains(t, n.Health(), "gatekeeper lost")
	require.ErrorContains(t, Health(), "gatekeeper lost", "the package-level Health must include every live notifier")
	require.Contains(t, Statuses(), n.Status())

	unregisterNotifier(n)
	require.Empty(t, registeredModes(n))
	require.NoError(t, Health(), "a removed notifier is not reported")
	unregisterNotifier(n) // twice is harmless

	// Lost before registering (lost during startup) is reported as lost.
	m := &ContainerNotifier{gk: g, withGatekeeper: true}
	m.lostErr.Store(&lost)
	registerNotifier(m)
	t.Cleanup(func() { unregisterNotifier(m) })
	require.Equal(t, []GatekeeperMode{GatekeeperLost}, registeredModes(m))

	m.closed.Store(true)
	require.NoError(t, m.Health(), "a closed notifier is not unhealthy")
}

func TestStatusReportsTheGatekeeperCgroup(t *testing.T) {
	g, _ := fakeGatekeeper(t, gkChanDepth)
	n := &ContainerNotifier{gk: g, withGatekeeper: true}
	require.Equal(t, gkCgroupShared, n.Status().cgroupState(), "a gatekeeper that could not leave a limited cgroup")

	g.cgroupNotNeeded = true
	require.Equal(t, gkCgroupNotNeeded, n.Status().cgroupState())

	dir := "/sys/fs/cgroup/ig-container-hook-gatekeeper/1"
	g.cgroupDir.Store(&dir)
	s := n.Status()
	require.True(t, s.CgroupMoved)
	require.Equal(t, gkCgroupOwn, s.cgroupState())
}

func TestStatusWithoutAGatekeeper(t *testing.T) {
	n := &ContainerNotifier{withGatekeeper: true}
	require.Equal(t, GatekeeperInProcess, n.Status().Gatekeeper)
	require.NoError(t, n.Health(), "running in-process is not something a restart fixes")

	d := &ContainerNotifier{withGatekeeper: false}
	t.Setenv(gatekeeperDisableEnv, "")
	require.Equal(t, GatekeeperDisabled, d.Status().Gatekeeper, "the mode follows the notifier's configuration, not the environment")
}
