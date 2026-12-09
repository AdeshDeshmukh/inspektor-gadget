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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/s3rj1k/go-fanotify/fanotify"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-hook/gatekeeper"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

func TestPermissionResponseBoundValidation(t *testing.T) {
	prevBound := configuredPermResponseBound.Load()
	prevCb := configuredCallbackHardBound.Load()
	t.Cleanup(func() {
		configuredPermResponseBound.Store(prevBound)
		configuredCallbackHardBound.Store(prevCb)
	})
	configuredPermResponseBound.Store(0)
	configuredCallbackHardBound.Store(0)
	require.Equal(t, defaultPermResponseBound, PermissionResponseBound())

	for _, invalid := range []time.Duration{0, minPermResponseBound - 1, maxPermResponseBound + 1} {
		require.Error(t, SetPermissionResponseBound(invalid))
	}

	// The runtime-binary bound is used as is; the pid-file bound is never
	// below the AddContainer callback budget plus the margin.
	require.NoError(t, SetPermissionResponseBound(minPermResponseBound))
	require.Equal(t, minPermResponseBound, PermissionResponseBound())
	require.Equal(t, time.Second+permBoundCallbackMargin, PidFileResponseBound())
	require.NoError(t, SetAddContainerCallbackHardBound(5*time.Second))
	require.NoError(t, SetPermissionResponseBound(2*time.Second))
	require.Equal(t, 2*time.Second, PermissionResponseBound())
	require.Equal(t, 5*time.Second+permBoundCallbackMargin, PidFileResponseBound())
	require.NoError(t, SetPermissionResponseBound(10*time.Second))
	require.Equal(t, 10*time.Second, PidFileResponseBound())
}

const gkTestBound = 300 * time.Millisecond

type gkTestEnv struct {
	g             *gatekeeperProc
	path          string
	runtimeNotify *fanotify.NotifyFD
	pidNotify     *fanotify.NotifyFD
}

// gkTestSetup starts a real gatekeeper process (this test binary re-executed,
// or IG_CONTAINER_HOOK_GATEKEEPER_BIN) for a pid-file group with FAN_OPEN_PERM
// on a temp file. The runtime group is an unmarked fanotify group and there is
// no record queue.
func gkTestSetup(t *testing.T) (*gatekeeperProc, string) {
	env := gkTestSetupEnv(t)
	return env.g, env.path
}

func gkTestSetupEnv(t *testing.T, bound ...time.Duration) *gkTestEnv {
	t.Helper()
	b := gkTestBound
	if len(bound) > 0 {
		b = bound[0]
	}
	if os.Getenv(gatekeeperBinEnv) == "" {
		// Test this binary, not whatever gatekeeper the host has installed.
		t.Setenv(gatekeeperBinEnv, "/proc/self/exe")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for fanotify permission events")
	}
	runtimeNotify, err := initFanotify()
	require.NoError(t, err)
	t.Cleanup(func() { runtimeNotify.File.Close() })
	pidNotify, err := initFanotify()
	require.NoError(t, err)
	t.Cleanup(func() { pidNotify.File.Close() })

	path := filepath.Join(t.TempDir(), "watched")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))

	g, err := startGatekeeper(runtimeNotify.Fd, pidNotify.Fd, -1, 0, b, b)
	require.NoError(t, err)
	t.Cleanup(g.close)

	// startGatekeeper returned after the ready message: the gatekeeper
	// reads the groups, so marks can be added, as install() does.
	require.NoError(t, pidNotify.Mark(unix.FAN_MARK_ADD, unix.FAN_OPEN_PERM, unix.AT_FDCWD, path))
	return &gkTestEnv{g: g, path: path, runtimeNotify: runtimeNotify, pidNotify: pidNotify}
}

// timedOpen opens path and returns how long open() blocked. Call it from the
// test goroutine only; workers use openAsync.
func timedOpen(t *testing.T, path string) time.Duration {
	t.Helper()
	r := <-openAsync(path)
	require.NoError(t, r.err)
	return r.took
}

type openResult struct {
	took time.Duration
	err  error
}

// openAsync opens path in a worker goroutine and reports the result, so the
// test goroutine asserts it (require must not run in a worker).
func openAsync(path string) <-chan openResult {
	c := make(chan openResult, 1)
	go func() {
		start := time.Now()
		f, err := os.Open(path)
		took := time.Since(start)
		if err == nil {
			f.Close()
		}
		c <- openResult{took, err}
	}()
	return c
}

// awaitOpens collects the results of openAsync calls, failing the test if any
// is still blocked after timeout (a hung open must not hang the test: the
// cleanup then stops the gatekeeper, which releases it).
func awaitOpens(t *testing.T, opens []<-chan openResult, timeout time.Duration) []time.Duration {
	t.Helper()
	deadline := time.After(timeout)
	took := make([]time.Duration, len(opens))
	for i, c := range opens {
		select {
		case r := <-c:
			require.NoError(t, r.err, "open %d", i)
			took[i] = r.took
		case <-deadline:
			t.Fatalf("open %d still blocked after %s", i, timeout)
		}
	}
	return took
}

// awaitForwarded waits until the gatekeeper has sent us something (an event
// is pending), without receiving it.
func awaitForwarded(t *testing.T, g *gatekeeperProc) {
	t.Helper()
	p := []unix.PollFd{{Fd: int32(g.sock), Events: unix.POLLIN}}
	n, err := unix.Poll(p, 5000)
	require.NoError(t, err)
	require.Equal(t, 1, n, "no event forwarded")
}

func TestGatekeeperForwardsToAResponsiveParent(t *testing.T) {
	g, path := gkTestSetup(t)
	g.startReceive(nil)

	var mu sync.Mutex
	var paths []string
	go func() {
		for ev := range g.pidCh {
			// The parent gets a working copy of the event fd.
			p, err := ev.data.GetPath()
			if err == nil {
				mu.Lock()
				paths = append(paths, p)
				mu.Unlock()
			}
			ev.data.Close()
			g.done(ev.seq)
		}
	}()

	for i := 0; i < 100; i++ {
		require.Less(t, timedOpen(t, path), gkTestBound/2, "open %d waited for the deadline instead of the parent", i)
	}
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, paths, 100)
	require.Equal(t, path, paths[0])
}

func TestGatekeeperAllowsWhenParentNeverReplies(t *testing.T) {
	g, path := gkTestSetup(t)
	// The parent receives events but is stuck and never answers.
	g.startReceive(nil)
	go func() {
		for ev := range g.pidCh {
			ev.data.Close() // never replies
		}
	}()

	opens := make([]<-chan openResult, 8)
	for i := range opens {
		opens[i] = openAsync(path)
	}
	for i, d := range awaitOpens(t, opens, 10*time.Second) {
		require.GreaterOrEqual(t, d, gkTestBound*2/3, "open %d returned before the deadline", i)
		require.Less(t, d, gkTestBound+500*time.Millisecond, "open %d not released at the deadline", i)
	}
}

// stallProbe opens the watched file one open at a time and plays the parent's
// watcher for the event that open causes, so each event gets exactly the
// reply the test chose for it.
type stallProbe struct {
	t    *testing.T
	g    *gatekeeperProc
	path string
}

func newStallProbe(t *testing.T) *stallProbe {
	g, path := gkTestSetup(t)
	g.startReceive(nil)
	return &stallProbe{t: t, g: g, path: path}
}

// noReply leaves the event unanswered.
//
// An event that waits holds its open for at least the bound, so "allowed at
// once" is asserted as below the bound: a tighter limit fails on a loaded
// runner, where even an open allowed at once can take 150ms.
const noReply = time.Duration(-1)

// open opens the file, takes the event it caused and answers it after
// replyAfter (or never, with noReply), and returns how long the open blocked.
func (p *stallProbe) open(replyAfter time.Duration) time.Duration {
	p.t.Helper()
	opened := openAsync(p.path)
	select {
	case ev := <-p.g.pidCh:
		ev.data.Close()
		if replyAfter >= 0 {
			time.Sleep(replyAfter)
			p.g.done(ev.seq)
		}
	case <-time.After(5 * time.Second):
		p.t.Fatal("the open was not forwarded")
	}
	return awaitOpens(p.t, []<-chan openResult{opened}, 10*time.Second)[0]
}

// After StalledAfter deadlines in a row the gatekeeper stops making each event
// wait the full bound, until the parent answers one again.
func TestGatekeeperStopsWaitingForAStalledWatcher(t *testing.T) {
	hook := logHook(t)
	p := newStallProbe(t)

	// Stalled: the first StalledAfter events each wait the bound.
	for i := 0; i < gatekeeper.StalledAfter; i++ {
		require.GreaterOrEqual(t, p.open(noReply), gkTestBound*2/3, "open %d returned before the deadline", i)
	}
	// Then the next ones are allowed at once.
	for i := 0; i < 5; i++ {
		require.Less(t, p.open(noReply), gkTestBound, "open %d still waited for the stalled watcher", i)
	}

	// The watcher answers an already allowed event, in time.
	require.Less(t, p.open(0), gkTestBound)
	awaitStallEnd(t, hook)
	require.GreaterOrEqual(t, p.open(noReply), gkTestBound*2/3, "the stall did not end on the watcher's reply")
}

// logHook records the standard logger, where the gatekeeper's lines are
// relayed, until the test ends; the logger's hooks are then restored.
func logHook(t *testing.T) *logtest.Hook {
	t.Helper()
	l := log.StandardLogger()
	prev := l.ReplaceHooks(make(log.LevelHooks))
	cur := make(log.LevelHooks, len(prev))
	for lvl, hooks := range prev {
		cur[lvl] = append([]log.Hook(nil), hooks...)
	}
	l.ReplaceHooks(cur)
	hook := new(logtest.Hook)
	l.AddHook(hook)
	t.Cleanup(func() { l.ReplaceHooks(prev) })
	return hook
}

// awaitStallEnd waits until the gatekeeper has processed the reply that ends
// the stall. In one poll round the gatekeeper reads up to 64 events before it
// reads replies, so an open right after the reply may still be read first.
func awaitStallEnd(t *testing.T, hook *logtest.Hook) {
	t.Helper()
	require.Eventually(t, func() bool { return stallEnded(hook) }, 5*time.Second, time.Millisecond,
		"the gatekeeper did not end the stall")
}

func stallEnded(hook *logtest.Hook) bool {
	for _, e := range hook.AllEntries() {
		if strings.Contains(e.Message, "answers in time again") {
			return true
		}
	}
	return false
}

// A reply after its event's bound does not end a stall: a slow watcher, or one
// draining its backlog, would otherwise make new events wait again.
func TestGatekeeperStallIgnoresLateReplies(t *testing.T) {
	hook := logHook(t)
	p := newStallProbe(t)

	for i := 0; i < gatekeeper.StalledAfter; i++ {
		require.GreaterOrEqual(t, p.open(noReply), gkTestBound*2/3, "open %d returned before the deadline", i)
	}

	// Late: the reply comes well after the event's bound. The gatekeeper is
	// idle by then, so it reads the reply before the next open.
	require.Less(t, p.open(2*gkTestBound), gkTestBound)
	require.Less(t, p.open(noReply), gkTestBound, "a late reply ended the stall")
	require.False(t, stallEnded(hook), "a late reply ended the stall")

	// In time: the stall ends.
	require.Less(t, p.open(0), gkTestBound)
	awaitStallEnd(t, hook)
	require.GreaterOrEqual(t, p.open(noReply), gkTestBound*2/3, "a reply in time did not end the stall")
}

func TestGatekeeperAllowsWhenParentDoesNotEvenReceive(t *testing.T) {
	_, path := gkTestSetup(t)
	// No receive loop at all: events pile up in the socket, then it fills.
	opens := make([]<-chan openResult, 64)
	for i := range opens {
		opens[i] = openAsync(path)
	}
	for i, d := range awaitOpens(t, opens, 10*time.Second) {
		require.Less(t, d, gkTestBound+500*time.Millisecond, "open %d not released at the deadline", i)
	}
}

func TestGatekeeperCloseAllowsPendingAndExits(t *testing.T) {
	// A bound far above the wait below: the open must be released by close,
	// not by the deadline.
	env := gkTestSetupEnv(t, 10*time.Second)
	g, path := env.g, env.path
	g.startReceive(nil)
	forwarded := make(chan struct{}, 1)
	go func() {
		for ev := range g.pidCh {
			ev.data.Close() // never replies
			select {
			case forwarded <- struct{}{}:
			default:
			}
		}
	}()

	opened := openAsync(path)
	select {
	case <-forwarded: // the open is now a pending event
	case <-time.After(5 * time.Second):
		t.Fatal("the open was not forwarded")
	}
	g.close()
	took := awaitOpens(t, []<-chan openResult{opened}, 2*time.Second)
	require.Less(t, took[0], 8*time.Second, "released by the deadline, not by close")
	select {
	case <-g.exited:
	default:
		t.Fatal("gatekeeper still running after close")
	}
}

// The gatekeeper dies while we hold events and do not drain the socket: its
// exit, not a socket EOF behind the backlog, must trigger closing the groups,
// so pending and new opens go through promptly.
func TestGatekeeperLossClosesTheGroupsPromptly(t *testing.T) {
	// A bound far above the assertion window: only the loss handling can
	// release the opens in time.
	env := gkTestSetupEnv(t, 10*time.Second)
	g := env.g
	stop := make(chan bool)
	t.Cleanup(func() { close(stop) })

	lost := make(chan struct{})
	var once sync.Once
	go g.watchExit(stop, func(error) {
		// What ContainerNotifier.onGatekeeperLost does.
		once.Do(func() {
			env.runtimeNotify.File.Close()
			env.pidNotify.File.Close()
			close(lost)
		})
	})
	// No receive loop: everything forwarded stays queued in the socket.

	opens := make([]<-chan openResult, 4)
	for i := range opens {
		opens[i] = openAsync(env.path)
	}
	awaitForwarded(t, g) // at least one open is a pending event
	start := time.Now()
	require.NoError(t, g.cmd.Process.Kill())

	select {
	case <-lost:
	case <-time.After(time.Second):
		t.Fatal("gatekeeper exit not noticed")
	}
	awaitOpens(t, opens, 2*time.Second)
	// Far below the 10s deadline the gatekeeper would have applied.
	require.Less(t, time.Since(start), 2*time.Second)
	require.Less(t, timedOpen(t, env.path), 100*time.Millisecond, "the group must be gone")
}

// fastPings shortens the ping interval for one test.
func fastPings(t *testing.T) {
	interval, misses := gkPingInterval, gkPingMisses
	gkPingInterval, gkPingMisses = 50*time.Millisecond, 3
	t.Cleanup(func() { gkPingInterval, gkPingMisses = interval, misses })
}

// watchAnswersUntilCleanup runs g.watchAnswers and, at cleanup, stops it and
// waits for it to return, before fastPings restores the ping settings it reads.
func watchAnswersUntilCleanup(t *testing.T, g *gatekeeperProc, onHung func(error)) {
	stop := make(chan bool)
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.watchAnswers(stop, onHung)
	}()
	t.Cleanup(func() {
		close(stop)
		<-done
	})
}

// A gatekeeper that answers every ping, each a little after the next one was
// sent, is slow, not hung. No root needed: the answers are simulated and the
// "gatekeeper" is a sleep process.
func TestGatekeeperLateAnswersAreNotMisses(t *testing.T) {
	fastPings(t)
	cmd := exec.Command("sleep", "60")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	// sockClosed: ping and pending do nothing.
	g := &gatekeeperProc{cmd: cmd, exited: make(chan struct{}), sockClosed: true}

	answers := make(chan struct{})
	go func() {
		// Never the token of the latest ping (those start at 1).
		defer close(answers)
		tick := time.NewTicker(gkPingInterval)
		defer tick.Stop()
		for i := uint32(1000); i < 1000+uint32(8*gkPingMisses); i++ {
			<-tick.C
			g.pong.Store(i)
		}
	}()
	hung := make(chan error, 1)
	watchAnswersUntilCleanup(t, g, func(err error) { hung <- err })
	<-answers
	require.Empty(t, hung, "a gatekeeper answering late, but every round, counted as hung")
}

// A pong receive publishes between the round that reaches gkPingMisses and the
// look before the kill counts: the gatekeeper is not killed. gkBeforeLastLook
// publishes it at that exact point, so the test does not depend on timing. No
// root needed: the pings go to a socket pair, the pong is simulated and the
// "gatekeeper" is a sleep process.
func TestGatekeeperPongPublishedBeforeTheKillCounts(t *testing.T) {
	interval, misses, hook := gkPingInterval, gkPingMisses, gkBeforeLastLook
	gkPingInterval, gkPingMisses = 20*time.Millisecond, 2
	t.Cleanup(func() { gkPingInterval, gkPingMisses, gkBeforeLastLook = interval, misses, hook })
	cmd := exec.Command("sleep", "60")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(fds[1]) })
	g := &gatekeeperProc{cmd: cmd, sock: fds[0], exited: make(chan struct{})}
	t.Cleanup(g.closeSock)

	// The first last look publishes a pong; a later one (the gatekeeper
	// is then silent again) lets the kill happen, which ends the test.
	looks := make(chan struct{}, 2)
	gkBeforeLastLook = func() {
		if len(looks) == 0 {
			g.pong.Store(1)
		}
		looks <- struct{}{}
	}
	go func() {
		// Drain the pings, as the gatekeeper's socket would.
		buf := make([]byte, 64)
		for {
			if _, err := unix.Read(fds[1], buf); err != nil {
				return
			}
		}
	}()

	hung := make(chan error, 1)
	watchAnswersUntilCleanup(t, g, func(err error) { hung <- err })
	select {
	case <-hung:
	case <-time.After(10 * time.Second):
		t.Fatal("the gatekeeper was never killed")
	}
	require.Equal(t, 2, len(looks), "the pong published at the first look did not save the gatekeeper")
}

func TestGatekeeperAnswersPings(t *testing.T) {
	g, _ := gkTestSetup(t)
	g.startReceive(nil)
	for token := uint32(1); token <= 3; token++ {
		g.ping(token)
		require.Eventually(t, func() bool { return g.pong.Load() == token },
			2*time.Second, 5*time.Millisecond, "ping %d not answered", token)
	}
}

// A gatekeeper that hangs without exiting keeps its copies of the groups, so
// only killing it releases the opens it holds. SIGSTOP stands in for a hang:
// the gatekeeper cannot ignore it.
func TestGatekeeperHangIsDetectedAndKilled(t *testing.T) {
	fastPings(t)
	// A bound far above the assertion window: only the hang handling can
	// release the opens in time.
	env := gkTestSetupEnv(t, 10*time.Second)
	g := env.g
	g.startReceive(nil)
	go func() {
		// A watcher that never replies: the opens wait on the gatekeeper.
		for ev := range g.pidCh {
			ev.data.Close()
		}
	}()

	hung := make(chan error, 1)
	watchAnswersUntilCleanup(t, g, func(err error) {
		// What ContainerNotifier.onGatekeeperLost does.
		env.runtimeNotify.File.Close()
		env.pidNotify.File.Close()
		hung <- err
	})
	// Answered pings first: no false alarm while it runs.
	time.Sleep(10 * gkPingInterval)
	require.Empty(t, hung, "a running gatekeeper counted as hung")

	opens := make([]<-chan openResult, 4)
	for i := range opens {
		opens[i] = openAsync(env.path)
	}
	require.Eventually(t, func() bool { return g.received.Load() > 0 }, 5*time.Second, 5*time.Millisecond)
	start := time.Now()
	require.NoError(t, g.cmd.Process.Signal(syscall.SIGSTOP))

	select {
	case err := <-hung:
		require.ErrorContains(t, err, "did not answer")
	case <-time.After(5 * time.Second):
		t.Fatal("hung gatekeeper not detected")
	}
	select {
	case <-g.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("hung gatekeeper not killed")
	}
	awaitOpens(t, opens, 2*time.Second)
	require.Less(t, time.Since(start), 5*time.Second)
	require.Less(t, timedOpen(t, env.path), 100*time.Millisecond, "the group must be gone")
}

// While gatekeeper messages wait in our socket, we are the slow side: the
// pong may be queued behind them, so no ping counts as missed.
func TestGatekeeperPingsWithABacklogAreNotMissed(t *testing.T) {
	fastPings(t)
	g, path := gkTestSetup(t)
	// No receive loop: what the gatekeeper sends stays queued.
	hung := make(chan error, 1)
	watchAnswersUntilCleanup(t, g, func(err error) { hung <- err })
	timedOpen(t, path) // forwarded, allowed at its deadline
	awaitForwarded(t, g)
	time.Sleep(time.Duration(4*gkPingMisses) * gkPingInterval)
	require.Empty(t, hung, "a backlog on our side counted as a hung gatekeeper")
}

// A gatekeeper that speaks another protocol is refused before any mark.
func TestGatekeeperRefusesAnotherProtocolVersion(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for fanotify")
	}
	notify, err := initFanotify()
	require.NoError(t, err)
	t.Cleanup(func() { notify.File.Close() })
	prev := expectedProtocolVersion
	expectedProtocolVersion = gatekeeper.ProtocolVersion + 1
	t.Cleanup(func() { expectedProtocolVersion = prev })
	t.Setenv(gatekeeperBinEnv, "/proc/self/exe")
	_, err = startGatekeeper(notify.Fd, notify.Fd, -1, 0, gkTestBound, gkTestBound)
	require.ErrorContains(t, err, "speaks protocol")
}

func TestGatekeeperRefusesOneThatExitsEarly(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for fanotify")
	}
	notify, err := initFanotify()
	require.NoError(t, err)
	t.Cleanup(func() { notify.File.Close() })
	t.Setenv(gatekeeperBinEnv, "/bin/true")
	start := time.Now()
	_, err = startGatekeeper(notify.Fd, notify.Fd, -1, 0, gkTestBound, gkTestBound)
	require.ErrorContains(t, err, "exited before it was ready")
	require.Less(t, time.Since(start), 5*time.Second, "an early exit must not wait for the ready timeout")
}

// A candidate that starts but never becomes ready is stopped and the next one
// is tried, instead of falling back to answering in-process.
func TestGatekeeperTriesTheNextCandidate(t *testing.T) {
	if _, err := os.Stat(defaultGatekeeperBin); err == nil {
		t.Skipf("%s is installed and would be tried first", defaultGatekeeperBin)
	}
	broken, err := os.ReadFile("/bin/true")
	require.NoError(t, err)
	prev := embeddedGatekeeper
	embeddedGatekeeper = broken
	t.Cleanup(func() { embeddedGatekeeper = prev })
	t.Setenv(gatekeeperBinEnv, "")
	hook := logHook(t)

	g := gkStart(t)
	require.Equal(t, "/proc/self/exe", g.cmd.Path)
	// The embedded candidate was started and refused, not skipped.
	var tried bool
	for _, e := range hook.AllEntries() {
		if strings.Contains(e.Message, "gatekeeper embedded: exited before it was ready") {
			tried = true
		}
	}
	require.True(t, tried, "the embedded candidate was not tried first")
}

// Termination signals do not kill the gatekeeper: it exits when the socket
// closes, after allowing what it holds.
func TestGatekeeperIgnoresTerminationSignals(t *testing.T) {
	t.Setenv(gatekeeperBinEnv, "/proc/self/exe")
	g := gkStart(t)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT} {
		require.NoError(t, g.cmd.Process.Signal(sig))
	}
	select {
	case <-g.exited:
		t.Fatal("gatekeeper died from a termination signal")
	case <-time.After(500 * time.Millisecond):
	}
}

func TestGatekeeperRefusesARecordSizeMismatch(t *testing.T) {
	_, err := startGatekeeper(-1, -1, 0, recordSize+8, gkTestBound, gkTestBound)
	require.ErrorContains(t, err, "value size")
}

// gkStart starts a gatekeeper for an unmarked pair of groups; the caller sets
// the environment (binary, cgroup) first.
func gkStart(t *testing.T) *gatekeeperProc {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for fanotify")
	}
	runtimeNotify, err := initFanotify()
	require.NoError(t, err)
	t.Cleanup(func() { runtimeNotify.File.Close() })
	pidNotify, err := initFanotify()
	require.NoError(t, err)
	t.Cleanup(func() { pidNotify.File.Close() })
	g, err := startGatekeeper(runtimeNotify.Fd, pidNotify.Fd, -1, 0, gkTestBound, gkTestBound)
	require.NoError(t, err)
	t.Cleanup(g.close)
	return g
}

// Terminal job control on the parent (Ctrl-Z, Ctrl-C) must not reach the
// gatekeeper: it runs in its own session.
func TestGatekeeperRunsInItsOwnSession(t *testing.T) {
	t.Setenv(gatekeeperBinEnv, "/proc/self/exe")
	g := gkStart(t)
	sid, err := unix.Getsid(g.cmd.Process.Pid)
	require.NoError(t, err)
	require.Equal(t, g.cmd.Process.Pid, sid)
	own, err := unix.Getsid(0)
	require.NoError(t, err)
	require.NotEqual(t, own, sid)
}

// The embedded binary runs from a memfd. This test binary stands in for it:
// its init() diverts into the gatekeeper like the real one's main does.
func TestGatekeeperRunsEmbeddedFromMemfd(t *testing.T) {
	if _, err := os.Stat(defaultGatekeeperBin); err == nil {
		t.Skipf("%s is installed and would be preferred", defaultGatekeeperBin)
	}
	self, err := os.ReadFile("/proc/self/exe")
	require.NoError(t, err)
	prev := embeddedGatekeeper
	embeddedGatekeeper = self
	t.Cleanup(func() { embeddedGatekeeper = prev })
	t.Setenv(gatekeeperBinEnv, "")

	if err := memfdExecWorks(); err != nil {
		t.Skipf("this host cannot exec from a memfd: %s", err)
	}
	g := gkStart(t)
	// The host can exec from a memfd, so a fallback is a regression.
	require.Equal(t, "/proc/self/fd/"+strconv.Itoa(gatekeeper.FdExe), g.cmd.Path)
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", g.cmd.Process.Pid))
	require.NoError(t, err)
	require.Equal(t, "ig-gatekeeper\n", string(comm))
}

// memfdExecWorks runs /bin/true from a memfd the way launchGatekeeper runs
// the embedded gatekeeper, independently of the gatekeeper itself.
func memfdExecWorks() error {
	bin, err := os.ReadFile("/bin/true")
	if err != nil {
		return err
	}
	prev := embeddedGatekeeper
	embeddedGatekeeper = bin
	defer func() { embeddedGatekeeper = prev }()
	f, err := memfdExecutable()
	if err != nil {
		return err
	}
	defer f.Close()
	cmd := exec.Command("/proc/self/fd/" + strconv.Itoa(gatekeeper.FdExe))
	cmd.ExtraFiles = make([]*os.File, gatekeeper.FdExe-3+1)
	cmd.ExtraFiles[gatekeeper.FdExe-3] = f
	return cmd.Run()
}

// With an explicit directory the gatekeeper always moves into <dir>/<pid>,
// and the hook removes that child once the gatekeeper exited.
func TestGatekeeperForcedCgroupMove(t *testing.T) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skip("needs cgroup v2 at /sys/fs/cgroup")
	}
	// A base of this run's own: overlapping runs must not sweep each
	// other's children.
	base := fmt.Sprintf("/sys/fs/cgroup/ig-container-hook-gatekeeper-test-%d", os.Getpid())
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("cannot create a cgroup here: %s", err)
	}
	t.Cleanup(func() { unix.Rmdir(base) })
	// The gatekeeper sets memory.max in its child: the controller must be
	// delegable here.
	if err := os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte("+memory"), 0o644); err != nil {
		t.Skipf("cannot delegate the memory controller here: %s", err)
	}
	t.Setenv(gatekeeperBinEnv, "/proc/self/exe")
	t.Setenv(gatekeeperCgroupEnv, base)

	g := gkStart(t)
	pid := g.cmd.Process.Pid
	dir := gatekeeper.CgroupDir(base, pid)
	cg, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	require.NoError(t, err)
	require.Contains(t, string(cg), filepath.Base(base)+"/"+strconv.Itoa(pid))
	max, err := os.ReadFile(filepath.Join(dir, "memory.max"))
	require.NoError(t, err)
	require.Equal(t, strconv.Itoa(256<<20)+"\n", string(max))

	g.close()
	require.NoDirExists(t, dir)
}

// From a host shell without memory or CPU limits, nothing is created.
func TestGatekeeperStaysWhenUnconstrained(t *testing.T) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skip("needs cgroup v2 at /sys/fs/cgroup")
	}
	if filepath.Clean(host.HostRoot) != "/" {
		t.Skip("containerized: the move is forced")
	}
	cg, err := os.ReadFile("/proc/self/cgroup")
	require.NoError(t, err)
	path := strings.TrimPrefix(strings.TrimSpace(string(cg)), "0::")
	if path == "/" || gatekeeper.Constrained("/sys/fs/cgroup", path) {
		t.Skip("this test process runs in a constrained (or the root) cgroup")
	}
	t.Setenv(gatekeeperBinEnv, "/proc/self/exe")
	t.Setenv(gatekeeperCgroupEnv, "")
	g := gkStart(t)
	require.True(t, g.cgroupNotNeeded)
	require.Nil(t, g.cgroupDir.Load())
	base, forced := gatekeeperCgroup()
	require.False(t, forced)
	require.NoDirExists(t, gatekeeper.CgroupDir(base, g.cmd.Process.Pid))
	own, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", g.cmd.Process.Pid))
	require.NoError(t, err)
	require.Equal(t, string(cg), string(own))
}

// An embedder's binary set with SetGatekeeperBinary is tried first.
func TestSetGatekeeperBinary(t *testing.T) {
	prev := embeddedGatekeeper
	t.Cleanup(func() { embeddedGatekeeper = prev })
	embeddedGatekeeper = nil
	t.Setenv(gatekeeperBinEnv, "")

	SetGatekeeperBinary(nil)
	require.NotEqual(t, "embedded", gatekeeperCandidates()[0].name, "an empty binary is ignored")

	SetGatekeeperBinary([]byte{0x7f, 'E', 'L', 'F'})
	require.Equal(t, "embedded", gatekeeperCandidates()[0].name)
}

// Under a low fd limit the gatekeeper keeps fewer events pending and allows
// the oldest early, so the kernel can always create the next event's fd: no
// open is denied, even when more are blocked at once than the limit allows.
func TestGatekeeperNeverDeniesAtALowFdLimit(t *testing.T) {
	prlimit, err := exec.LookPath("prlimit")
	if err != nil {
		t.Skip("needs prlimit")
	}
	bin := os.Getenv(gatekeeperBinEnv)
	if bin == "" || bin == "/proc/self/exe" {
		bin, err = os.Executable()
		require.NoError(t, err)
	}
	const limit = 128
	wrapper := filepath.Join(t.TempDir(), "gatekeeper")
	require.NoError(t, os.WriteFile(wrapper, []byte(fmt.Sprintf(
		"#!/bin/sh\nexec %s --nofile=%d:%d %s\n", prlimit, limit, limit, bin)), 0o755))
	t.Setenv(gatekeeperBinEnv, wrapper)

	// A long bound, and a parent that never receives: everything stays
	// pending unless the gatekeeper allows it early.
	env := gkTestSetupEnv(t, 5*time.Second)

	const opens = 2 * limit
	errs := make(chan error, opens)
	for i := 0; i < opens; i++ {
		go func() {
			f, err := os.Open(env.path)
			if err == nil {
				f.Close()
			}
			errs <- err
		}()
	}
	for i := 0; i < opens; i++ {
		select {
		case err := <-errs:
			require.NoError(t, err, "an open was denied")
		case <-time.After(20 * time.Second):
			t.Fatalf("only %d of %d opens returned", i, opens)
		}
	}
}
