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

// Fanotify permission events are answered from a separate process, the
// gatekeeper (package gatekeeper).
//
// Permission events have no kernel-side timeout: a runc exec (or pid-file
// access) blocks in fanotify_get_response until the reader answers. When the
// reader is a large process that is alive but cannot make progress (throttled
// in memcg reclaim, CPU-starved, a handler stuck on a slow dependency, or
// stopped), every container start, stop and exec on the host blocks, kubelet
// cannot restart the process through the same runtime, and the node freezes
// while still reporting Ready.
//
// An in-process watchdog does not help: under memcg throttling the threads
// holding the Go scheduler's Ps are themselves throttled, so no goroutine runs
// (observed with GOMAXPROCS=2 from a 200m CPU limit). The answer therefore
// has to come from another process.
//
// The gatekeeper is the only reader of both fanotify groups. For each event it
// dequeues the matching eBPF record (runtime group), then forwards the event
// to this process over a SOCK_SEQPACKET socket, passing the event fd with
// SCM_RIGHTS. We process it exactly as before and reply "done"; the
// gatekeeper then answers FAN_ALLOW. If we do not reply within the bound, or
// the socket is full, the gatekeeper allows on its own. It never waits on us
// and allocates nothing per event, so it keeps answering while we are stuck.
//
// The gatekeeper runs the dedicated small binary (cmd/container-hook-gatekeeper)
// when it is installed, else an embedded copy (SetGatekeeperBinary), else
// this binary re-executed: init() below diverts
// it into gatekeeper.Run before main, so embedders work unchanged (at the
// cost of the embedder's package initialization in that process).
//
// Failing open loses detection for the affected containers; it never denies.
// That is the intended trade: a missed container is recoverable, a frozen
// node is not.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/s3rj1k/go-fanotify/fanotify"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-hook/gatekeeper"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-hook/gatekeeper/embedded"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

const (
	// gatekeeperDisableEnv makes this process read and answer the fanotify
	// groups itself, without a deadline (the behavior before the
	// gatekeeper). Escape hatch only.
	gatekeeperDisableEnv = "IG_CONTAINER_HOOK_GATEKEEPER_DISABLE"
	// gatekeeperBinEnv overrides the path of the dedicated gatekeeper binary.
	gatekeeperBinEnv = "IG_CONTAINER_HOOK_GATEKEEPER_BIN"
	// defaultGatekeeperBin is where images ship the dedicated binary.
	defaultGatekeeperBin = "/usr/bin/ig-container-hook-gatekeeper"
	// gatekeeperCgroupEnv overrides the cgroup v2 directory the gatekeeper
	// runs in; "none" keeps it in our cgroup. Default: defaultGatekeeperCgroup
	// under the host's cgroup v2 root.
	gatekeeperCgroupEnv     = "IG_CONTAINER_HOOK_GATEKEEPER_CGROUP_DIR"
	defaultGatekeeperCgroup = "ig-container-hook-gatekeeper"

	defaultPermResponseBound = time.Second
	minPermResponseBound     = 100 * time.Millisecond
	maxPermResponseBound     = 60 * time.Second
	// The bound has to leave room for the AddContainer callback budget, which
	// is deliberately allowed to hold the pid-file event (create→start).
	permBoundCallbackMargin = 500 * time.Millisecond
)

var recordSize = int(unsafe.Sizeof(execruntimeRecord{}))

var configuredPermResponseBound atomic.Int64

// SetPermissionResponseBound sets how long a container runtime exec may wait
// for the container hook before the gatekeeper allows it on its own. It must be
// called before starting container collection. The pid-file event, which
// deliberately holds create→start for the AddContainer callback, gets at least
// that callback budget plus a margin; see PidFileResponseBound.
func SetPermissionResponseBound(bound time.Duration) error {
	if bound < minPermResponseBound || bound > maxPermResponseBound {
		return fmt.Errorf("permission response bound must be in [%s, %s]: %s",
			minPermResponseBound, maxPermResponseBound, bound)
	}
	configuredPermResponseBound.Store(int64(bound))
	return nil
}

// PermissionResponseBound returns the bound for runtime-binary events (see
// SetPermissionResponseBound).
func PermissionResponseBound() time.Duration {
	if b := configuredPermResponseBound.Load(); b != 0 {
		return time.Duration(b)
	}
	return defaultPermResponseBound
}

// PidFileResponseBound returns the bound for pid-file events: the
// runtime-binary bound, but never below the AddContainer callback budget plus
// a margin, so the callback guardrail keeps its meaning.
func PidFileResponseBound() time.Duration {
	bound := PermissionResponseBound()
	if floor := AddContainerCallbackHardBound() + permBoundCallbackMargin; bound < floor {
		bound = floor
	}
	return bound
}

func init() {
	if os.Getenv(gatekeeper.Env) == "1" {
		os.Exit(gatekeeper.Run())
	}
}

// gkEvent is an event the gatekeeper forwarded. data.Fd is our own copy of
// the event fd (or -1).
type gkEvent struct {
	seq       uint32
	recvAt    int64 // gkNow() when received
	data      *fanotify.EventMetadata
	record    execruntimeRecord
	recordErr error
}

var errNoRecord = errors.New("no eBPF record for this event")

const (
	// gkChanDepth is how many forwarded events per group may wait for the
	// watcher. Past it, receive drops the event (the gatekeeper allows it at
	// its deadline): receive must never block, or it would stop noticing
	// that the gatekeeper is gone.
	gkChanDepth = 1024
	// gkReadyTimeout bounds the gatekeeper's startup (its cgroup move, or an
	// embedder's package initialization when re-executing ourselves).
	gkReadyTimeout = 30 * time.Second
	// gkExitTimeout bounds each wait for the gatekeeper to exit on close.
	gkExitTimeout = 5 * time.Second
)

// The gatekeeper is pinged every gkPingInterval. After gkPingMisses pings in a
// row without an answer it counts as hung (see watchAnswers): about 10s. Vars
// so tests can shorten them.
var (
	gkPingInterval = 2 * time.Second
	gkPingMisses   = 5
	// gkBeforeLastLook runs in watchAnswers right before its look before the
	// kill. A no-op; tests set it to act at that exact point.
	gkBeforeLastLook = func() {}
)

type gatekeeperProc struct {
	cmd *exec.Cmd
	// sock never changes. It is closed only once receive has returned (or
	// never ran), so no goroutine uses a closed, possibly reused, fd number.
	sock       int
	sockClosed bool // guarded by sendMu
	receiving  atomic.Bool
	recvDone   chan struct{}
	// cgroupDir is the gatekeeper's own cgroup, set by waitReady and removed
	// once the process exited.
	cgroupDir atomic.Pointer[string]
	// cgroupNotNeeded: the gatekeeper stayed because our cgroup has no
	// memory limit. Set by waitReady, before startGatekeeper returns.
	cgroupNotNeeded bool

	runtimeCh chan *gkEvent
	pidCh     chan *gkEvent
	// bounds are the deadlines the gatekeeper was started with, per group.
	bounds [2]time.Duration
	// Counters for Status (see health.go).
	received  atomic.Uint64
	dropped   atomic.Uint64
	missingFd atomic.Uint64
	late      atomic.Uint64
	// pong is the token of the last ping the gatekeeper answered.
	pong atomic.Uint32

	sendMu    sync.Mutex
	closeOnce sync.Once
	exited    chan struct{}
}

// gatekeeperCgroup returns the cgroup v2 base directory for gatekeepers, or "",
// and whether the move is forced (see gatekeeper.joinCgroup). It is forced when
// the directory is set explicitly, and when we run containerized (HostRoot is
// not /): a container's cgroup can be frozen, CPU-limited or memory-limited by
// its runtime at any time. From a host shell the gatekeeper only moves when our
// cgroup is constrained, so a plain `ig run` creates nothing.
func gatekeeperCgroup() (string, bool) {
	switch v := os.Getenv(gatekeeperCgroupEnv); v {
	case "none":
		return "", false
	case "":
		return filepath.Join(host.HostRoot, "sys/fs/cgroup", defaultGatekeeperCgroup),
			filepath.Clean(host.HostRoot) != "/"
	default:
		return v, true
	}
}

// embeddedGatekeeper is the gatekeeper binary built into this one (see
// package embedded, and SetGatekeeperBinary), or nil.
var embeddedGatekeeper = embedded.Binary

// SetGatekeeperBinary sets the gatekeeper executable to run from a memfd, in
// place of one embedded with -tags gatekeeper_embed. It is for embedders that
// use this package as a module, where go:embed cannot reach a file in the
// read-only module cache: they build cmd/container-hook-gatekeeper from the
// same module version (`go build
// github.com/inspektor-gadget/inspektor-gadget/cmd/container-hook-gatekeeper`
// resolves through their go.mod) and embed it themselves. It must be called
// before the container collection starts. An empty binary is ignored.
func SetGatekeeperBinary(b []byte) {
	if len(b) > 0 {
		embeddedGatekeeper = b
	}
}

// expectedProtocolVersion is the protocol a gatekeeper must speak; a variable
// so tests can provoke a mismatch.
var expectedProtocolVersion uint32 = gatekeeper.ProtocolVersion

// gatekeeperCandidate is one way to run the gatekeeper. Candidates are tried in
// order until one starts and becomes ready.
type gatekeeperCandidate struct {
	name string // for logs
	path string
	// exe, if set, returns the executable as an open file, passed to the
	// child at gatekeeper.FdExe and run from there; path is then unused.
	exe    func() (*os.File, error)
	reexec bool
}

// gatekeeperCandidates returns, in order of preference: the binary named by
// IG_CONTAINER_HOOK_GATEKEEPER_BIN (only that one, if set); the installed one;
// the embedded one, which always speaks our protocol (an installed one that
// does not is refused, and the next candidate tried); and re-executing this
// binary.
func gatekeeperCandidates() []gatekeeperCandidate {
	if p := os.Getenv(gatekeeperBinEnv); p != "" {
		return []gatekeeperCandidate{{name: p, path: p, reexec: p == "/proc/self/exe"}}
	}
	var c []gatekeeperCandidate
	// The installed binary first: executing from a memfd is a common
	// fileless-execution signal that runtime security tools (Falco, EDR, our
	// own rules) may alert on.
	if st, err := os.Stat(defaultGatekeeperBin); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
		c = append(c, gatekeeperCandidate{name: defaultGatekeeperBin, path: defaultGatekeeperBin})
	}
	if len(embeddedGatekeeper) > 0 {
		c = append(c, gatekeeperCandidate{name: "embedded", exe: memfdExecutable})
	}
	return append(c, gatekeeperCandidate{name: "/proc/self/exe", path: "/proc/self/exe", reexec: true})
}

// mfdExec is MFD_EXEC (Linux 6.3): explicitly executable, needed when the
// vm.memfd_noexec sysctl makes memfds non-executable by default.
const mfdExec = 0x10

// memfdExecutable writes the embedded gatekeeper to a sealed memfd. The
// caller passes it to the child at gatekeeper.FdExe and execs
// /proc/self/fd/<FdExe>: execve resolves that path in the child after
// exec.Cmd placed its ExtraFiles, so no fd shuffle there can move another fd
// onto it (a fixed high fd number in the parent could be).
func memfdExecutable() (*os.File, error) {
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	fd, err := unix.MemfdCreate("ig-container-hook-gatekeeper", flags|mfdExec)
	if errors.Is(err, unix.EINVAL) {
		// Kernel older than 6.3: no MFD_EXEC, memfds are executable.
		fd, err = unix.MemfdCreate("ig-container-hook-gatekeeper", flags)
	}
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w", err)
	}
	f := os.NewFile(uintptr(fd), "ig-container-hook-gatekeeper")
	if _, err := f.Write(embeddedGatekeeper); err != nil {
		f.Close()
		return nil, fmt.Errorf("writing embedded gatekeeper: %w", err)
	}
	_, _ = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS,
		unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE)
	return f, nil
}

// dupCloexec duplicates fd with O_CLOEXEC, so the only copy the gatekeeper
// inherits is the one exec.Cmd places at its ExtraFiles position.
func dupCloexec(fd int, name string) (*os.File, error) {
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("dup %s fd: %w", name, err)
	}
	return os.NewFile(uintptr(dup), name), nil
}

// startGatekeeper starts the gatekeeper for the two fanotify groups and waits
// until it is ready to read them, trying each candidate in turn: one that does
// not start, exits early or speaks another protocol is stopped and the next
// one is tried. recordsFd may be -1; otherwise recordsValueSize is the map's
// value size, which must match the record type.
func startGatekeeper(runtimeFd, pidFd, recordsFd int, recordsValueSize int, runtimeBound, pidFileBound time.Duration) (*gatekeeperProc, error) {
	if recordsFd >= 0 && recordsValueSize != recordSize {
		// The gatekeeper reads value_size bytes into a recordSize buffer.
		return nil, fmt.Errorf("ig_fa_records value size %d differs from the record type (%d)", recordsValueSize, recordSize)
	}

	// Fds shared by all attempts. Order must match gatekeeper.Fd*; the
	// socket goes at index 2 per attempt.
	var shared []*os.File
	defer func() {
		for _, f := range shared {
			f.Close()
		}
	}()
	for _, src := range []struct {
		fd   int
		name string
	}{{runtimeFd, "fanotify-runtime"}, {pidFd, "fanotify-pidfile"}} {
		f, err := dupCloexec(src.fd, src.name)
		if err != nil {
			return nil, err
		}
		shared = append(shared, f)
	}
	var records *os.File
	size := 0
	if recordsFd >= 0 {
		f, err := dupCloexec(recordsFd, "ig_fa_records")
		if err != nil {
			return nil, err
		}
		shared = append(shared, f)
		records = f
		size = recordSize
	}

	base, forceCgroup := gatekeeperCgroup()
	env := append(os.Environ(),
		gatekeeper.Env+"=1",
		gatekeeper.BoundRuntimeEnv+"="+strconv.FormatInt(int64(runtimeBound), 10),
		gatekeeper.BoundPidFileEnv+"="+strconv.FormatInt(int64(pidFileBound), 10),
		gatekeeper.RecordSizeEnv+"="+strconv.Itoa(size),
		gatekeeper.CgroupEnv+"="+base)
	if forceCgroup {
		env = append(env, gatekeeper.CgroupForceEnv+"=1")
	}

	var errs []error
	for _, cand := range gatekeeperCandidates() {
		g, err := launchGatekeeper(cand, shared[0], shared[1], records, env)
		if err == nil {
			g.bounds[gatekeeper.GroupRuntime] = runtimeBound
			g.bounds[gatekeeper.GroupPidFile] = pidFileBound
			return g, nil
		}
		log.Warnf("container-hook: gatekeeper %s: %s", cand.name, err)
		errs = append(errs, fmt.Errorf("%s: %w", cand.name, err))
	}
	return nil, fmt.Errorf("no gatekeeper became ready: %w", errors.Join(errs...))
}

// launchGatekeeper starts one candidate and waits for its ready message.
func launchGatekeeper(cand gatekeeperCandidate, runtimeF, pidF, records *os.File, env []string) (*gatekeeperProc, error) {
	path := cand.path
	var exe *os.File
	if cand.exe != nil {
		var err error
		if exe, err = cand.exe(); err != nil {
			return nil, err
		}
		// Ours is not needed once the child has its copy.
		defer exe.Close()
		path = "/proc/self/fd/" + strconv.Itoa(gatekeeper.FdExe)
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socketpair: %w", err)
	}
	parentSock := fds[0]
	child := os.NewFile(uintptr(fds[1]), "gatekeeper-sock")
	defer child.Close()
	// The gatekeeper logs to a pipe of its own, which it writes without
	// blocking; sharing our stderr could block it on a full log pipe.
	logR, logW, err := os.Pipe()
	if err != nil {
		unix.Close(parentSock)
		return nil, fmt.Errorf("log pipe: %w", err)
	}
	defer logW.Close()

	// Index i is fd 3+i in the child (see gatekeeper.Fd*); a nil records
	// entry leaves FdRecords closed.
	files := []*os.File{runtimeF, pidF, child, records}
	if exe != nil {
		files = append(files, exe)
	}
	if cand.reexec {
		log.Warnf("container-hook: no dedicated gatekeeper binary (install cmd/container-hook-gatekeeper as %s, build with -tags %s, or pass it to SetGatekeeperBinary); re-executing this binary, which runs its package initialization in the gatekeeper and charges that memory to this process's cgroup", defaultGatekeeperBin, embedded.BuildTag)
	}
	cmd := exec.Command(path)
	cmd.Args[0] = "ig-container-hook-gatekeeper"
	cmd.Env = env
	cmd.ExtraFiles = files
	cmd.Stdout = logW
	cmd.Stderr = logW
	// Own session: terminal job control (Ctrl-Z, Ctrl-C) on an ig run must
	// not stop the process that answers for it. No Pdeathsig: it follows the
	// thread that forked, not this process (golang/go#27505); the gatekeeper
	// exits when the socket closes, which is what happens when we die.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		unix.Close(parentSock)
		logR.Close()
		return nil, err
	}
	// Only the gatekeeper keeps the child ends: if it exits early, waitReady
	// sees EOF instead of waiting for the timeout.
	child.Close()
	logW.Close()
	go relayGatekeeperLog(logR)

	g := &gatekeeperProc{
		cmd:       cmd,
		sock:      parentSock,
		runtimeCh: make(chan *gkEvent, gkChanDepth),
		pidCh:     make(chan *gkEvent, gkChanDepth),
		exited:    make(chan struct{}),
		recvDone:  make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		if dir := g.cgroupDir.Load(); dir != nil {
			_ = unix.Rmdir(*dir)
		}
		close(g.exited)
	}()

	if err := g.waitReady(); err != nil {
		g.kill()
		return nil, err
	}
	return g, nil
}

// waitReady reads the gatekeeper's ready message: protocol version and where
// it runs. Until it arrives nobody reads the fanotify groups, so no mark may
// be added before.
func (g *gatekeeperProc) waitReady() error {
	defer func() {
		zero := unix.Timeval{}
		_ = unix.SetsockoptTimeval(g.sock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &zero)
	}()
	// One deadline for the whole wait: an EINTR must not restart it.
	deadline := time.Now().Add(gkReadyTimeout)
	buf := make([]byte, gatekeeper.HeaderLen+gatekeeper.ReadyInfoMax)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("not ready within %s", gkReadyTimeout)
		}
		tv := unix.NsecToTimeval(int64(remaining))
		if tv.Sec == 0 && tv.Usec == 0 {
			tv.Usec = 1 // zero would mean no timeout
		}
		if err := unix.SetsockoptTimeval(g.sock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return fmt.Errorf("setting the ready timeout: %w", err)
		}
		n, _, _, _, err := unix.Recvmsg(g.sock, buf, nil, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("waiting for the gatekeeper to be ready: %w", err)
		}
		if n == 0 {
			return errors.New("exited before it was ready")
		}
		if n < gatekeeper.HeaderLen || buf[4] != gatekeeper.GroupReady {
			return errors.New("did not start with a ready message")
		}
		info := string(buf[gatekeeper.HeaderLen:n])
		moved := buf[5]&gatekeeper.FlagCgroupMoved != 0
		if moved {
			// Recorded first, so a refused gatekeeper's cgroup is removed
			// too once it exited.
			g.cgroupDir.Store(&info)
		}
		if v := binary.NativeEndian.Uint32(buf[0:]); v != expectedProtocolVersion {
			return fmt.Errorf("speaks protocol %d, want %d", v, expectedProtocolVersion)
		}
		switch {
		case moved:
			log.Infof("container-hook: gatekeeper runs in cgroup %s", info)
		case buf[5]&gatekeeper.FlagCgroupNotNeeded != 0:
			g.cgroupNotNeeded = true
			log.Debugf("container-hook: gatekeeper stays in this process's cgroup: %s", info)
		case info != "":
			log.Warnf("container-hook: gatekeeper could not leave this process's cgroup, so memory or CPU pressure here can still stall it: %s", info)
		}
		return nil
	}
}

func relayGatekeeperLog(r *os.File) {
	defer r.Close()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		log.Info(sc.Text())
	}
}

// watchExit calls onLost if the gatekeeper exits before close. This, not the
// socket, is how its loss is noticed: a socket EOF only arrives after every
// message still queued, which can take as long as the stall we are bounding.
func (g *gatekeeperProc) watchExit(stop <-chan bool, onLost func(error)) {
	select {
	case <-g.exited:
		onLost(fmt.Errorf("gatekeeper exited: %s", g.cmd.ProcessState))
	case <-stop:
	}
}

// watchAnswers pings the gatekeeper until stop or its exit. A gatekeeper that
// hangs without exiting (stopped, or stuck in the kernel) keeps its copies of
// the fanotify groups, so runc waits on it while watchExit sees nothing. After
// gkPingMisses rounds in a row without any answer, the gatekeeper is killed,
// which closes its copies, and onHung runs (it closes ours): the kernel then
// allows everything pending. The kill comes first, since onHung may block (it
// logs).
//
// Any answer since the last round counts, not only one to the latest ping: a
// gatekeeper that answers every ping a little after the next one was sent is
// slow, not hung.
//
// Before the kill it looks once more, half an interval later: receive may have
// taken a pong from the socket without having published it yet.
//
// A ping is not counted as missed while a message from the gatekeeper waits
// in our socket: then receive is behind (we are slow, e.g. CPU-throttled), not
// the gatekeeper, and the pong may be queued behind events. A stall of this
// process does not count either: the ticker drops the ticks it missed, so it
// takes gkPingMisses rounds of this process running to declare a hang.
func (g *gatekeeperProc) watchAnswers(stop <-chan bool, onHung func(error)) {
	t := time.NewTicker(gkPingInterval)
	defer t.Stop()
	var token, seen uint32
	misses := 0
	for {
		select {
		case <-stop:
			return
		case <-g.exited:
			return
		case <-t.C:
		}
		// The socket first, then the token: a pong that left the socket
		// before the check has been, or is being, published.
		pending := g.pending()
		pong := g.pong.Load()
		switch {
		case token == 0 || pong != seen:
			seen = pong
			misses = 0
		case pending:
		default:
			misses++
		}
		if misses >= gkPingMisses {
			// A pong receive took from the socket but has not published
			// yet looks like silence: look once more after a moment.
			select {
			case <-stop:
				return
			case <-g.exited:
				return
			case <-time.After(gkPingInterval / 2):
			}
			gkBeforeLastLook()
			if g.pending() || g.pong.Load() != seen {
				seen = g.pong.Load()
				misses = 0
			} else {
				_ = g.cmd.Process.Kill()
				onHung(fmt.Errorf("gatekeeper did not answer %d pings in a row, %s apart; killed it", misses, gkPingInterval))
				return
			}
		}
		if token++; token == 0 {
			token = 1
		}
		g.ping(token)
	}
}

// ping sends a ping with token. Like done, it never blocks: a ping the
// gatekeeper's full socket cannot take is a missed one.
func (g *gatekeeperProc) ping(token uint32) {
	var b [gatekeeper.PingLen]byte
	binary.NativeEndian.PutUint32(b[gatekeeper.DoneLen:], token)
	g.sendMu.Lock()
	defer g.sendMu.Unlock()
	if !g.sockClosed {
		_ = unix.Sendmsg(g.sock, b[:], nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	}
}

// pending reports whether a message from the gatekeeper waits in our socket.
func (g *gatekeeperProc) pending() bool {
	g.sendMu.Lock()
	defer g.sendMu.Unlock()
	if g.sockClosed {
		return false
	}
	n, err := unix.IoctlGetInt(g.sock, unix.SIOCINQ)
	return err == nil && n > 0
}

// receive forwards gatekeeper events to the per-group channels until the
// socket is closed. It never blocks on the channels: a full one means the
// watcher is far behind, so the event is dropped and the gatekeeper allows it
// at its deadline.
func (g *gatekeeperProc) receive() {
	defer close(g.recvDone)
	defer close(g.runtimeCh)
	defer close(g.pidCh)
	// However receive ends, make the gatekeeper allow everything and exit:
	// with nobody listening, it would hold every event for the full bound.
	defer g.shutdown()

	buf := make([]byte, gatekeeper.HeaderLen+recordSize)
	oob := make([]byte, unix.CmsgSpace(4*4))
	for {
		n, oobn, recvflags, _, err := unix.Recvmsg(g.sock, buf, oob, unix.MSG_CMSG_CLOEXEC)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return
		}
		fd := int32(-1)
		if oobn > 0 {
			if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
				for i := range msgs {
					fds, err := unix.ParseUnixRights(&msgs[i])
					if err != nil {
						continue
					}
					for _, f := range fds {
						if fd < 0 {
							fd = int32(f)
						} else {
							unix.Close(f)
						}
					}
				}
			}
		}
		if n >= gatekeeper.HeaderLen && buf[4] == gatekeeper.GroupPong && fd < 0 {
			g.pong.Store(binary.NativeEndian.Uint32(buf[0:]))
			continue
		}
		if n < gatekeeper.HeaderLen || buf[5]&gatekeeper.FlagHasFd == 0 && fd >= 0 {
			// Malformed: never leak a received fd.
			if fd >= 0 {
				unix.Close(int(fd))
			}
			continue
		}
		g.received.Add(1)
		recordGatekeeperEvent("received")
		seq := binary.NativeEndian.Uint32(buf[0:])
		if buf[5]&gatekeeper.FlagHasFd != 0 && fd < 0 {
			// The fd was sent but did not reach us (MSG_CTRUNC: e.g. we
			// are at RLIMIT_NOFILE). Without it the event cannot be
			// processed; release it now rather than hand Fd=-1 to the
			// watchers or make runc wait for the deadline.
			g.done(seq)
			g.dropped.Add(1)
			recordGatekeeperEvent("dropped")
			if g.missingFd.Add(1)%100 == 1 {
				// Off this goroutine: a blocked log writer must not stop
				// receive, which Close waits for. Rate-limited above.
				go log.Warnf("container-hook: forwarded event arrived without its fd (truncated=%t); releasing it unprocessed (missing=%d)",
					recvflags&unix.MSG_CTRUNC != 0, g.missingFd.Load())
			}
			recordGatekeeperEvent("missing_fd")
			continue
		}
		group := buf[4]
		flags := buf[5]
		ev := &gkEvent{seq: seq, recvAt: gkNow()}
		ev.data = &fanotify.EventMetadata{FanotifyEventMetadata: unix.FanotifyEventMetadata{
			Event_len:    uint32(fanotifyEventMetadataSize),
			Vers:         unix.FANOTIFY_METADATA_VERSION,
			Metadata_len: uint16(fanotifyEventMetadataSize),
			Mask:         binary.NativeEndian.Uint64(buf[8:]),
			Fd:           fd,
			Pid:          int32(binary.NativeEndian.Uint32(buf[16:])),
		}}
		if flags&gatekeeper.FlagHasRecord != 0 {
			if flags&gatekeeper.FlagRecordOK != 0 && n >= gatekeeper.HeaderLen+recordSize {
				ev.record = *(*execruntimeRecord)(unsafe.Pointer(&buf[gatekeeper.HeaderLen]))
			} else {
				ev.recordErr = errNoRecord
			}
		}
		ch := g.pidCh
		if group == gatekeeper.GroupRuntime {
			ch = g.runtimeCh
		}
		select {
		case ch <- ev:
		default:
			// Release it now: nobody will process it, so runc need not
			// wait for the deadline.
			g.done(seq)
			closeEventFd(ev.data)
			recordGatekeeperEvent("dropped")
			if g.dropped.Add(1)%100 == 1 {
				// Off this goroutine: a blocked log writer must not stop
				// receive, which Close waits for. Rate-limited above.
				go log.Warnf("container-hook: watcher %d events behind; releasing forwarded events unprocessed (dropped=%d)", gkChanDepth, g.dropped.Load())
			}
		}
	}
}

// startReceive runs receive in a goroutine, tracked by wg if not nil. The
// socket is not closed until it returned.
func (g *gatekeeperProc) startReceive(wg *sync.WaitGroup) {
	g.receiving.Store(true)
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		g.receive()
	}()
}

// drain closes the fds of events left in the channels after the watchers
// stopped. The channels must be closed (receive returned).
func (g *gatekeeperProc) drain() {
	for _, ch := range []chan *gkEvent{g.runtimeCh, g.pidCh} {
		for ev := range ch {
			closeEventFd(ev.data)
		}
	}
}

// done tells the gatekeeper we finished with an event, so it can be allowed
// now. A late or failed reply is harmless: the gatekeeper allows the event on
// its own at the deadline. It never blocks (receive calls it), so a full
// socket drops the reply.
func (g *gatekeeperProc) done(seq uint32) {
	var b [gatekeeper.DoneLen]byte
	binary.NativeEndian.PutUint32(b[:], seq)
	g.sendMu.Lock()
	defer g.sendMu.Unlock()
	if !g.sockClosed {
		// MSG_NOSIGNAL: no SIGPIPE once the gatekeeper is gone.
		_ = unix.Sendmsg(g.sock, b[:], nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	}
}

// shutdown shuts the socket down unless it is already closed (its number may
// have been reused). The gatekeeper then allows everything and exits, and
// receive returns.
func (g *gatekeeperProc) shutdown() {
	g.sendMu.Lock()
	defer g.sendMu.Unlock()
	if !g.sockClosed {
		_ = unix.Shutdown(g.sock, unix.SHUT_RDWR)
	}
}

// close makes the gatekeeper allow everything pending and exit, and makes
// receive return. Idempotent.
func (g *gatekeeperProc) close() {
	g.closeOnce.Do(func() {
		g.shutdown()
		g.waitExit()
		g.closeSock()
	})
}

// kill stops a gatekeeper that never became ready.
func (g *gatekeeperProc) kill() {
	g.closeOnce.Do(func() {
		_ = g.cmd.Process.Kill()
		g.waitExit()
		g.closeSock()
	})
}

// closeSock closes the socket once receive no longer uses it. The socket must
// already be shut down, which makes a running receive return at once.
func (g *gatekeeperProc) closeSock() {
	if g.receiving.Load() {
		<-g.recvDone
	}
	g.sendMu.Lock()
	defer g.sendMu.Unlock()
	if !g.sockClosed {
		unix.Close(g.sock)
		g.sockClosed = true
	}
}

// waitExit waits for the gatekeeper to exit, killing it if it does not, and
// gives up eventually: a process stuck in the kernel must not hang Close.
func (g *gatekeeperProc) waitExit() {
	select {
	case <-g.exited:
		return
	case <-time.After(gkExitTimeout):
	}
	_ = g.cmd.Process.Kill()
	select {
	case <-g.exited:
	case <-time.After(gkExitTimeout):
		log.Errorf("container-hook: %s did not exit after SIGKILL", g)
	}
}

func gatekeeperDisabled() bool {
	v := os.Getenv(gatekeeperDisableEnv)
	return v == "1" || v == "true"
}

func (g *gatekeeperProc) String() string {
	if g == nil || g.cmd == nil || g.cmd.Process == nil {
		return "gatekeeper(none)"
	}
	return fmt.Sprintf("gatekeeper(pid %d, %s)", g.cmd.Process.Pid, g.cmd.Path)
}
