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

// Package gatekeeper is the process that reads the container hook's fanotify
// groups and answers their permission events with a deadline, so a stalled
// container hook cannot freeze container lifecycle on the host. See
// docs/devel/container-hook-gatekeeper.md for the design; this package holds
// only the process side and the wire protocol, and imports nothing heavy, so
// the dedicated binary (cmd/container-hook-gatekeeper) stays small.
package gatekeeper

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// ProtocolVersion is sent in the ready message. The parent refuses a
	// gatekeeper speaking another version (a separately shipped binary out
	// of step with the library). 2 added the ping (see PingLen).
	ProtocolVersion = 2

	// Env marks a process started as the gatekeeper.
	Env = "IG_CONTAINER_HOOK_GATEKEEPER"
	// BoundRuntimeEnv and BoundPidFileEnv are the response bounds, in
	// nanoseconds, for the runtime-binary and pid-file groups.
	BoundRuntimeEnv = "IG_CONTAINER_HOOK_GATEKEEPER_BOUND_RUNTIME_NS"
	BoundPidFileEnv = "IG_CONTAINER_HOOK_GATEKEEPER_BOUND_PIDFILE_NS"
	// RecordSizeEnv is the value size of ig_fa_records; 0 when there is no
	// record queue.
	RecordSizeEnv = "IG_CONTAINER_HOOK_GATEKEEPER_RECORD_SIZE"
	// CgroupEnv is the cgroup v2 directory under which the gatekeeper creates
	// its own child and moves itself into it, if the inherited cgroup has a
	// memory limit (see joinCgroup). Empty: stay in the inherited cgroup.
	CgroupEnv = "IG_CONTAINER_HOOK_GATEKEEPER_CGROUP"
	// CgroupForceEnv set to "1" moves the gatekeeper even when the inherited
	// cgroup has no memory limit.
	CgroupForceEnv = "IG_CONTAINER_HOOK_GATEKEEPER_CGROUP_FORCE"

	// File descriptors in the gatekeeper (exec.Cmd ExtraFiles start at 3).
	// Stdout and stderr (1, 2) are a pipe of their own, drained by the
	// parent.
	FdRuntime = 3
	FdPidFile = 4
	FdSock    = 5
	FdRecords = 6 // optional
	// FdExe is the embedded gatekeeper's memfd, which the parent execs as
	// /proc/self/fd/7 in the child, after exec.Cmd placed its fds. It stays
	// open (the exe mapping holds the memfd anyway); unused otherwise.
	FdExe = 7

	// ReadyInfoMax bounds the ready message's text (the gatekeeper's
	// cgroup path, or why it stayed): PATH_MAX.
	ReadyInfoMax = 4096

	GroupRuntime uint8 = 0
	GroupPidFile uint8 = 1
	// GroupReady marks the ready message, the first one the gatekeeper
	// sends: seq carries ProtocolVersion, flags FlagCgroupMoved or
	// FlagCgroupNotNeeded, and the payload the cgroup directory or why it was
	// not used.
	GroupReady uint8 = 0xff
	// GroupPong marks the answer to a ping: seq carries the ping's token.
	GroupPong uint8 = 0xfe

	FlagHasFd           uint8 = 1 << 0
	FlagRecordOK        uint8 = 1 << 1
	FlagHasRecord       uint8 = 1 << 2
	FlagCgroupMoved     uint8 = 1 << 3
	FlagCgroupNotNeeded uint8 = 1 << 4

	// HeaderLen is the header of a gatekeeper→parent message, followed by
	// the eBPF record for runtime events (native byte order):
	//   0  u32 seq
	//   4  u8  group
	//   5  u8  flags
	//   6  u16 reserved
	//   8  u64 mask
	//   16 i32 pid
	//   20 u32 reserved
	HeaderLen = 24
	// DoneLen is a parent→gatekeeper message: u32 seq of a processed event.
	// Event seqs are never 0.
	DoneLen = 4
	// PingLen is a ping from the parent: u32 0, then a u32 token. The
	// gatekeeper answers it with a GroupPong message carrying the token, from
	// the loop that answers the events, so a pong shows that loop runs.
	PingLen = 8

	// Slots is how many pending permission events are tracked. A slot reused
	// before its event was answered is allowed first (fail-open). Each one
	// holds an fd, see raiseNofile.
	Slots = 4096
	// Socket send buffer, see Run.
	sndBuf = 8 << 20

	defaultBound = time.Second

	// StalledAfter is how many events of one group in a row must reach their
	// deadline before the gatekeeper treats the parent's watcher of that
	// group as stalled: it then allows that group's events as soon as it has
	// forwarded them, instead of making each one wait the full bound (a
	// runc exec probe with the default 1s timeout would fail for the whole
	// stall). The first reply from that watcher, for any event, ends it.
	StalledAfter = 3
)

// Limits of each gatekeeper's cgroup. The gatekeeper needs ~2 MiB and a
// handful of threads; the limits only bound a misbehaving one and are
// generous on purpose. A permission event whose fd the kernel cannot create
// for the reader (memcg charge or fd limit) is answered FAN_DENY by the
// kernel, so the reader must never run near these.
var cgroupLimits = []struct{ file, value string }{
	{"memory.max", strconv.Itoa(256 << 20)},
	{"pids.max", "512"},
	{"cpu.max", "100000 100000"},
}

var metadataSize = int(unsafe.Sizeof(unix.FanotifyEventMetadata{}))

// IsPermMask reports whether a fanotify event mask is a permission event.
func IsPermMask(mask uint64) bool {
	return mask&(unix.FAN_OPEN_PERM|unix.FAN_ACCESS_PERM|unix.FAN_OPEN_EXEC_PERM) != 0
}

// bpfMapElemAttr is the BPF_MAP_*_ELEM variant of union bpf_attr.
type bpfMapElemAttr struct {
	mapFd uint32
	_     uint32
	key   unsafe.Pointer
	value unsafe.Pointer
	flags uint64
}

const bpfMapLookupAndDeleteElem = 21

type pendingEvent struct {
	active   bool
	group    uint8
	seq      uint32
	fd       int32
	deadline int64
}

type state struct {
	bounds     [2]int64 // per group, ns
	recordSize int
	sock       int
	records    int // -1 when there is no record queue

	seq     uint32
	pending [Slots]pendingEvent
	nActive int
	// capacity is how many events may be pending at once (see raiseNofile).
	capacity int
	// misses counts, per group, the events in a row that reached their
	// deadline; a reply resets it. At StalledAfter the group is stalled.
	misses [2]int

	// Preallocated I/O buffers: nothing is allocated per event.
	meta    [24]byte
	msg     []byte
	oob     []byte
	done    [DoneLen * 64]byte
	resp    [8]byte
	pong    [HeaderLen]byte
	bpfAttr bpfMapElemAttr
	pollFds [3]unix.PollFd

	// Counters, reported periodically.
	forwarded, answered, expired, dropped, evicted, passed uint64
	lastReport                                             int64
	reported                                               [5]uint64
}

func (s *state) stalled(group uint8) bool { return s.misses[group&1] >= StalledAfter }

var monoBase = time.Now()

func now() int64 { return int64(time.Since(monoBase)) }

// logf writes one line to stderr, a pipe the parent drains. Stderr is
// non-blocking (see Run): when the pipe is full the line is dropped, because
// a gatekeeper blocked on logging answers nothing.
func logf(format string, args ...any) {
	_, _ = unix.Write(2, []byte("container-hook gatekeeper: "+fmt.Sprintf(format, args...)+"\n"))
}

// closeInheritedFanotifyGroups closes fanotify group fds other than ours that
// leaked in from the parent (fds without O_CLOEXEC). Holding one would keep
// that group, and its permission marks, alive after the parent closed it to
// fail open, with nobody reading it. Only fanotify groups are touched: the Go
// runtime owns other fds (epoll, eventfd) here.
func closeInheritedFanotifyGroups() {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		// Keep only our own groups (FdRuntime, FdPidFile). The other fds
		// we are given (socket, record map, executable) are not fanotify
		// groups, so an inherited group at one of their numbers, when
		// they are not passed, is closed too.
		if err != nil || fd <= FdPidFile {
			continue
		}
		if target, err := os.Readlink("/proc/self/fd/" + e.Name()); err == nil && target == "anon_inode:[fanotify]" {
			unix.Close(fd)
		}
	}
}

// raiseNofile makes room for Slots pending event fds. If the kernel cannot
// create the fd of a permission event for us, it answers FAN_DENY.
//
// It returns how many events may be pending at once: Slots, or fewer when the
// fd limit cannot make room for them. Past that, the oldest pending event is
// allowed before the next read, so the kernel can always create the next
// event's fd (it answers FAN_DENY when it cannot).
func raiseNofile() int {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		lim.Cur = 1024 // the usual soft default
	} else if lim.Cur < lim.Max {
		want := lim
		want.Cur = lim.Max
		if unix.Setrlimit(unix.RLIMIT_NOFILE, &want) == nil {
			lim = want
		}
	}
	capacity := Capacity(lim.Cur)
	if capacity < Slots {
		logf("RLIMIT_NOFILE is %d, below %d: at most %d events pending at once, the oldest is allowed early past that", lim.Cur, Slots+nofileReserve, capacity)
	}
	return capacity
}

// Capacity is how many events may be pending at once under an fd limit.
func Capacity(nofile uint64) int {
	switch {
	case nofile >= Slots+nofileReserve:
		return Slots
	case nofile > nofileReserve+1:
		return int(nofile) - nofileReserve
	default:
		return 1
	}
}

// nofileReserve is how many fds are kept free of pending events: stdio, the
// inherited fds, the Go runtime's own (epoll, pipes), and the next event's.
const nofileReserve = 64

// CgroupDir is the cgroup a gatekeeper with the given pid would first try to
// create under base. See ownCgroupName for the names it uses.
func CgroupDir(base string, pid int) string {
	return filepath.Join(base, strconv.Itoa(pid))
}

// ownCgroupName reports whether name is one joinCgroup creates: "<pid>" or
// "<pid>-<n>". Only those are ever removed, so an overridden base shared with
// other cgroups is safe.
func ownCgroupName(name string) bool {
	pid, n, found := strings.Cut(name, "-")
	if _, err := strconv.ParseUint(pid, 10, 32); err != nil {
		return false
	}
	if found {
		if _, err := strconv.ParseUint(n, 10, 8); err != nil {
			return false
		}
	}
	return true
}

// errCgroupNotNeeded: the inherited cgroup has no memory or CPU limit.
var errCgroupNotNeeded = errors.New("inherited cgroup has no memory or CPU limit")

// Constrained reports whether the cgroup at path (as in /proc/self/cgroup in
// the host cgroup namespace, relative to the cgroup v2 mount at root) or one of
// its ancestors has a memory.max, memory.high or cpu.max limit. Any of them can
// stall a process inside: memcg reclaim and throttling, or CPU throttling. The
// root cgroup has none of these files.
func Constrained(root, path string) bool {
	for p := filepath.Clean("/" + path); p != "/"; p = filepath.Dir(p) {
		for _, f := range []string{"memory.max", "memory.high", "cpu.max"} {
			b, err := os.ReadFile(filepath.Join(root, p, f))
			if err != nil {
				continue
			}
			// cpu.max is "<quota> <period>"; the others a single value.
			if v, _, _ := strings.Cut(strings.TrimSpace(string(b)), " "); v != "max" {
				return true
			}
		}
	}
	return false
}

// cgroupRoot returns the root of the cgroup v2 mount dir is in: the first
// ancestor without cgroup.type, which every cgroup but the root has.
func cgroupRoot(dir string) (string, error) {
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		if _, err := os.Stat(filepath.Join(p, "cgroup.controllers")); err == nil {
			if _, err := os.Stat(filepath.Join(p, "cgroup.type")); os.IsNotExist(err) {
				return p, nil
			}
		}
		if p == "/" || p == "." {
			return "", fmt.Errorf("%s is not in a cgroup v2 hierarchy", dir)
		}
	}
}

// ownCgroupPath returns this thread's cgroup v2 path from
// /proc/thread-self/cgroup.
func ownCgroupPath() (string, error) {
	b, err := os.ReadFile("/proc/thread-self/cgroup")
	if err != nil {
		return "", fmt.Errorf("reading own cgroup: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			return p, nil
		}
	}
	return "", errors.New("no cgroup v2 entry in /proc/thread-self/cgroup")
}

// joinCgroup moves this process into a child of base of its own, out of the
// parent's cgroup. Unless force is set, it only does so when the parent's
// cgroup is constrained (see Constrained), or when that cannot be confirmed.
//
// Answering an event charges kernel memory (the event's struct file) to the
// reader's memcg, so a gatekeeper left in the parent's memcg is throttled in
// mem_cgroup_handle_over_high exactly when the parent is, and stops answering;
// a CPU quota or a cgroup freeze stalls it the same way. Each gatekeeper gets
// its own child, so instances (a rolling update, several embedders on one
// node) never share limits. The parent usually runs in a private cgroup
// namespace, which forbids migrating outside it, so the move happens from a
// thread that first joins the host cgroup namespace (/proc/1 is the host init
// with hostPID).
func joinCgroup(base string, force bool) (string, error) {
	root, err := cgroupRoot(base)
	if err != nil {
		return "", err
	}
	var dir string
	err = inHostCgroupNS(func() error {
		if !force {
			// In the host cgroup namespace this path is relative to the
			// host's cgroup root, which root is. "/" (or a path that does
			// not exist under root) means we could not get there, e.g.
			// without hostPID: assume constrained and try, so a failure is
			// reported instead of silently staying.
			path, err := ownCgroupPath()
			if err != nil {
				return err
			}
			if _, statErr := os.Stat(filepath.Join(root, path)); path != "/" && statErr == nil && !Constrained(root, path) {
				return errCgroupNotNeeded
			}
		}
		if err := os.Mkdir(base, 0o755); err != nil && !os.IsExist(err) {
			return fmt.Errorf("creating %s: %w", base, err)
		}
		// Children need the controllers delegated to set their limits.
		// One at a time: a single write fails as a whole if any of them is
		// not available. The base holds no processes, so this is allowed.
		for _, c := range []string{"+memory", "+pids", "+cpu"} {
			_ = os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte(c), 0o644)
		}
		for attempt := 0; ; attempt++ {
			d, err := mkdirOwnCgroup(base)
			if err != nil {
				return err
			}
			for _, l := range cgroupLimits {
				if err := os.WriteFile(filepath.Join(d, l.file), []byte(l.value), 0o644); err != nil {
					logf("setting %s: %s", l.file, err)
				}
			}
			// "0" is the writing process; cgroup.procs moves all its
			// threads. ENOENT: another gatekeeper's sweep removed the
			// empty directory in between; make a new one.
			err = os.WriteFile(filepath.Join(d, "cgroup.procs"), []byte("0"), 0o644)
			if err == nil {
				dir = d
				break
			}
			_ = unix.Rmdir(d)
			if !errors.Is(err, unix.ENOENT) || attempt == 2 {
				return fmt.Errorf("moving into %s: %w", d, err)
			}
		}
		// Only now, populated, is our directory safe from other sweeps.
		// Remove our own kind of children left by gatekeepers that are
		// gone; rmdir fails on a cgroup with processes, which is what we
		// want.
		if entries, err := os.ReadDir(base); err == nil {
			for _, e := range entries {
				if e.IsDir() && ownCgroupName(e.Name()) && filepath.Join(base, e.Name()) != dir {
					_ = unix.Rmdir(filepath.Join(base, e.Name()))
				}
			}
		}
		return nil
	})
	return dir, err
}

// mkdirOwnCgroup creates a new child of base named after our pid. Pids can
// repeat across pid namespaces, so a name in use gets a suffix.
func mkdirOwnCgroup(base string) (string, error) {
	name := strconv.Itoa(os.Getpid())
	for i := 0; i < 100; i++ {
		d := filepath.Join(base, name)
		if i > 0 {
			d = fmt.Sprintf("%s-%d", d, i)
		}
		err := os.Mkdir(d, 0o755)
		if err == nil {
			return d, nil
		}
		if !os.IsExist(err) {
			return "", fmt.Errorf("creating %s: %w", d, err)
		}
	}
	return "", fmt.Errorf("no free cgroup name for pid %s under %s", name, base)
}

// inHostCgroupNS runs fn on a locked thread that joined the host cgroup
// namespace, if it can. The thread is discarded afterwards, except when the
// runtime ran the goroutine on the main thread, which it never discards (it
// parks it): then the process keeps the host cgroup namespace, which is
// harmless here, since nothing else in the gatekeeper depends on it. Callers
// must not assume the switch happened; see joinCgroup.
func inHostCgroupNS(fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		// No UnlockOSThread: the runtime discards this thread (or parks
		// the main thread), and its cgroup namespace, when the goroutine
		// exits.
		runtime.LockOSThread()
		self, err1 := os.Readlink("/proc/thread-self/ns/cgroup")
		host, err2 := os.Readlink("/proc/1/ns/cgroup")
		if err1 == nil && err2 == nil && self != host {
			fd, err := unix.Open("/proc/1/ns/cgroup", unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				errc <- fmt.Errorf("opening host cgroup namespace: %w", err)
				return
			}
			err = unix.Setns(fd, unix.CLONE_NEWCGROUP)
			unix.Close(fd)
			if err != nil {
				errc <- fmt.Errorf("joining host cgroup namespace: %w", err)
				return
			}
		}
		errc <- fn()
	}()
	return <-errc
}

// leaveCgroup removes our own cgroup on a normal exit: the parent may exit
// without waiting for us (a CLI on Ctrl-C), so nobody else would. A cgroup
// cannot be removed while it holds a process, so move to the root cgroup
// first, which accepts processes. A gatekeeper that is killed leaves its
// directory to the next one's sweep.
func leaveCgroup(dir string) {
	err := inHostCgroupNS(func() error {
		root, err := cgroupRoot(dir)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, "cgroup.procs"), []byte("0"), 0o644); err != nil {
			return err
		}
		return unix.Rmdir(dir)
	})
	if err != nil {
		logf("removing %s: %s", dir, err)
	}
}

// lockMemory keeps our pages resident. The embedded binary's pages live in a
// memfd charged to the parent's memcg; with swap there, faulting them back in
// would happen under the parent's memory pressure, the stall we moved away
// from. ONFAULT locks pages only once touched: the Go runtime reserves far
// more address space than it uses.
func lockMemory() {
	err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT)
	if errors.Is(err, unix.EINVAL) {
		// Kernel before 4.4: no MCL_ONFAULT. Lock what is mapped now.
		err = unix.Mlockall(unix.MCL_CURRENT)
	}
	if err != nil {
		logf("mlockall: %s", err)
	}
}

// Run is the gatekeeper process main loop. It returns the exit code.
func Run() int {
	// Keep this process small and independent of the parent's runtime
	// settings.
	runtime.GOMAXPROCS(1)
	_ = unix.SetNonblock(2, true)
	// We exit when the parent's socket closes, after allowing everything we
	// hold. A termination signal (pkill ig also matches ig-gatekeeper, an
	// admin, a service stop) would kill us without that, leaving held events
	// to a parent that may be stuck.
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT)
	// Started from a memfd, the process would be named after its fd number.
	if name, err := unix.BytePtrFromString("ig-gatekeeper"); err == nil {
		_ = unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(name)), 0, 0, 0)
	}

	var bounds [2]int64
	for group, env := range [2]string{BoundRuntimeEnv, BoundPidFileEnv} {
		b, err := strconv.ParseInt(os.Getenv(env), 10, 64)
		if err != nil || b <= 0 {
			b = int64(defaultBound)
		}
		bounds[group] = b
	}
	recordSize, err := strconv.Atoi(os.Getenv(RecordSizeEnv))
	if err != nil || recordSize < 0 {
		recordSize = 0
	}
	closeInheritedFanotifyGroups()
	capacity := raiseNofile()

	s := &state{
		capacity:   capacity,
		bounds:     bounds,
		sock:       FdSock,
		records:    -1,
		recordSize: recordSize,
		msg:        make([]byte, HeaderLen+max(recordSize, ReadyInfoMax)),
		oob:        unix.UnixRights(0),
	}
	if _, err := unix.FcntlInt(FdRecords, unix.F_GETFD, 0); err == nil && recordSize > 0 {
		s.records = FdRecords
		// The kernel copies the map's value_size bytes here; the parent
		// checked it equals recordSize.
		s.bpfAttr = bpfMapElemAttr{mapFd: uint32(FdRecords), value: unsafe.Pointer(&s.msg[HeaderLen])}
	}
	// Room for bursts (each runtime event carries its ~5 KiB eBPF record):
	// with the default buffer a busy-but-healthy parent would hit the
	// "socket full → allow now" path during a deploy burst and miss
	// containers. FORCE needs CAP_NET_ADMIN; fall back to the capped size.
	if err := unix.SetsockoptInt(FdSock, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, sndBuf); err != nil {
		_ = unix.SetsockoptInt(FdSock, unix.SOL_SOCKET, unix.SO_SNDBUF, sndBuf)
	}
	binary.NativeEndian.PutUint32(s.resp[4:], unix.FAN_ALLOW)

	readyFlags := uint8(0)
	readyInfo := ""
	movedTo := ""
	if base := os.Getenv(CgroupEnv); base != "" {
		dir, err := joinCgroup(base, os.Getenv(CgroupForceEnv) == "1")
		if errors.Is(err, errCgroupNotNeeded) {
			readyFlags |= FlagCgroupNotNeeded
			readyInfo = err.Error()
		} else if err != nil {
			readyInfo = err.Error()
		} else {
			readyFlags |= FlagCgroupMoved
			readyInfo = dir
			movedTo = dir
		}
	}
	lockMemory()
	if !s.sendReady(readyFlags, readyInfo) {
		return 1
	}

	s.pollFds[0] = unix.PollFd{Fd: FdRuntime, Events: unix.POLLIN}
	s.pollFds[1] = unix.PollFd{Fd: FdPidFile, Events: unix.POLLIN}
	s.pollFds[2] = unix.PollFd{Fd: FdSock, Events: unix.POLLIN}

	logf("started (pid %d, bounds: runtime-binary %s, pid-file %s)",
		os.Getpid(), time.Duration(bounds[GroupRuntime]), time.Duration(bounds[GroupPidFile]))
	s.loop()
	s.allowAll()
	s.report(true)
	if movedTo != "" {
		leaveCgroup(movedTo)
	}
	runtime.KeepAlive(s)
	return 0
}

func (s *state) sendReady(flags uint8, info string) bool {
	clear(s.msg[:HeaderLen])
	binary.NativeEndian.PutUint32(s.msg[0:], ProtocolVersion)
	s.msg[4] = GroupReady
	s.msg[5] = flags
	n := copy(s.msg[HeaderLen:], info)
	if err := unix.Sendmsg(s.sock, s.msg[:HeaderLen+n], nil, nil, unix.MSG_NOSIGNAL); err != nil {
		logf("sending ready: %s", err)
		return false
	}
	return true
}

func (s *state) loop() {
	for {
		timeout := -1
		if s.nActive > 0 {
			timeout = int(time.Duration(s.nextDeadline()-now()) / time.Millisecond)
			if timeout < 0 {
				timeout = 0
			}
			timeout++ // round up, so we wake after the deadline
		}
		for i := range s.pollFds {
			s.pollFds[i].Revents = 0
		}
		if _, err := unix.Poll(s.pollFds[:], timeout); err != nil && err != unix.EINTR {
			logf("poll: %s", err)
			return
		}
		// Parent gone or socket closed: answer everything and exit. Our
		// fanotify fds close with us; once the parent's copies are closed
		// too, the kernel drops the marks.
		if s.pollFds[2].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			return
		}
		if s.pollFds[2].Revents&unix.POLLIN != 0 {
			if !s.recvDone() {
				return
			}
		}
		if s.pollFds[0].Revents&unix.POLLIN != 0 {
			s.drain(FdRuntime, GroupRuntime)
		}
		if s.pollFds[1].Revents&unix.POLLIN != 0 {
			s.drain(FdPidFile, GroupPidFile)
		}
		// A broken group fd would make poll return at once forever. Exit:
		// the parent sees us go and closes the groups.
		if (s.pollFds[0].Revents|s.pollFds[1].Revents)&(unix.POLLERR|unix.POLLNVAL) != 0 {
			logf("fanotify fd error, exiting")
			return
		}
		s.expire(now())
		s.report(false)
	}
}

func (s *state) nextDeadline() int64 {
	next := int64(1<<63 - 1)
	for i := range s.pending {
		if s.pending[i].active && s.pending[i].deadline < next {
			next = s.pending[i].deadline
		}
	}
	return next
}

// release answers FAN_ALLOW for a pending event on the group it came from and
// closes our copy of its fd. The fd stays open until then so its number
// cannot be reused by another pending event of the same group.
func (s *state) release(slot *pendingEvent) {
	s.allow(slot.group, slot.fd)
	unix.Close(int(slot.fd))
	slot.active = false
	s.nActive--
}

// allow answers FAN_ALLOW for the event with fd efd on group's fanotify group.
func (s *state) allow(group uint8, efd int32) {
	groupFd := FdRuntime
	if group == GroupPidFile {
		groupFd = FdPidFile
	}
	binary.NativeEndian.PutUint32(s.resp[0:], uint32(efd))
	// ENOENT: the waiting process went away; nothing to answer.
	_, _ = unix.Write(groupFd, s.resp[:])
}

// drainBatch caps the events read from one group per poll round, so the
// other group and the parent's replies are served too.
const drainBatch = 64

// drain reads the group's queued events, up to drainBatch, instead of one per
// poll round.
func (s *state) drain(fd int, group uint8) {
	for i := 0; i < drainBatch; i++ {
		if !s.readEvent(fd, group) || !readable(fd) {
			return
		}
	}
}

// readable reports whether fd has an event to read now.
func readable(fd int) bool {
	p := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(p[:], 0)
	return err == nil && n > 0 && p[0].Revents&unix.POLLIN != 0
}

// releaseOldest allows the pending event closest to its deadline.
func (s *state) releaseOldest() {
	var oldest *pendingEvent
	for i := range s.pending {
		if p := &s.pending[i]; p.active && (oldest == nil || p.deadline < oldest.deadline) {
			oldest = p
		}
	}
	if oldest != nil {
		s.release(oldest)
		s.evicted++
	}
}

// readEvent reads and forwards one event; false if there was none.
func (s *state) readEvent(fd int, group uint8) bool {
	// Make room first: reading creates the event's fd, and the kernel
	// denies a permission event whose fd it cannot create.
	for s.nActive >= s.capacity {
		s.releaseOldest()
	}
	n, err := unix.Read(fd, s.meta[:])
	if err != nil || n < metadataSize {
		if group == GroupRuntime && s.records >= 0 && err != nil &&
			err != unix.EAGAIN && err != unix.EINTR {
			// The kernel dequeued an event and then failed to hand it
			// to us (e.g. EMFILE creating its fd; it answered the
			// permission event itself). The eBPF return probe pushed a
			// record for it: drop that record, or every later event
			// would be paired with its predecessor's.
			s.lookupAndDeleteRecord()
		}
		return false
	}
	mask := binary.NativeEndian.Uint64(s.meta[8:16])
	efd := int32(binary.NativeEndian.Uint32(s.meta[16:20]))
	pid := int32(binary.NativeEndian.Uint32(s.meta[20:24]))

	flags := uint8(0)
	msgLen := HeaderLen
	if group == GroupRuntime {
		// The eBPF program pushed exactly one record when this event was
		// dequeued; take it now to stay in lockstep with ig_fa_records.
		flags |= FlagHasRecord
		msgLen += s.recordSize
		if s.records >= 0 && s.lookupAndDeleteRecord() {
			flags |= FlagRecordOK
		}
	}

	if s.seq++; s.seq == 0 {
		s.seq = 1 // 0 marks a ping
	}
	seq := s.seq
	perm := efd >= 0 && IsPermMask(mask)
	// While the group's watcher is stalled its events are allowed right
	// after forwarding. Their slot still records seq and group, inactive,
	// so a reply for one is recognized and ends the stall.
	passNow := perm && s.stalled(group)
	if perm {
		slot := &s.pending[seq%Slots]
		if slot.active {
			// Wrapped around a still-pending event: allow it first.
			s.release(slot)
			s.evicted++
		}
		*slot = pendingEvent{active: !passNow, group: group, seq: seq, fd: efd, deadline: now() + s.bounds[group]}
		if !passNow {
			s.nActive++
		}
	}

	binary.NativeEndian.PutUint32(s.msg[0:], seq)
	s.msg[4] = group
	if efd >= 0 {
		flags |= FlagHasFd
	}
	s.msg[5] = flags
	binary.NativeEndian.PutUint64(s.msg[8:], mask)
	binary.NativeEndian.PutUint32(s.msg[16:], uint32(pid))

	var oob []byte
	if efd >= 0 {
		// Patch the fd into the preallocated SCM_RIGHTS message.
		binary.NativeEndian.PutUint32(s.oob[unix.CmsgLen(0):], uint32(efd))
		oob = s.oob
	}
	// Never block on the parent: if it is not draining the socket, fail open.
	err = unix.Sendmsg(s.sock, s.msg[:msgLen], oob, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	if passNow {
		// The parent has its own copy of the fd (if the send worked).
		s.allow(group, efd)
		unix.Close(int(efd))
		s.passed++
	}
	if err != nil {
		s.dropped++
		if perm && !passNow {
			s.release(&s.pending[seq%Slots])
		} else if !perm && efd >= 0 {
			unix.Close(int(efd))
		}
		return true
	}
	s.forwarded++
	if !perm && efd >= 0 {
		// The parent got its own copy; ours is not needed for a response.
		unix.Close(int(efd))
	}
	return true
}

func (s *state) lookupAndDeleteRecord() bool {
	_, _, errno := unix.Syscall(unix.SYS_BPF, bpfMapLookupAndDeleteElem,
		uintptr(unsafe.Pointer(&s.bpfAttr)), unsafe.Sizeof(s.bpfAttr))
	return errno == 0
}

// recvDone drains "done" replies. It returns false when the parent is gone.
func (s *state) recvDone() bool {
	for {
		n, _, _, _, err := unix.Recvmsg(s.sock, s.done[:], nil, unix.MSG_DONTWAIT)
		if err == unix.EAGAIN || err == unix.EINTR {
			return true
		}
		if err != nil || n == 0 {
			return false
		}
		for off := 0; off+DoneLen <= n; off += DoneLen {
			seq := binary.NativeEndian.Uint32(s.done[off:])
			if seq == 0 {
				if off+PingLen <= n {
					s.sendPong(binary.NativeEndian.Uint32(s.done[off+DoneLen:]))
				}
				off += PingLen - DoneLen
				continue
			}
			slot := &s.pending[seq%Slots]
			if slot.seq != seq {
				continue // its slot was reused since
			}
			// A reply within its event's bound (also for one passed at
			// once: its slot keeps the deadline) shows that the watcher
			// of that group keeps up again: wait for it again. A late
			// reply does not: a slow watcher, or one draining its
			// backlog after a stall, would otherwise end the stall on
			// every reply and make new events wait the full bound. An
			// active event answered after its deadline (expire has not
			// run yet this round) is a miss, as expire would count it.
			if now() <= slot.deadline {
				if s.stalled(slot.group) {
					logf("%s watcher answers in time again, waiting for it again", groupName(slot.group))
				}
				s.misses[slot.group&1] = 0
			} else if slot.active {
				s.miss(slot.group)
			}
			if slot.active {
				s.release(slot)
				s.answered++
			}
		}
	}
}

// sendPong answers a ping. Like every send to the parent it never blocks: a
// parent that does not drain the socket misses it, and pings again.
func (s *state) sendPong(token uint32) {
	binary.NativeEndian.PutUint32(s.pong[0:], token)
	s.pong[4] = GroupPong
	_ = unix.Sendmsg(s.sock, s.pong[:], nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
}

func (s *state) expire(now int64) {
	if s.nActive == 0 {
		return
	}
	for i := range s.pending {
		if p := &s.pending[i]; p.active && p.deadline <= now {
			s.release(p)
			s.expired++
			s.miss(p.group)
		}
	}
}

// miss records that an event of group reached its deadline unanswered.
func (s *state) miss(group uint8) {
	if s.misses[group&1]++; s.misses[group&1] == StalledAfter {
		logf("%s watcher missed %d deadlines in a row, allowing its events at once until it answers again",
			groupName(group), StalledAfter)
	}
}

func groupName(group uint8) string {
	if group == GroupPidFile {
		return "pid-file"
	}
	return "runtime-binary"
}

func (s *state) allowAll() {
	for i := range s.pending {
		if s.pending[i].active {
			s.release(&s.pending[i])
			s.expired++
		}
	}
}

// report logs counters when the fail-open ones changed, at most every 10s.
func (s *state) report(force bool) {
	now := now()
	if !force && time.Duration(now-s.lastReport) < 10*time.Second {
		return
	}
	cur := [5]uint64{s.expired, s.dropped, s.evicted, s.passed, s.forwarded}
	if !force && cur[0] == s.reported[0] && cur[1] == s.reported[1] && cur[2] == s.reported[2] && cur[3] == s.reported[3] {
		return
	}
	s.lastReport = now
	logf("fail-open: expired=%d dropped=%d evicted=%d passed=%d (forwarded=%d answered=%d)",
		s.expired-s.reported[0], s.dropped-s.reported[1], s.evicted-s.reported[2], s.passed-s.reported[3], s.forwarded, s.answered)
	s.reported = cur
}
