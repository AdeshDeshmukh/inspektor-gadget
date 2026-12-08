# container-hook: permission-event gatekeeper

The container hook (`pkg/container-hook`) detects containers with fanotify
permission events: `FAN_OPEN_EXEC_PERM` on the OCI runtime binary (every runc
call) and `FAN_ACCESS_PERM` on pid-file directories (container create→start).
The kernel blocks the process that triggered the event until the fanotify
reader answers, and there is no timeout. If the reader is alive but cannot make
progress (throttled in memcg reclaim, CPU-starved, stopped), every container
start, stop and exec on the host blocks, kubelet cannot restart the reader
through the same runtime, and the node stays `Ready`.

The gatekeeper bounds that wait. It is a small separate process that reads both
fanotify groups and answers every permission event when the container hook is
done with it, or when the bound expires, whichever comes first.

## Flow

1. `install()` loads the eBPF program, then starts the gatekeeper before adding
   any mark. It passes the two fanotify fds, the `ig_fa_records` map fd and one
   end of a `SOCK_SEQPACKET` socket pair, and waits (up to 30s) for the
   gatekeeper's ready message: protocol version, and the cgroup it moved to or
   why it could not. On a version mismatch, a timeout or an early exit, the
   hook stops the gatekeeper and answers in-process instead.
2. The gatekeeper reads an event. For the runtime group it dequeues the
   matching `ig_fa_records` entry right away, which keeps the events and
   records in lockstep.
3. It sends the event to the hook: a 24-byte header, the record, and the event
   fd as `SCM_RIGHTS`. The send never blocks. If the socket is full, the
   gatekeeper allows the event at once and drops it.
4. The hook processes the event as before (marks, pid-file read through its copy
   of the event fd, AddContainer callback) and replies with the event's
   sequence number.
5. The gatekeeper answers `FAN_ALLOW` on the reply, or at the deadline, and
   closes its copy of the event fd. The fd stays open until then, so its number
   cannot be reused by another pending event.

The hook never reads or answers the fanotify groups itself while a gatekeeper
runs.

### Ping

Every 2s the hook pings the gatekeeper over the same socket: a done message
with sequence number 0 (event sequence numbers skip it), followed by a token.
The gatekeeper answers from the loop that answers the events, so an answer
shows that loop runs. Protocol version 2 added the ping.

A gatekeeper that hangs without exiting (stopped, or stuck in the kernel)
keeps its copies of the fanotify fds, so runc would wait on it and its exit
would never be noticed. After 5 rounds in a row without any answer (about
10s), the hook treats it as lost: it kills the gatekeeper, which closes the
gatekeeper's fanotify fds, and closes its own; the kernel then allows
everything pending. `Health` fails from then on, as for an exit. Any answer
since the previous round counts, not only one to the latest ping: a
gatekeeper that answers each ping a little late is slow, not hung.

The hook is often the slow side, so two cases do not count as a missed ping:

- a message from the gatekeeper waits unread in the hook's socket (the answer
  may be queued behind events the hook has not received yet);
- the hook itself did not run: the ping timer drops the ticks it missed, so
  declaring a hang takes 5 rounds of the hook running.

Before the kill the hook looks once more, half an interval later: the receive
loop may have taken an answer from the socket without having recorded it yet.

## Bounds

| Group | Bound | Set by |
|---|---|---|
| runtime binary (every runc call) | 1s | `SetPermissionResponseBound` (100ms–60s) |
| pid file (create→start) | runtime bound, at least the AddContainer callback budget + 500ms | `PidFileResponseBound` |

A bound is a per-event response deadline that starts when the gatekeeper
dequeues the event (and takes its eBPF record). Time the event spent queued in
the kernel before that is not counted, so it does not bound the total time a
runtime call can block.

### Stalled watcher

Once `StalledAfter` (3) events of one group in a row reached their bound, the
gatekeeper treats that group's watcher in the hook as stalled: it allows the
group's next events as soon as it has forwarded them, instead of making each
one wait the full bound. Otherwise every runc call would wait 1s for the
whole stall, and a Kubernetes exec probe with the default `timeoutSeconds: 1`
would fail every time, so liveness probes would restart healthy containers
after about 30s. The forwarded events are still processed when the watcher
catches up (as late events are). The first reply from that watcher within
its event's bound (also for an event already allowed: it keeps its deadline)
ends the stall, and its events wait again. Late replies do not (a reply to a
still-pending event after its deadline counts as a missed deadline): a watcher that
is alive but too slow, or one draining its backlog after a stall, would
otherwise end the stall on every reply and make new events wait the full
bound again. A long stall therefore costs a few events the full bound, then
nothing.

## Process and cgroup

- Binary, first that starts and sends a valid ready message (one that fails
  to start, exits early or speaks another protocol version is stopped and the
  next one is tried):
  1. `IG_CONTAINER_HOOK_GATEKEEPER_BIN`, if set (and nothing else);
  2. `/usr/bin/ig-container-hook-gatekeeper` (`cmd/container-hook-gatekeeper`,
     ~1.7 MB, ~2 MB RSS), which embedders such as node-agent should ship.
     It comes before the embedded copy because executing from a memfd is a
     common fileless-execution signal that runtime security tools (Falco,
     EDR products, node-agent's own rules) may alert on. An installed binary
     that speaks another protocol version is refused, and the next one tried;
  3. an embedded copy, run from a sealed memfd, so no install step is needed:
     either built into this repo with `-tags gatekeeper_embed` (build
     `cmd/container-hook-gatekeeper` into
     `pkg/container-hook/gatekeeper/embedded/gatekeeper.bin` first), or, for
     embedders that use IG as a module (go:embed cannot reach the read-only
     module cache), passed to `containerhook.SetGatekeeperBinary` before the
     container collection starts. Embedders build it from the same module
     version with `go build
     github.com/inspektor-gadget/inspektor-gadget/cmd/container-hook-gatekeeper`,
     so it speaks the library's protocol;
  4. this binary, re-executed: an `init()` in `pkg/container-hook` runs the
     gatekeeper before `main`. That works for any library user, but the
     process pays for its package initialization, charged to the caller's
     cgroup, so the hook logs a warning.
- Session: the gatekeeper runs in a session of its own, so terminal job
  control on an `ig run` (Ctrl-Z, Ctrl-C) never stops or kills it. Ctrl-Z on
  `ig run` was the easiest way to freeze a host before.
- Cgroup: the gatekeeper moves itself into its own child,
  `<host root>/sys/fs/cgroup/ig-container-hook-gatekeeper/<pid>`, always when
  the caller runs containerized (`HOST_ROOT` is not `/`: its cgroup can be
  frozen or limited by the runtime at any time), and from a host shell only
  when the caller's cgroup or an ancestor has a `memory.max`, `memory.high` or
  `cpu.max` limit. The child gets generous limits (`memory.max` 256Mi,
  `pids.max` 512, `cpu.max` 1 CPU) that only bound a misbehaving one. They are
  best effort: a controller that cannot be delegated or a limit write that
  fails is logged (`setting memory.max: ...`), and the gatekeeper still moves
  and reports ready, so a successful move does not mean all three are
  active. Reading an event charges its `struct file` to
  the reader's memcg, so a gatekeeper left in the hook's memcg is throttled
  with it. The limits stay far above what it uses because the kernel answers
  `FAN_DENY` when it cannot create a permission event's fd for the reader.
  - The hook usually runs in a private cgroup namespace, which forbids
    migrating out of it, so the move is done from a locked thread that first
    joins the host cgroup namespace through `/proc/1/ns/cgroup` (requires
    hostPID).
  - If the move fails (cgroup v1, no hostPID), the gatekeeper stays and the
    hook logs a warning from the ready message.
  - On a normal exit the gatekeeper moves to the root cgroup and removes its
    child (the hook may have exited without waiting for it, as a CLI does on
    Ctrl-C); the hook also removes it once the gatekeeper exited. A
    gatekeeper that was killed leaves its child to the next one, which, once
    it moved, removes the empty children of gatekeepers that are gone. Only
    names it creates (`<pid>` or `<pid>-<n>`) are ever removed. Names, not
    ownership: an empty cgroup with such a name that someone else created in
    the same base would be removed too, so an overridden base must be a
    directory of its own. The empty
    `ig-container-hook-gatekeeper` directory stays on the host after
    uninstall.
  - From an unconstrained host shell nothing is created and it stays in the
    caller's cgroup. If it cannot confirm where it is (no hostPID, so the host
    cgroup namespace is out of reach), it assumes constrained and tries; the
    failure is logged as a warning by the hook.
  - `IG_CONTAINER_HOOK_GATEKEEPER_CGROUP_DIR` sets the base directory and
    forces the move even without a limit; `none` disables the move. Use a
    directory dedicated to gatekeepers (see above).
- The gatekeeper closes any other fanotify group fd it inherited, so it never
  keeps a group alive that the hook closed, and raises its `RLIMIT_NOFILE` soft
  limit for the up to 4096 pending event fds it holds (fewer under a lower
  limit, see Failure behavior).
- It ignores SIGTERM, SIGINT, SIGHUP and SIGQUIT (`pkill ig` also matches
  `ig-gatekeeper`): it exits when the hook's socket closes, after allowing
  everything it holds.
- It locks its memory (`mlockall`, on fault): the embedded binary's pages live
  in a memfd charged to the caller's memcg and must not be faulted back in
  under the caller's memory pressure. Locking can fail (`RLIMIT_MEMLOCK`
  without `CAP_IPC_LOCK`): the gatekeeper then logs
  `container-hook gatekeeper: mlockall: ...` and runs unlocked.

## Failure behavior

| What fails | Result |
|---|---|
| Burst beyond the fd limit | The gatekeeper keeps at most `RLIMIT_NOFILE - 64` events pending (4096 normally) and allows the oldest early before reading another, so the kernel can always create the next event's fd (it answers `FAN_DENY` when it cannot) |
| Hook stuck or slow | Events allowed at the bound; after 3 in a row, the group's events are allowed at once until the hook answers one within its bound again (see Stalled watcher); those containers may be missed. If a watcher falls 1024 events behind, the hook drops further forwarded events and releases them at once. `Health` fails once a watcher spent 30s on one event while another waits for it |
| A forwarded event arrives without its fd (`MSG_CTRUNC`, e.g. the hook is at `RLIMIT_NOFILE`) | The hook releases it at once, unprocessed (counted as `missing_fd`) |
| Hook exits | Socket closes; the gatekeeper allows everything pending and exits |
| Gatekeeper exits | The hook notices the process exit (not a socket EOF, which would only come after every queued message) and closes its fanotify fds; the kernel drops the marks and allows pending events. Detection stops, container lifecycle keeps working. `Health` fails until the notifier is recreated |
| Gatekeeper hangs without exiting | After 5 ping rounds in a row without any answer (about 10s), the hook kills the gatekeeper and closes its fanotify fds; the kernel allows pending events. Detection stops, `Health` fails as for an exit (see Ping). A gatekeeper frozen by the cgroup v1 freezer cannot be killed until it is thawed; it only shares a cgroup with the hook when it could not leave it (`cgroup{state="shared"}`) |
| Gatekeeper killed while the hook is also stalled | Our copies of the fanotify fds keep the groups alive, so events the gatekeeper had read stay pending until the hook's exit watcher runs and closes them. This is the one case the gatekeeper cannot bound |
| A gatekeeper candidate cannot start, is not ready within 30s, or speaks another protocol version | It is killed and the next candidate is tried |
| No candidate becomes ready | The hook answers in-process, without a deadline, and logs a warning. Mode `in-process`; `Health` does not fail, since a restart does not change it |

The gatekeeper only ever allows. It never denies an event.

`IG_CONTAINER_HOOK_GATEKEEPER_DISABLE=1` turns the gatekeeper off and restores
in-process answering.

## Health and metrics

`containerhook.Health()` returns an error, or nil, for all live notifiers
created by `NewContainerNotifier` (embedders using the container collection
have no handle on the notifier). It fails only on conditions that leave the
node working but container detection broken, and that a restart fixes:

- the gatekeeper was lost while running: it exited, or stopped answering
  pings and was killed;
- a watcher has spent more than 30s on one event while another waits for it
  (in-process, without the second condition: the event it holds blocks runc).
  A slow handler with nothing waiting, an idle watcher, or a burst of drops
  does not fail it. Only the watcher records when it takes and finishes an
  event, so the state cannot go stale. An iteration includes the container
  callbacks: AddContainer is bounded (at most 5s), PreCreate is not, so a
  subscriber must not block on PreCreate.

Wire it into a liveness probe: a restart is safe, since the kernel allows
everything a dying process held.

`containerhook.Statuses()` (and `ContainerNotifier.Status()`) report the mode
(`running`, `in-process`, `disabled`, `lost`), whether the gatekeeper left the
caller's cgroup (`CgroupMoved`) or did not need to (`CgroupNotNeeded`: no
memory limit there), and counters: received, dropped (including missing fd),
missing fd, and late (finished more than the bound after we received it, so
the gatekeeper had already allowed it; a lower bound, since its deadline
starts when it reads the event).

OpenTelemetry metrics, through `pkg/metrics`:

- `ig_container_hook_gatekeeper_events_total{result}`: `received`, `dropped`,
  `missing_fd`, `late`
- `ig_container_hook_gatekeeper_mode{mode}`: live notifiers per mode, a gauge
  recorded as absolute values on every change and on every package-level
  `Health`/`Statuses` call (so a metrics provider registered later catches
  up)
- `ig_container_hook_gatekeeper_cgroup{state}`: live notifiers with a running
  gatekeeper, by its cgroup: `own`, `not_needed`, or `shared` (it could not
  leave a limited cgroup, e.g. on cgroup v1, so memory pressure in the
  caller's cgroup can still stall it). Recorded with the mode gauge.

Alert on `mode` other than `running` above 0, on `cgroup{state="shared"}`
above 0, and on a rising `dropped` or `late` rate.

## Logs

The gatekeeper writes to a pipe of its own, without blocking (a line is
dropped rather than stall the gatekeeper), and the hook relays each line to its
log:

- `container-hook gatekeeper: running in cgroup ...`, or why it stayed
- `container-hook gatekeeper: started (pid ..., bounds: ...)`
- `container-hook gatekeeper: fail-open: expired=N dropped=N evicted=N passed=N (forwarded=N answered=N)`,
  at most every 10s and only when a fail-open counter changed (`passed`:
  allowed at once because the watcher was stalled)
- `container-hook gatekeeper: <group> watcher missed 3 deadlines in a row, ...`
  and `... answers in time again, waiting for it again`

Upstream issue: inspektor-gadget/inspektor-gadget#5996.
