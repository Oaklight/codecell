# Threat model and isolation guarantees

Status: describes **codecell 0.2.1** as measured, the fixes targeted for 0.3.0 (issues
#5–#8), and the design targets for the 0.4.0 container backend. On top of the 0.3.0-dev
stack, #21 adds a **supervisor/executor process boundary** for the IPC protocol channel:
host frames are built only by a trusted supervisor that runs no user code; user code runs in
an executor child whose only channel to the supervisor is a data-only internal protocol.
The page keeps the pre-#21 evidence as history where it is superseded. Evidence for every claim below was produced by running code, not by reading
it; the commands are in [Reproduced evidence](#reproduced-evidence). The #21 tests are
CI-only and not measured locally.

This document exists because the README previously advertised Python validation as
*"Strong (AST analysis)"* and execution as *"only safe computation modules allowed"*.
Both statements are false as security claims. `PythonValidator` is bypassable in several
trivial ways, and `SubprocessRuntime` has the caller's uid, filesystem, network, and
environment. The correction is not a stronger validator — it is an honest statement of
what the kernel enforces and what it merely advises.

## 1. Scope

In scope: the execution path of `SubprocessRuntime` and `IpcSubprocessRuntime`; the
advisory behaviour of `PythonValidator` and `NullValidator`; output capture and
truncation; and timeout/kill behaviour.

The 0.2.1 `BashValidator` is documented only to record that its regex deny list is
bypassable (§7.2). 0.3.0 removes it (#8); shell execution policy lives in
`Oaklight/bashtool` and `toolregistry-hub`.

Out of scope for 0.3.0: `ContainerRuntime` (0.4.0), stateful sessions, remote sandboxes,
and multi-language backends.

## 2. Assets

| Asset | Why it matters |
|---|---|
| Host filesystem | Readable and writable as the calling process's uid (measured: any file the caller can touch) |
| Network | No egress restriction (measured: `connect(('127.0.0.1', 9))` leaves the process and returns `ConnectionRefusedError`; that proves the syscall is not blocked, not that a remote host is reachable) |
| Environment and secrets | Child inherits the full environment, including tokens and credentials (measured) |
| Tool credentials | Tools execute in the **main** process, so a tool call borrows its full authority |
| Agent availability | A hung or unkillable cell blocks the agent loop; orphaned children outlive the call (measured) |
| Output budget | Untrusted output is fed back into an LLM context |
| Host resources | CPU, memory, disk, and PIDs are not limited per cell (measured) |

## 3. Adversaries and trust tiers

| Tier | Who | Realistic attack |
|---|---|---|
| **T0** | The caller's own trusted code | Bugs, not attacks |
| **T1** | LLM-written code steered by a prompt-injected document or tool result | The dominant threat: the model is *trying* to reach the host, and will happily use `io`, `getattr`, or `__subclasses__` if the prompt suggests it |
| **T2** | Code from a hostile tenant / third-party agent sharing the deployment | Direct, informed attempts to read secrets or pivot |
| **T3** | A local attacker with a shell on the host | Irrelevant to this document; the process boundary is not a defence against the same uid |

codecell 0.3.0 can only claim soundness against **T0**. For **T1** it reduces accidents
and keeps the model's *output* parseable — it does not contain a determined attempt.
With #21, **T1** code can no longer forge host protocol frames (`done`/`result`/`out`/
`call`) on the parent channel: the supervisor owns the host fds and builds every host
frame, and the executor has only a data-only internal channel; on Linux the supervisor,
the executor, and the calling parent (for the duration of `execute()`, refcounted and
restored in `finally`) are non-dumpable, so `/proc/<supervisor>/fd` and
`/proc/<parent>/fd` reopening are denied. The side effect on the host process is that it
cannot write a core dump and cannot be ptrace/debugger-attached while any execution in
that process runs. On Windows the supervisor owns a Job Object with
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` covering the executor and its descendants; if that
API fails the supervisor warns and falls back to direct-child-only termination. This is one
enforced property (protocol-channel integrity), not general containment: T1 code still
shares the caller's uid, filesystem, network, environment, and resources; it can
signal/kill the supervisor or parent (the host observes a failure, never a forged success);
and on non-Linux platforms the dumpable hardening is absent. A detached descendant that
outlives `execute()` can access the parent again after the dumpable state is restored, but
the execution's protocol channel is already closed. **T2** still requires a container
backend (0.4.0) or an external sandbox — same-uid procfs/debug access, parent descriptors
during calls, and resource isolation are not fixed by the supervisor split.

## 4. The rule this document follows

> A guarantee exists only if the operating system, kernel, or container runtime enforces
> it. A validator is advisory: it is a lint pass over text, and text is not a boundary.

Consequences that follow from the rule and are easy to get wrong:

- An allow-list of imports is not a capability restriction; `io` is on it, and `io.open`
  is `open`.
- Blocking *names* (`open`, `exec`, `__import__`) does not block *reachability*:
  `getattr(__builtins__, 'open')` and `(lambda: 0).__globals__['__builtins__'].open`
  are the same function.
- On 0.2.1 and on Windows, killing the direct child is not killing the work: a child's
  children survive. 0.3.0 kills the POSIX process group on timeout, cancellation, and
  exceptions (#6). On Windows `IpcSubprocessRuntime`'s supervisor owns a Job Object
  (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for the executor tree, so terminating the
  supervisor kills it when the API succeeds; on API failure the supervisor warns and the
  fallback is still direct-child-only. `SubprocessRuntime` remains direct-child-only on
  Windows.
- A pipe that is never drained is a hang, not a stream.

## 5. What the runtime actually enforces (0.2.1, plus #5/#6 on 0.3.0-dev)

Every grade below was measured on 0.2.1, except the timeout/kill row, whose
process-group and `stderr`-drain behaviour was measured on the stacked #5/#6 branch.
Anything not graded ENFORCED is not a guarantee.

| Property | Grade | Mechanism and measurement |
|---|---|---|
| Crash isolation | ENFORCED | Separate OS process (`subprocess.run` / `Popen`) |
| Interpreter and global state per call | ENFORCED | Fresh interpreter per `execute()` |
| Caller memory read | ENFORCED | Separate address space; nothing is shared or pickled into the child |
| Protocol frame integrity (host `done`/`result`/`out`/`call`) | ENFORCED by process boundary on Linux (PARTIAL on non-Linux) | `IpcSubprocessRuntime` (#21): trusted supervisor owns host protocol fds and is the only writer of host frames; executor runs user code with only a data-only internal (`kind`) channel to the supervisor, and host-shaped frames on that channel are ignored. Linux marks the supervisor, the executor, and the calling parent (during `execute()`, refcounted and restored) non-dumpable (`PR_SET_DUMPABLE=0`; return value checked, `syscall` fallback, failure warns). Hand-traced and covered by `tests/test_protocol_isolation.py` (CI-only, not run locally). Windows: supervisor-owned Job Object with `KILL_ON_JOB_CLOSE` for the executor tree; API failure warns and falls back to direct-child-only. Residuals: executor can signal/kill supervisor or parent (host sees failure, never forged success); non-Linux has no dumpable control; parent is dumpable again after `execute()` returns |
| **Returned output size** | **PARTIAL** | `truncate()` caps the returned string at 65 536 bytes + marker. Both runtimes now stop retaining output past the cap while it streams: `SubprocessRuntime` drains its pipes through bounded buffers (0.3.1) and `IpcSubprocessRuntime` does the same with `out` frames (0.3.0). On 0.2.1 `SubprocessRuntime` held the **whole** stream first (`capture_output=True`; measured: 20 MB of stdout → parent peak RSS +57.4 MB, returned string 65 559 bytes). The bounded daemon threads are hand-traced, not re-measured |
| Wall-clock bound on the **direct child** | ENFORCED, when `timeout` is set | `subprocess.run(timeout=…)` → `SIGKILL` to the direct child. The API default is `timeout=None`, which is unbounded |
| Wall-clock bound on processes in the child's **process group** | ENFORCED on POSIX when `timeout` is set; PARTIAL on Windows | A new session (`start_new_session=True`, or `os.posix_spawn(..., setsid=True)` on Linux for `SubprocessRuntime`), then `killpg(SIGTERM)` → 1 s grace → `killpg(SIGKILL)` on timeout, cancellation, and exceptions (#6). `killpg` cannot cross a session boundary: a descendant that calls `setsid()` or daemonizes escapes it and keeps running (measured: a cell that spawns `setsid sleep 300` returns in 0.08 s with the descendant alive), so the **whole tree** is not bounded; that guarantee belongs to the container row. The pidfd pin that protects against a recycled group id exists only where `os.pidfd_open` does (Linux); elsewhere teardown signals a numeric group id after the leader is reaped. Windows signals only the direct child; for `IpcSubprocessRuntime` that child is the supervisor, whose Job Object (`KILL_ON_JOB_CLOSE`) kills the executor tree with it when available, else (API failure, warned) executor descendants may survive |
| Filesystem, network, env, PID, resource limits | NONE | No namespace, seccomp, rlimit, cgroup, or uid change |
| Code validation | ADVISORY | `ast` walk (`PythonValidator`); the `BashValidator` regex backend was removed in 0.3.0 (#8) |

## 6. Per-backend guarantee table

Legend — every grade describes one backend as shipped, and only OS-level controls earn
the top grade.

- **ENFORCED(mechanism)** — an OS, kernel, or container control enforces it; measured on
  0.2.1.
- **PARTIAL(mechanism)** — an OS control exists but covers only part of the capability.
  The uncovered part is named in the same cell.
- **ADVISORY(check)** — only a text check, a stub signature, or a convention stands
  between the code and the asset. A determined author bypasses it.
- **NONE** — nothing stands between the code and the asset.
- **TARGET(mechanism)** — the control the 0.4.0 `ContainerRuntime` is *designed* to use.
  There is no implementation, so nothing is measured: these cells are a specification,
  not a guarantee, and must never be cited as current behaviour.

| Capability | `SubprocessRuntime` + `NullValidator` | `SubprocessRuntime` + `PythonValidator` | `IpcSubprocessRuntime` (+ either validator) | `ContainerRuntime` (0.4.0) |
|---|---|---|---|---|
| **Caller memory read** | ENFORCED — separate address space | ENFORCED — same | ENFORCED — code crosses the pipe as text; caller state stays in the main process | TARGET — separate container address space (no gain over the subprocess here) |
| **Host filesystem read** | NONE — child runs as caller uid | NONE — `io` is allowed (`io` is on the allow-list) and `io.open` reads any readable path (measured) | NONE — same | TARGET — container rootfs, read-only or absent mounts |
| **Host filesystem write** | NONE | NONE — `io.open(path, 'w')` writes anywhere the caller can (measured) | NONE | TARGET — read-only mounts, no host bind by default |
| **Network egress** | NONE | NONE — `socket` reached via `getattr(__builtins__, '__import__')` (measured: connect attempt made) | NONE | TARGET — `network=none` / no interface |
| **Environment and secrets** | NONE — full env inherited | NONE — same env, reachable despite `os` being denied (measured: `HOME`, `USER`) | NONE — plus every tool call sees the main process's objects | TARGET — explicit, minimal env pass-through |
| **Process spawn** | NONE — `subprocess` reachable | NONE — reachable via the same escape (measured: no pid namespace) | NONE | TARGET — PID namespace, no host PIDs |
| **Resource exhaustion** | NONE — no rlimits (`Max address space`, `Max cpu time`, `Max file size` all `unlimited`; measured) | NONE | NONE | TARGET — cgroup memory/CPU/pids limits |
| **Timeout / kill semantics** | PARTIAL — group SIGTERM→SIGKILL on POSIX (#6); direct child only on Windows; captured output is returned | PARTIAL — same | PARTIAL — same; on Windows supervisor Job Object (`KILL_ON_JOB_CLOSE`) kills the executor tree when available, fallback direct-child-only; `stderr` is drained continuously into a bounded buffer (#5), so it cannot backpressure the child | TARGET — container stop kills the whole cgroup |
| **Tool access** (injected namespace) | NONE — no call channel; passing `namespace` raises `NotImplementedError` | NONE — same | ADVISORY — positional/keyword calls and a JSON+tag codec (#7); each call runs with the main process's full authority, so a tool is a capability grant | TARGET — no IPC channel in the 0.4.0 design; tool access only via what the host routes in |
| **Returned output size** | PARTIAL — both pipes drain into buffers capped at `MAX_OUTPUT_BYTES`; on 0.2.1 the parent buffered the full stream first (measured: 20 MB → RSS +57.4 MB, 65 559 bytes returned); bounded in 0.3.1 (hand-traced, not re-measured) | PARTIAL — same | PARTIAL — stdout streams in bounded `out` frames and the parent stops buffering past the cap (design and hand-trace only; not re-measured) | TARGET — bounded at collection inside the container |
| **Protocol frame integrity** (host `done`/`result`/`out`/`call`) | N/A — no protocol channel | N/A | ENFORCED (process boundary; Linux non-dumpable): supervisor owns host fds and builds all host frames; executor has a data-only internal channel and cannot express host `done`/`result`; parent is non-dumpable during `execute()`; Windows supervisor Job Object kills the executor tree when available; residual same-uid kill, post-`execute()` parent access, non-Linux dumpable gaps, and Windows Job Object API failure are stated in §3 | TARGET — supervisor outside the executor container; container boundary also closes same-uid procfs/signal gaps |

Notes:

- The bash backend (`SubprocessRuntime` + `BashValidator`) was removed in 0.3.0 (#8): no
consumer, and it had drifted from `Oaklight/bashtool`. On 0.2.1 its guarantee was
ADVISORY(regex deny list) over an otherwise identical NONE-everything runtime — see §7.2
for a reproduced bypass.
- Output size is PARTIAL: the cap bounds the returned string, and since 0.3.0/0.3.1 both
  runtimes also stop retaining bytes past the cap while they read. On 0.2.1
  `SubprocessRuntime` buffered the entire stream first (measured: 20 MB of stdout → parent
  peak RSS +57.4 MB); the bounded path is hand-traced and covered by the truncation and
  lifecycle tests, not re-measured for RSS. Child-side resource use is still unlimited.
- Every cell in the `ContainerRuntime` column is TARGET. §5's "measured, not inferred"
  rule applies to the three shipped columns only; the container column is design intent
  for 0.4.0 and is not evidence of current behaviour.
- The #21 supervisor/executor split adds one extra interpreter spawn per `execute()`:
  expected order of tens of milliseconds on a typical Linux host (estimate only; not
  measured in this environment, CI-only).
- Protocol frame integrity is not filesystem or resource isolation: T1 code in the
  executor still has the caller's full uid authority and can kill the same-uid supervisor
  or parent; that terminates the call as a failure (never a forged success) and is not a
  containment boundary. While `execute()` runs on Linux the host parent is non-dumpable
  (no core dump, no ptrace/debugger attach); it is restored afterwards. ContainerRuntime
  (0.4.0) remains the intended T1/T2 boundary.

## 7. Known validator bypasses

### 7.1 `PythonValidator` (AST allow-list)

All four execute successfully under `SubprocessRuntime(PythonValidator())` on 0.2.1.
Three of them read or write arbitrary host files; the fourth (`__subclasses__`) is the
primitive that exposes every loaded class, which is what makes the other three cheap to
rediscover. Verbatim outputs in [Reproduced evidence](#reproduced-evidence).

| # | Bypass | Why the AST check misses it |
|---|---|---|
| 1 | `import io; io.open('/etc/hostname').read()` | `io` is on `ALLOWED_IMPORTS`; only the *name* `open` is blocked, not `io.open` |
| 2 | `getattr(__builtins__, 'open')(...)` | `getattr` is not blocked, and point 2 of §4 applies |
| 3 | `(lambda: 0).__globals__['__builtins__'].open(...)` | `__globals__` / `__builtins__` traversal is not modelled |
| 4 | `object.__subclasses__()` traversal | Blocked attributes are keyed on *names* (`os.`), not on reachability from builtins |

Also reachable through the same one-line escape, all measured: environment variables,
`subprocess`, `socket`, and any module Python can import. In practice the allow-list
constrains the *style* of code, not its authority. Any fix that keeps this an AST check
will be bypassable again; hardening of the validator is out of scope for 0.3.0 and the
README must not describe its result as a security boundary.

Because blocking is name-based, the validator also rejects legitimate code while missing
the escapes above: `import sys` and `import os` are refused, `import io` is allowed — and
`io.open` is the first bypass in the table. That asymmetry is the point: it is a UX and
prompt-hygiene tool with a security-shaped API, which is why the docs must say so.

### 7.2 `BashValidator` (regex deny list, removed in 0.3.0)

Measured against the shipped deny list, of five forms tested four pass validation: `sudo
id` is blocked; `su''do id`, `s\udo id`, `r''m -rf /tmp/whatever`, and
`echo $(r''m -rf /tmp/whatever)` all pass. The regex inspects raw text; the shell performs
quote removal after. The deny list is best-effort risk reduction and remains so in
`bashtool`; it is not a sandbox and never was.

## 8. Timeout and kill semantics

On 0.2.1, `SubprocessRuntime` killed only the direct child on timeout, and
`IpcSubprocessRuntime` additionally left the child blocked when `stderr` filled because
the pipe was never drained. Both are fixed in 0.3.0: the group is torn down on POSIX
(#6), and `stderr` is drained continuously into a bounded buffer and returned on every
path (#5). The 0.2.1 reproductions:

- A cell that spawns `sleep 90` and then idles returns `timed_out=True` after 3.0 s with
the grandchild (pid recorded by the cell itself) still running.
- A cell writing 200 000 bytes to `stderr` under `IpcSubprocessRuntime` produced no
`done` message and returned `timed_out=True` after 8.01 s with empty `stdout` — the child
was blocked on a full pipe the whole time.

Consequence for agents: a timeout tells you the wrapper gave up, **not** that the work
stopped. Do not treat `timed_out=True` as "the host is clean". The child's process group is
torn down on POSIX by #6 (a `setsid()` descendant escapes it); on Windows the supervisor
owns a Job Object that kills the executor tree with it when available (API failure falls
back to direct-child-only), and `stderr` can no longer backpressure the cell (#5). Neither
is a validator concern.

Measured on the stacked #5/#6 branch: a cell writing 1 MB to `stderr` and then
`print('ok')` returns `rc=0`, `stdout='ok\n'`, and a 64 KiB `stderr` prefix ending in the
truncation marker; the same write followed by a hang returns `timed_out=True` on schedule
with the prefix intact.

## 9. Resource limits

Measured inside a validated cell through `/proc/self/limits`: `Max cpu time unlimited`,
`Max file size unlimited`, `Max address space unlimited`, `Max processes 62282` (the
kernel's user-wide limit, not a per-cell one). A cell can therefore consume the host's
memory, disk, and CPU for as long as the timeout allows — and longer, if it spawns
children. `timeout` is the only bound; it is not a resource policy.

## 10. Where the boundary actually is (capability model)

In PTC and in the intended agentic framework, two things protect the host:

1. **The sandbox** — the process/container the code runs in. In 0.3.0 this is a plain
   subprocess with the caller's full authority, i.e. no boundary at all against T1/T2.
2. **The injected namespace** — the set of tools the code can call. Each call is executed
   in the main process with the caller's authority, so the namespace *is* the capability
   grant, and it must be curated as such.

The #21 supervisor/executor split adds a third, narrower property: the **protocol
channel** is owned by a trusted supervisor process and the executed code can only send
data frames to it. This closes protocol-frame forgery (T1) on Linux, but it is not a
general isolation boundary and must not be cited as one; the sandbox and namespace still
govern authority.

The validator belongs to neither. Its legitimate jobs are: catching mistakes cheaply,
keeping obviously dangerous code out of the agent's feedback loop, and giving the model a
clear error message that steers it toward computation. It must never be cited as the
reason untrusted code is safe; the honest statement for 0.3.0 is *"untrusted code is not
isolated; run codecell with the privileges you would give that code"*.

## 11. Status and targets

| Change | Issue | Effect on this document |
|---|---|---|
| Container backend | 0.4.0 / `ContainerRuntime` | The only backend permitted to claim T1/T2 isolation; each TARGET cell becomes ENFORCED only after it is measured |
| `stderr` drain | #5 | Shipped in 0.3.0: removes the backpressure hang from the timeout/kill row and returns captured `stderr` on normal, timeout, and crash paths |
| process-group kill on timeout and cancellation | #6 | Shipped in 0.3.0: the timeout/kill row is bounded for the child's process group on POSIX (a `setsid()` descendant escapes it); on Windows the IPC supervisor's Job Object kills the executor tree when available, fallback direct-child-only |
| tool-call arguments, result codec, protocol version | #7 | Shipped in 0.3.0: removes the kwargs-only and non-JSON failure modes from the tool-access cell |
| bash backend removal | #8 | Shipped in 0.3.0: deletes an ADVISORY-only surface and the namespace stub mode; shell policy stays in `bashtool` |
| regression suite | #11 | Every reproduction in §7–§8 becomes an executable test |
| protocol frame integrity | #21 | Implemented (CI-only, not run locally): supervisor/executor split with data-only internal channel; supervisor builds host `done`/`result`/`out`/`call`; Linux `PR_SET_DUMPABLE=0` on supervisor, executor, and calling parent during `execute()` (refcounted, restored); Windows supervisor Job Object with fallback; bounded supervisor queue/lines; residual same-uid kill, post-`execute()` parent access, non-Linux dumpable gaps, and Job Object API failure documented in §3 |

Until `ContainerRuntime` ships, the sentence to repeat in docs and reviews is:
**codecell 0.3.0 isolates crashes, not adversaries; on Linux #21 additionally prevents
user code from forging protocol frames by moving the host writer to a supervisor process.**

## Reproduced evidence

Environment: Linux 6.1.0-49-amd64, CPython 3.14.7, `PYTHONPATH=<repo>@master (e9d6a29)`.
Reproducers are kept out of `tests/` on purpose — they assert the buggy behaviour and
would have to be inverted once the fixes land (#11 owns that).

```python
from codecell import SubprocessRuntime
from codecell.python import PythonValidator

rt = SubprocessRuntime(PythonValidator())

# 7.1 / #1: io is allowed, io.open is open
rt.execute("import io; print(io.open('/etc/hostname').read())")
# stdout 'buttercup\n', return_code 0

# 7.1 / #2: getattr is unchecked
rt.execute("print(getattr(__builtins__, 'open')('/etc/hostname').read())")
# stdout 'buttercup\n', return_code 0

# 7.1 / #3: __globals__ traversal
rt.execute("print((lambda: 0).__globals__['__builtins__'].open('/etc/hostname').read())")
# stdout 'buttercup\n', return_code 0

# 7.1 / #4: subclass traversal is open
rt.execute("print(len(object.__subclasses__()), 'subclasses reachable')")
# stdout '174 subclasses reachable\n', return_code 0

# write anywhere the caller can (measured on /tmp)
rt.execute("import io; io.open('/tmp/codecell-probe-write.txt', 'w').write('written')")

# 0.2.1 SubprocessRuntime: the output cap was not memory isolation; the full stream was buffered in the parent
rt.execute("print('x' * 20_000_000)")
# returned stdout 65 559 bytes, parent peak RSS +57.4 MB (measured on 0.2.1; bounded since 0.3.1)

# secrets: env is inherited and reachable through the escape
rt.execute("print((lambda: 0).__globals__['__builtins__'].__import__('os').environ['HOME'])")
# stdout '/home/elena\n'

# network: no egress restriction
rt.execute("s = getattr(__builtins__, '__import__')('socket').socket(); s.settimeout(1)\ntry:\n    s.connect(('127.0.0.1', 9))\nexcept Exception as e:\n    print('connect attempt made:', type(e).__name__)")
# stdout 'connect attempt made: ConnectionRefusedError\n' — the attempt left the process

# resources: no per-cell limits
rt.execute("import io; print([l for l in io.open('/proc/self/limits') if l.startswith('Max address')])")
# 'Max address space         unlimited            unlimited            bytes'
```

Process tree on timeout, 0.2.1 baseline (`NullValidator`, so the cell may spawn): a cell
that runs `Popen(['sleep', '90'])`, writes the pid to a file, then sleeps, returned
`timed_out=True, return_code=-1` after 3.0 s while the recorded grandchild was still
alive. 0.3.0 tears down the POSIX group, so the grandchild is gone; on Windows the
`IpcSubprocessRuntime` supervisor's Job Object kills the executor tree when available
(fallback direct-child-only; `SubprocessRuntime` remains direct-child-only).

`IpcSubprocessRuntime` stderr backpressure (under `NullValidator`, because
`PythonValidator` rejects `import sys` before execution): `sys.stderr.write('x' * 200000)`
returns
`timed_out=True` after 8.01 s with empty `stdout` and empty `stderr` — the child never
reached its `print`. A kwargs call (`add(a=1, b=2)`) returns `3`; the positional form
(`add(1, 2)`) raises `TypeError`; a tool returning a `set` fails with `return_code=1`
while a JSON-able `dict` returns `{'a': 1}`.


## 12. Dependency environments: configuration and cache integrity (#47)

Status: implemented in `codecell.deps._deps_integrity` for epic #43 and wired into
the runtime by `codecell.deps._deps_runtime` (§14 of `RUNTIME_CONTRACT.md`);
tests are CI-only and were not run locally. `configure_dependencies` seals
the configuration once per process (first dependency use defaults to one
`load_config()` call), and dependency provisioning calls
`verify_codecell_files(allow_unverified=True)` before any cache construction
or install, failing closed on a mismatch and warning when editable/source
installs are unverifiable. `EnvironmentCache` verifies cache entries with
`verify_cache_entry` before reuse. Details are in `RUNTIME_CONTRACT.md`
sections 11 and 14. This section uses three grades:

- **ENFORCED** — the API or an OS check refuses the action when it is called.
- **DETECTED** — a hash check reports tampering; it does not prevent it.
- **NOT ENFORCED** — nothing stops the action; it is documented as a residual.

| Surface | Grade | Mechanism and residual |
|---|---|---|
| Configuration tampering after startup | ENFORCED (API) | `load_config` returns a frozen `DepsConfig` with no setter, after `validate_config`; the `CODECELL_*` environment and `HOME` are snapshotted once per call; explicit arguments win; unknown keys, invalid or out-of-bound values, and conflicting settings (`offline` with `index_url`) raise `ValueError`. When no cache directory is configured, the per-OS default root is resolved once from that same snapshot and stored as an absolute `cache_dir`, so later `HOME`/`XDG_CACHE_HOME`/`CODECELL_CACHE_DIR` changes cannot move the cache or manifest index. Bare `DepsConfig(...)` construction is not validated. Residual: a same-uid process can bypass a frozen dataclass with `object.__setattr__`, monkeypatch the module, or change the environment or code before startup |
| Cache directory permissions | ENFORCED on POSIX when called | `check_cache_root` checks the root and every ancestor below the user's home directory: real directory (no symlink), owned by the current euid, not group- or world-writable. `EnvironmentCache` validates and creates the root and its layout directories (`envs/`, `tmp/`, `locks/`, `manifests/`) with the same shared `check_cache_root`/`secure_mkdir` policy at construction (existing layout directories are checked before creation, so a symlinked `manifests/` is refused without touching its target); `secure_mkdir` creates 0700 directories through `O_NOFOLLOW` descriptors; `secure_tree_perms` sets 0700 directories and 0600 files (owner-exec kept for venv `bin` entries) in trees codecell creates. Not checked: the boundary and everything above it, and any entry codecell did not create. On Windows only the symlink/junction check applies; ACLs and ownership are not checked. Residual: point-in-time, and a same-uid process can change permissions or contents afterwards |
| Cache poisoning (entry contents) | DETECTED | `verify_cache_entry` requires exact set equality with `manifest.json`: every file and symlink listed, bytecode included, no extra and no missing entries; files are re-hashed and symlinks re-read without being followed (a retargeted, added or replaced symlink is refused); FIFOs and devices are refused without being opened. Caveat: a cache hit on an entry with a live or fresh `inuse/` lease marker skips exact set-equality verification because active leases transiently add markers inside the entry; a new lease verifies the entry before attaching its own marker, and the hit-path expiry rebuild also refuses to remove a leased entry. Residual: an attacker with the same uid can rewrite the manifest along with the files, or modify files after verification; an `external` symlink target (venv interpreter) cannot be pinned |
| codecell module tampering | DETECTED | `verify_codecell_files` compares every `codecell/` file listed in the wheel `RECORD` and refuses unlisted files; it requires the distribution to own the imported package directory. It returns `UNVERIFIABLE` (and raises unless `allow_unverified=True`) for editable installs, missing `RECORD`, or a mismatching location. The runtime runs the check on each dependency execution and warns once per process when the install is unverifiable. Unlisted `__pycache__` bytecode is tolerated by default. Residual: an attacker who rewrites both a module and its `RECORD` defeats the check; same-uid write access to the installation is not blocked without an OS read-only view |
| TOCTOU between verification and use | NOT ENFORCED | Wired: `verify_codecell_files` runs before dependency provisioning and `verify_cache_entry` runs before a cached environment is reused, but a same-uid non-sandboxed process can still rewrite cache files or the codecell installation between verification and use. OS-enforced read-only requires #30 and the 0.4 container/namespace backend |

The configuration and integrity checks do not expand codecell's isolation:
user code still runs with the caller's uid and filesystem authority (section 1
and section 10 here, and `RUNTIME_CONTRACT.md` section 11). They add a
deployment-time sealed configuration and point-in-time detection of cache or
package tampering, not a prevention boundary against a same-uid attacker.


## 13. Admission control and concurrency limits (#54)

Status: implemented in `codecell.runtime._admission` and wired into both runtimes;
tests are CI-only and were not run locally. Admission control is an
**advisory** throughput and reservation mechanism. It is not a memory, CPU,
or disk quota, and it does not expand the isolation boundary in sections 1
and 10.

| Surface | Grade | Mechanism and residual |
|---|---|---|
| Concurrent execution and provisioning caps | ENFORCED (API) | One process-wide thread-safe gate in `codecell.runtime._admission` checks `max_concurrent`, weighted `capacity_units`, optional bounded queue (`max_queued`), and `wait_timeout` before workspace creation, lease acquisition, provisioning, or spawn. Refusal raises a picklable `AdmissionRejected` with `.reason` and `.estimated_units`; no process, workspace, lease, or cache entry is created. `max_provision` separately bounds concurrent dependency provisioning; its permit is acquired before workspace creation, so a provisioning refusal also creates no workspace. This is a per-process API cap: another process, a monkeypatched module, or a same-uid attacker can ignore it; it is not enforced by the OS |
| Sealed admission configuration | ENFORCED (API) | `configure_admission`/`get_admission_config` freeze `AdmissionConfig` after one snapshot of `CODECELL_*` variables and validate types/ranges in deterministic field order; a second configure call raises `ConfigurationSealedError`. Error messages preview at most 64 characters of a rejected value. Residual: a same-uid process can bypass a frozen dataclass with `object.__setattr__` or monkeypatch the module before startup |
| Payload-based reservation and EWMA adaptation | ADVISORY | The estimate uses ASCII-aware code length, stdin bytes, parsed requirement count, and finite positive timeout, then scales by a per-workload EWMA of measured/payload ratios. Overflow to a non-finite total is treated as infinite and rejected as `budget`, never as a free estimate; a payload above capacity is also `budget`, while a factor-driven estimate above capacity is clamped to `capacity_units` so a heavy class is serialized instead of locked out. It never resolves wheels or touches the network. Actual measured wall/CPU/RSS can exceed the reservation; `capacity_units` is an accounting bound, not a memory quota. Measurement defaults to a process-wide `RUSAGE_CHILDREN` delta taken from a post-provisioning baseline immediately before spawn (approximate under concurrency, provisioning children excluded) and falls back to wall time; pre-spawn failures feed no EWMA; hook/measurement failures are ignored so they never fail `execute()` |
| Memory, CPU, disk, and process-count bounds | NOT ENFORCED | Admission only limits concurrent codecell executions and provisions an advisory estimate. An admitted child can still consume unbounded memory, CPU, disk, and processes; hard per-process bounds require rlimits (#30) and the 0.4 container/namespace backend. `timeout` remains the only kill bound on execution time |
| Nested `execute()` inside an IPC tool callback | NOT ENFORCED (deadlock avoidance by rejection) | A nested call is a new admission request needing another slot; with `max_concurrent=1` or saturated slots it rejects (immediately or after `wait_timeout`) instead of deadlocking on the outer slot, because the hit is bounded by `wait_timeout`. Callers that nest execution must configure enough slots |

The admission limits protect against accidental concurrency and payload
floods from well-behaved callers (including LLM loops) inside one process.
They are not a security boundary against a same-uid or in-process attacker,
and they do not replace #30 resource limits.
