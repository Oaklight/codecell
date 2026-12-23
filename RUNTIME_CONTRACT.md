# Runtime contract: transport, semantics, and the wire protocol

Status: describes the protocol **as implemented on this branch (#21), on top of `master` after #35**
(`IpcSubprocessRuntime`, including the channel hardening merged in #20 and #23), and the invariants
every future backend must satisfy. Protocol v1, positional arguments and the result codec
shipped in 0.3.0 (#7); process-group cleanup and continuous `stderr` draining shipped in
0.3.0 (#5, #6). Frame integrity now comes from a **supervisor/executor process boundary**
(#21): the parent talks only to a trusted supervisor, while user code runs in an executor
child whose only channel to the supervisor is a data-only internal protocol. §8 lists what
changed and what remains for 0.4.0.

## 1. The division of responsibility

codecell is a **transport** for tool calls and an **owner** of the execution lifecycle.
Those are different things and the distinction is the whole contract.

### codecell owns (runtime side)

| Responsibility | Status (0.3.0-dev) |
|---|---|
| Spawning the execution processes | shipped: a trusted supervisor owns the host channel and spawns the executor that runs code (#21) |
| Framing and ordering of wire messages | shipped; host frames are written only by the supervisor; executor data frames are validated and translated (#21) |
| Terminal frame on every exception-based exit path | shipped (#17/#20): `BaseException` caught, `SystemExit` normalized mod 256 |
| Blocking until a tool call is answered | shipped |
| Capturing the code's `stdout`, returning `stdout`/`stderr`/`rc` | shipped; `stdout` streams in bounded `out` frames and the parent stops buffering at the cap (§3); user `stderr` is drained continuously (§3) |
| Time budget over tool calls | shipped: each call runs in a worker thread, so `timeout` fires during a slow tool; optional `max_tool_calls` and `tool_timeout` (§3.1) |
| Protocol versioning | shipped in 0.3.0 (#7): `protocol: 1` on every frame, mismatch rejected with an actionable error |
| Cancellation semantics | shipped in 0.3.0 (#6): group SIGTERM→SIGKILL on POSIX; on Windows the supervisor's Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) kills the executor tree with it when available, fallback direct child only |
| `stderr` drain | shipped in 0.3.0 (#5): bounded continuous drain, returned on every path |
| Process-group cleanup | shipped in 0.3.0 (#6) on POSIX; on Windows supervisor Job Object kills the executor tree when available, fallback direct child only |
| Result codec | shipped in 0.3.0 (#7): JSON plus tagged common types and a size limit; unencodable values raise `CodecError` |

Rows marked *shipped* in the 0.3.0-dev column are **not** in the released 0.2.1: on the
`v0.2.1` tag, `SystemExit` returns without a terminal frame (`rc=0, stdout=''`), the protocol
fds are plain 0/1, and `stderr` is discarded.

### The caller owns (semantic side)

- Which callables are exposed to the code — the namespace **is** the capability grant.
- Authorization, policy, rate limiting, and audit logging.
- Actually executing the tool.
- Mapping tool failures to user-facing messages.
- Retries, caching, and any other semantics above the wire.

Two invariants follow, and both are load-bearing:

1. **The runtime never interprets tool traffic.** It does not filter, authorize, cache,
   log, retry, or rewrite tool names, arguments, or results. It moves them.
2. **The caller never touches the wire.** It receives a call, applies semantics, and
   answers. It does not read or write protocol frames.

The second invariant is why "transport-only" does **not** mean "semantics-free about
lifecycle": a runtime that leaks processes, hangs on an undrained pipe, or lies about
how a cell ended has broken the contract just as badly as one that authorizes a tool
call. Lifecycle semantics belong to codecell; tool semantics belong to the caller.

## 2. What codecell will never do

- Inspect `kwargs` to decide whether a call is allowed.
- Add per-tool allow-lists, caching, or audit logging inside the runtime.
- Interpret a tool's return value beyond encoding it.
- Hide a tool failure by reporting success, or hide a success by reporting failure
  (0.2.1 violates this last one for non-JSON results — see §5).

If a feature needs any of these, it belongs in the caller, not in a backend.

## 3. Wire protocol (v1, with the #17 channel hardening on master)

Wire format v1 is the 0.3.0 protocol (#7). Every frame carries `protocol: 1`; a missing or
different version is rejected with an actionable error. The released 0.2.1 tag has no
version field, plain fds 0/1 as the protocol channel, no terminal frame on `SystemExit`, and
discarded `stderr`.

**Transport.** Newline-delimited UTF-8 JSON over the child's `stdin` (main → child) and
`stdout` (child → main). Exactly one JSON object per line, no pretty-printing. Frames are
encoded by `codecell.ipc._wire`: tool `args`, `kwargs` and result `value` use the codec in §5.

The **host protocol channel** is owned by the trusted supervisor process (#21). The
supervisor inherits the parent's protocol pipes on fds 0/1, relocates duplicates to the first
free descriptor at or above `min(256, max(3, RLIMIT_NOFILE // 2))` (256 under a normal
limit; 4 under `RLIMIT_NOFILE=8`), and points its fds 0/1 at `os.devnull`. If every candidate
in that range is occupied, it falls back to the original descriptor (a low fd); only the
fallback case brings the close-fd hazard back. The supervisor runs no user code. The
relocated host descriptors are non-inheritable (`os.dup2(..., inheritable=False)`), so a
spawned grandchild cannot acquire them through `close_fds=False`.

The supervisor starts a separate **executor** process (``codecell.ipc._ipc_executor``) with
`stdin/stdout/stderr=PIPE` and `close_fds=True`; the executor inherits only those pipes to
the supervisor, never the host protocol fds. On start the executor relocates its data pipes
above 256 and redirects its own fds 0/1 to `os.devnull` before running user code. It
communicates with the supervisor through a **data-only internal protocol** using a distinct
`"kind"` field (not the host `"type"`):

- executor -> supervisor: `out` (captured stdout text), `call` (tool name, args, kwargs),
  `final` (return code, in-band stderr/traceback tail);
- supervisor -> executor: `init` (tools and code), `result` (the host's result fields), and
  `eof` (the host stdin closed while a call was pending).

The supervisor validates every internal frame against its schema and version, ignores
malformed or host-shaped (`"type": ...`) frames written directly to the data channel, and is
the only process that writes host frames: `out`, `call`, and exactly one supervisor-built
`done`. A forged host `done` or `result` written by user code to any fd therefore never
becomes a host frame. `done.stdout` is still `""`; output travels in `out` frames.

The internal channel carries relayed call/result JSON payloads without decoding and
re-encoding codec tags; each side decodes them exactly once with `codecell.ipc._wire`. This
preserves the codec error paths in §4 (for example an unhashable tagged set argument is
still answered with `error_kind: "codec"` by the host).

On Linux the supervisor and executor call `prctl(PR_SET_DUMPABLE, 0)` (via `ctypes` with a
raw `syscall` fallback; the return value is checked and a Linux failure emits
`RuntimeWarning`): the supervisor so the same-uid executor cannot open
`/proc/<supervisor>/fd/<n>` and write to the host channel by path, and the executor so its
own descendants cannot open the executor's data fds.  For the duration of
`IpcSubprocessRuntime.execute()` the calling parent process is marked non-dumpable too
(`PR_SET_DUMPABLE=0`), using a process-wide lock and refcount and restoring the prior value
in `finally` (a failed set or restore warns and leaves the old value).  That closes the
same-uid `/proc/<parent>/fd` reopen path while the call runs; its side effect is that the
host process cannot write a core dump and cannot be ptrace/debugger-attached while any
execution in that process is running.  The parent is restored when the last concurrent or
nested call exits.  Remaining same-uid limits are stated honestly: the executor can signal
and kill the supervisor (or the parent) — the host then sees EOF/failure and never a forged
success; it can inspect its own `/proc/self` state; and on platforms without a dumpable
control (non-Linux) same-uid procfs/debug inspection of the supervisor or parent is not
claimed to be blocked.  A detached descendant that outlives `execute()` can access the
parent again after the dumpable state is restored, but the execution's protocol channel is
already closed; that residual belongs to the container backend.  The process separation is
the enforcement mechanism for host frame ownership; `PR_SET_DUMPABLE` closes the Linux
`/proc/<supervisor>` and `/proc/<parent>` reopen paths. This is not a sandbox: filesystem,
network, environment, resources, and signal authority between same-uid processes remain
those of the caller (see `THREAT_MODEL.md`).

On Windows the parent can signal only the direct child (the supervisor).  The supervisor
creates a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and puts itself in it before
spawning the executor (descendants inherit the job), or assigns the executor directly if
self-assignment fails, so killing the supervisor closes the job and terminates the executor
and its descendants; the supervisor also terminates the executor directly in its `finally`
path on normal exit.  If Job Object creation or assignment fails, the supervisor emits a
`RuntimeWarning` and falls back to direct-child-only termination, and executor descendants
may survive; `SubprocessRuntime` on Windows still terminates only its direct child.

Measured on the pre-#21 design (kept as regression context): newline-terminated junk through
`sys.__stdout__`, `io.open(1)`, or `os.write(1, ...)` was discarded; a cell closing fds 3–5
returned its output (the channel sat at 256/257); `sys._getframe()` and stub closure cells
reached `send_to_main`, and `/proc/<ppid>/fd/257` reopened the channel from a grandchild.
Under #21 the same attacks reach only the executor's internal data writer (or fail with
`OSError`), and the host sees only supervisor-built frames. Discarding remains line-based: a
write without a trailing newline coalesces with the next genuine internal frame, which is
then dropped and reported as an executor failure (§6) — a self-DoS, not forgery.

A cell that closes the executor's relocated **output** data descriptor (or both relocated
descriptors) cannot send its final frame: the executor exits with a bootstrap traceback and
the call is reported as a failure (the supervisor synthesizes the executor-exit failure
line; self-DoS, not forgery).  Closing only the relocated **input** descriptor is not a
terminal failure by itself: the executor can still send its final frame, and a tool call
made after the closure raises inside the cell (`return_code=1` with a traceback).  `print()`
remains the only supported output path — it is captured in the executor and relayed in
`out` frames (§3). `sys.stdout.write()` accepts `str` only; writing `bytes` raises `TypeError`
and does not disturb earlier output.

Per-call cost: each execution now spawns two interpreter processes (supervisor and
executor) instead of one, plus the internal pipe pair and stderr forwarder thread. The extra
cost is one Python interpreter start per `execute()` (order of tens of milliseconds on a
typical Linux host; not measured here, CI-only).

**Messages.** Four roles, in this order per execution:

| # | Direction | `type` | Fields | Meaning |
|---|---|---|---|---|
| 1 | main → child | `init` | `protocol`: integer; `tools`: object mapping tool name → docstring or `null`; `code`: string; optional additive fields: `env` (object of string → string), `cwd` (absolute directory string), `stdin` (base64 string of raw input bytes, at most `MAX_INPUT_BYTES`) | Start one execution. A legacy list of names is also accepted |
| 2 | child → main | `call` | `protocol`: integer; `tool`: string; `args`: array; `kwargs`: object | Execute this tool with these positional and keyword arguments. The child blocks immediately after sending |
| 3 | main → child | `result` | `protocol`: integer; `value`: any codec value **or** `error`: string; `error_kind`: `"codec"` when the failure is encoding | Exactly one answer per `call`; `value` and `error` are mutually exclusive |
| 4 | child → main | `done` | `protocol`: integer; `stdout`: string; `stderr`: string; `rc`: integer | The code finished (normally or by raising). Terminal message. A current child sends `stdout: ""` (output travels in `out` frames); a parent still accepts a non-empty `done.stdout` from an older child and appends it |

Additive frames and fields on protocol v1 (the protocol number is **not** bumped): the child
streams captured stdout as `{"type":"out","protocol":1,"data":"<text>"}` frames, any number,
between `init` and `done`, and always ahead of the `call` or `done` that follows the text
they hold. Each frame carries at most 8192 characters. The child sends at most
`MAX_OUTPUT_BYTES` + 1 UTF-8 bytes of stdout in total (a character cut by the limit becomes
U+FFFD, up to two bytes over) and drops the rest, so a program that prints without end cannot
grow either side without bound. An error `result` may add `error_type` and
`error_message` (§4). A peer that omits them still interoperates: the child falls back to the
plain `error` string, and the parent accepts a `done` that carries all of stdout. Because the
child bootstrap is always loaded from the parent's own package tree, the two sides of one
execution are the same version; the compatibility above covers hand-written peers and
custom transports.

**Ordering and lifecycle rules.**

- One `init` per execution. A terminal `done` is **guaranteed for every exit that unwinds
  through the interpreter** since #17: the bootstrap catches `BaseException`, so `SystemExit`
  and `KeyboardInterrupt` still produce a frame. Measured: `SystemExit(0)` → `rc=0`,
  `SystemExit(7)` → `rc=7`, `SystemExit(-1)` → `rc=255`, `SystemExit(300)` → `rc=44`,
  `SystemExit('bye')` → `rc=1` with `bye` on `stderr`, `KeyboardInterrupt` → `rc=130`;
  captured output survives in every case. Exits that bypass the interpreter are **not**
  covered: `os._exit(n)` and a fatal signal end the child without `done`; the parent reports
  both as a failure, with `os._exit(0)` mapped to `return_code=1` and a fatal signal as a
  negative `return_code` (§6).
- `call` and `result` strictly alternate. The child has no other source of input while
  blocked, so a runtime that does not answer stalls the cell. `args` and `kwargs` are
  codec-encoded by the child and decoded by the caller before `fn(*args, **kwargs)` runs.
- `done` is produced only by the supervisor when the executor reports `final`, or when the
  supervisor observes the executor exit without one (then it synthesizes the same failure
  `done` wording as the old single-child runtime). A process group killed on timeout sends
  nothing more; the main process reports `timed_out=True, return_code=-1` with the stdout
  and stderr received up to the kill (§6). An executor that exits without `final` (for
  example because it closed its relocated output descriptor) is a failure, never a success
  (§6).
- **Streaming and the output cap.** The parent appends `out` data into a buffer that keeps
  only what the 64 KiB cap can use, then applies `truncate()` once, so the marker semantics
  are unchanged. Memory held by the parent for stdout is bounded by the cap plus at most two bytes
  (the buffer counts UTF-8 bytes), not by how much the code prints. The reader thread also
  stops reading when 256 frames are queued, so a flooding child blocks on its pipe instead of
  growing the queue. The queue bound is 256 frames; each frame is bounded (an `out` frame
  carries at most 8192 characters, so up to about 48 KiB once JSON-escaped), but a frame is
  not cap-sized, so the queue is bounded by frame count, not by `MAX_OUTPUT_BYTES`. The
  supervisor's event queue uses the same 256-frame high-water backpressure in both its
  host and executor readers, and both readers bound each line before queueing (2 MiB for
  internal executor frames, `MAX_TOOL_VALUE_BYTES` + 64 KiB for host frames); an overlong
  line is discarded through its newline instead of being buffered. The child also keeps
  only the last `MAX_OUTPUT_BYTES` of `done.stderr`.
- Since #7 every frame carries `protocol: 1`, and a missing or different version is
  rejected: the child emits a terminal `done` with an actionable message when `init` is
  wrong, and the parent fails the call when a child frame is wrong. Calls from user threads
  are serialized by a child-side lock, so one `call` is outstanding at a time. There are
  still no message ids; a custom transport must not multiplex frames from multiple
  executions onto one stream.
- User `sys.stderr` is **not** redirected: writes go to the OS `stderr` pipe. Since #5 the
  parent drains that pipe continuously into a bounded buffer (the first 64 KiB) and merges it
  into `CodeResult.stderr` on every path — normal `done`, timeout, and crash/EOF. On a normal
  finish the drained bytes precede the in-band `done.stderr` (traceback or `SystemExit`
  message), preserving their relative order, with a newline between them when the drained
  text does not end with one. Bytes beyond the buffer are drained and discarded. The
  in-band tail is the part a reader needs, so it is kept whole: when the drained head and
  the tail together exceed 64 KiB, the head is clipped (followed by the truncation marker)
  to make room, and if the tail alone fills the cap the head is replaced by
  `[earlier stderr truncated]`. A flood of user `stderr` therefore cannot evict the
  traceback. The cap applies to the retained payload; the marker is outside it. Because the pipe is always
  read, a write of any size (measured: 1 MB) cannot stall the cell. The supervisor forwards
  the executor's stderr through an interruptible reader; after the executor exits it drains
  only bytes already readable for a bounded time (0.2 s) and stops, so a descendant that
  inherited the executor's stderr write end does not delay a normal return (on Windows
  pipes are not selectable, so the blocking forwarder is joined for 0.25 s). The 0.2.1
  behaviour was the opposite: `sys.stderr.write('hello')` then `print('ok')` returned
  `stderr=''`, and a write larger than the pipe buffer hung until the timeout.

### 3.1 Tool calls and the time budget

Each tool call runs in a **fresh worker thread** of the **main** process; the dispatch loop waits on
one event queue bounded by the overall `timeout` and the in-flight call's own deadline.

- `timeout` is a wall-clock bound over the whole execution **including** time spent inside a
  tool. When it expires during a call the child's process group is killed,
  `timed_out=True`, and `CodeResult.timeout_tool` names the in-flight tool (`None` when no
  call was in flight).
- **A running tool cannot be killed.** After a timeout, or after a `tool_timeout`, the tool
  thread is abandoned: it may run to completion, may keep holding its resources, and may
  have side effects after `execute()` has returned. `execute()` does not wait for it. A late
  result is discarded. Callers that need cancellation must make the tool itself cancellable.
- **Thread affinity.** The tool does not run on the thread that called `execute()`. The
  `contextvars` context of that thread is copied into each call (a copy per call; writes do
  not propagate back), so context variables such as request ids carry over. Thread-bound
  state does not: `threading.local` values, `sqlite3` connections created with the default
  `check_same_thread=True`, and `signal.signal` (main thread only) behave as in any other
  thread. A tool that needs such state must create or look it up inside the call.
- `max_tool_calls` (keyword-only, default `None`): calls beyond the limit get an error
  `result` with `error_type: "ToolCallLimit"` and are **not** executed. The child continues
  and decides what to do.
- `tool_timeout` (keyword-only, default `None`): per-call limit; it must be positive, and `0` or a negative value raises `ValueError`. On expiry the child gets an
  error `result` with `error_type: "ToolTimeout"` and continues; the thread is abandoned as
  above. The overall `timeout` still applies. Neither parameter changes behaviour when it is
  `None`. A tool exception message sent to the child is truncated to 4096 bytes.
- A `call` frame with a non-string `tool`, non-array `args` or non-object `kwargs` gets an
  error `result` with `error_type: "MalformedCall"`; it is no longer skipped, which used to
  leave the child blocked until the timeout. A second `call` while one is in flight cannot
  come from the stub (it holds a lock) and fails the execution as a protocol violation.
- Tool calls are still answered one at a time, in the order received.

### 3.2 Execution context: `env`, `cwd`, `workspace`, `stdin` (#9)

Both runtimes accept four keyword-only execution-context options.

- **`env: Mapping[str, str] | None = None`.** `None` copies only a platform
  allow-list from the caller's environment at call time: POSIX `PATH`, `HOME`,
  `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `USER`, `LOGNAME`; Windows
  (case-insensitive match, caller spelling kept) `Path`, `SYSTEMROOT`, `WINDIR`,
  `COMSPEC`, `PATHEXT`, `USERPROFILE`, `TEMP`, `TMP`, `SYSTEMDRIVE`. Only keys
  present are copied, so caller tokens and credentials are not forwarded.
  An explicit mapping replaces the default entirely (no merge); `{}` gives an
  empty environment. Callers restore the old inherited environment with
  `env=dict(os.environ)`. Names must be non-empty strings without `=` or NUL;
  values must be strings without NUL. A bad mapping raises `TypeError` or
  `ValueError` before any side effect (no workspace is created, no process
  starts). Because only allow-listed names are copied, a variable missing from
  the caller's environment (for example `PATH`) is missing in the child too.

  *Changelog note.* The default environment no longer carries `PYTHONPATH`,
  `VIRTUAL_ENV`, `LD_LIBRARY_PATH`, `SSL_CERT_FILE`, proxy variables
  (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, ...), `TZ`, or `TERM`. Pass what the
  code needs explicitly, for example
  `env={"PATH": os.environ["PATH"], "HTTPS_PROXY": "http://proxy:3128", "TZ": "UTC"}`,
  or copy chosen variables with
  `env={k: v for k, v in os.environ.items() if k in ("PATH", "PYTHONPATH", "VIRTUAL_ENV")}`,
  or `env=dict(os.environ)` for full inheritance (an explicit mapping replaces
  the default; it is never merged). The interpreter itself may add variables of its own to the
  child (for example `LC_CTYPE` under a C locale, `__CF_USER_TEXT_ENCODING` on
  macOS, `__PYVENV_LAUNCHER__` for a framework virtualenv).
- **`cwd: str | os.PathLike[str] | None = None`.** `None` inherits the caller's
  working directory. Relative paths resolve against the caller's directory at
  call time, with symlinks resolved first (`realpath` semantics, so `link/..`
  is the parent of the link target, as for the OS `chdir`); a missing or
  non-directory path raises `ValueError` before any process is spawned. `workspace` and `cwd` are mutually exclusive
  (`ValueError`).
- **`workspace: str | os.PathLike[str] | None = None`.** Creates the directory
  (including parents) if missing and uses it as the child's working directory;
  its contents persist after `execute()` returns. A path that cannot be
  created or is not a directory raises `ValueError` before spawning. All
  options are validated first and the directory is created last, so a call
  rejected for any other argument leaves no directory behind.
- **`stdin: str | bytes | None = None`.** Feeds data to the child's standard
  input and then EOF. `str` is encoded UTF-8; `bytes` pass verbatim
  (`bytearray` and `memoryview` are copied to `bytes`); `None`
  points stdin at `os.devnull` so reads return EOF immediately. Payloads are
  capped at `MAX_INPUT_BYTES` (1 MiB, matching `MAX_TOOL_VALUE_BYTES`); larger
  input raises `ValueError` before spawning. Write failures and blocked or
  ignored stdin never raise or hang `execute()`: the writer is bounded by
  `timeout` and joined/closed before return. `SIGPIPE` is blocked in the writer
  thread (POSIX), so a host that reset it to `SIG_DFL` is not killed when the
  child exits before reading; `EPIPE` ends the writer as a normal early exit.

**`SubprocessRuntime`.** `Popen` receives `env`, `cwd`, and
`stdin=PIPE|DEVNULL` directly. Stdin bytes are written by a `_StdinWriter`
thread on a duplicated raw descriptor in non-blocking mode, in chunks of at
most 16 KiB with the stop event checked between chunks, and the descriptor is
always closed; the thread is stopped and joined after process teardown.
Limitation: where `os.set_blocking` does not work on pipes (Windows, some
Python builds) a write can block inside the kernel and the stop event is not
seen. On Windows, teardown then closes the write end from the stopping thread
after the join times out; closing the handle from another thread makes the
pending `WriteFile` fail with an error, which ends the writer. On POSIX nothing
is closed from another thread (the descriptor number could be reused); the
blocked write ends with `EPIPE` once the child's group is gone. This is best effort and
is not exercised by Linux development testing; the writer is a daemon thread
that holds no other resource, so in the worst case it outlives `execute()`
until the child's pipe is torn down with the process group or job. The Linux
`posix_spawn` fast path passes the resolved `env`
mapping as its environment and uses file actions: `DUP2` of a pipe read end for
`stdin` bytes (or `os.devnull` for `None`) onto fd 0. It has no directory-change
action, so a non-`None` `cwd`/`workspace` always makes it return `None` and fall
back to `Popen`; the fast path stays in use for default calls and for
`env`/`stdin` without a directory change. Tests that monkeypatch
`_posix_spawn_session` to force the fallback pass `lambda *args, **kwargs: None`.
Setup after the spawn (descriptor duplication, drain threads, pidfd pin, waiter,
stdin writer) runs inside the teardown scope, so a failure there kills the child
group and closes every descriptor.

**`IpcSubprocessRuntime`.** The caller spawns the supervisor with the
platform allow-list environment and the caller's cwd; the user-code environment
and directory apply to the **executor** process. The host `init` frame carries
`env` (mapping), optional `cwd` (absolute), and optional `stdin` (base64 of the
encoded bytes). The supervisor validates `env` with the same rules as the
parent (a malformed `env` fails the init: one `done` frame with `rc` 1 and an
error naming `env`, never a silent fallback to the allow-list), starts the
executor with `env=` and `cwd=` (`ValueError` from the spawn is reported like
`OSError`), and forwards `stdin` in the internal `init` frame. The `init` line
is read with a bound of base64 of `MAX_INPUT_BYTES` plus 16 MiB of code, tool
docstring, and environment overhead in the supervisor and the executor; a
longer line is refused with a `done` (`rc` 1, "init frame exceeds ...") instead
of being buffered. The
executor decodes it and points its own fd 0 at a temporary file (closed right
after `dup2`; no extra inherited handle on any platform) before running user code. This
gives user stdin a data path separate from both the host protocol channel and
the executor's relocated internal protocol descriptors, without any extra
inherited handle on Windows; an empty payload yields EOF and `None` leaves fd 0
on `os.devnull`. On Windows fd 0 is switched to binary mode so bytes are not
newline-translated. One launcher (`_launcher_command`) starts both the
supervisor and the executor. It removes cwd entries from `sys.path`, imports
everything `main()` needs (`ctypes`, `resource` or `msvcrt`, `codecell.runtime._runtime`)
before any other code runs, and only then calls `main`, so a workspace
containing a shadowing `codecell`, `ctypes`, or `resource` module cannot break
or hijack either process. The executor restores the original `sys.path`
right before it executes user code; nothing is added to it, so the package root
is importable by user code only if it was on the path to begin with. The
supervisor runs no user code and keeps the filtered path. Existing protocol-isolation guarantees
(§3) are unchanged: user stdin is never the protocol channel.

## 4. Errors on the wire

A `result` with `error` is the only in-band failure channel. The child turns it into
`codecell.ToolError` (a `RuntimeError` subclass, so `except RuntimeError` keeps working) with
attributes `.tool`, `.error_type` and `.message`; `str()` is
`"Tool <name> failed: <ErrType>: <message>"`. The error `result` may carry `error_type` and
`error_message` in addition to `error` (`error` keeps its `"<Type>: <message>"` form for
older readers). Without `error_type` the child uses the whole `error` string as the message
and `.error_type` is `None`. Runtime-generated types are `ToolTimeout`, `ToolCallLimit` and
`MalformedCall`. The exception is when `error_kind` is `"codec"`: that
becomes `CodecError` (a `TypeError`) carrying the codec message, so a successful call whose
value cannot cross the wire is not reported as a tool failure.

| Cause | `result.error` | Code sees |
|---|---|---|
| Tool raised | `"<ExceptionType>: <message>"`, plus `error_type`, `error_message` | `ToolError` (`RuntimeError`) |
| `tool_timeout` exceeded, `max_tool_calls` exceeded, malformed `call` frame | `"<Marker>: ..."`, plus `error_type` = `ToolTimeout` / `ToolCallLimit` / `MalformedCall` | `ToolError` (`RuntimeError`) |
| A `call` names something not in the namespace | `"Unknown tool: <name>"` | Unreachable from user code: an unbound name is a plain `NameError` in the child before any IPC happens. The dispatcher keeps this as a defensive path |
| Tool returned an unencodable value | `"cannot encode <T> on the wire; ..."` | `CodecError` — the call succeeded; its value has no wire representation |
| Tool returned a value over the size limit | `"encoded payload is N bytes, limit is ..."` | `CodecError` |
| Tool **arguments** cannot be encoded | no frame is sent | `CodecError` in the child before the call reaches the caller; surfaces as a child-side traceback (`return_code=1`) |
| A `call` frame whose tagged values fail to decode in the main process | `"tool arguments could not be decoded: ..."` with `error_kind: "codec"` | `CodecError` at the call site. The frame is answered, never dropped: the child is blocked waiting for the reply |

## 5. Result codec

`codecell.ipc._wire` encodes both directions, so a value sent by the child and returned by the
caller round-trips to the same type.

- JSON-native values pass through: `str`, `int`, `float`, `bool`, `None`, lists, and
  dicts. Tuples are encoded as arrays and arrive as lists; dicts with non-string keys are
  converted by JSON.
- Tagged values use a reserved `{"$codecell": <tag>, "value": ...}` object:
  `datetime`/`date`/`time` → ISO 8601; `timedelta` → `[days, seconds, microseconds]` (exact); `Decimal`, `UUID`, `Path` →
  string; `set`/`frozenset` → a list sorted by `repr` (deterministic for the same set);
  `bytes`/`bytearray` → base64. A user dict that carries the reserved `$codecell` key is wrapped as a `dict` tag on encode and rebuilt on decode, so it arrives as the same dict and never as a tagged value.
- Values JSON cannot represent (a non-string key such as a tuple, a circular reference, an integer over the interpreter's digit limit, over-deep nesting) also raise `CodecError`, in both directions.
- Anything else raises `CodecError`, a `TypeError` subclass exported as
  `codecell.CodecError`, with the type name and the supported alternatives. It is never
  reported as "tool failed".
- Both tool arguments and tool results are limited to `MAX_TOOL_VALUE_BYTES` (1 MiB) of
  encoded JSON. The limit is configurable at the codec boundary
  (`_wire.dumps(value, max_bytes=...)`); exceeding it raises `CodecError`.
- The returned `stdout`/`stderr` strings are separately truncated to 64 KiB per stream in
  the main process. For `stdout` the parent stops buffering past the cap while receiving
  (§3); `stderr` is capped by its drain buffer.

## 6. Failure modes as the caller sees them

| Situation | `CodeResult` |
|---|---|
| Code ran and returned | `return_code=0`, `timed_out=False` |
| Code raised | `return_code=1`, traceback in `stderr` (inside `done`) |
| Timeout | `timed_out=True`, `return_code=-1`. Both runtimes return the `stdout` and `stderr` received before the kill. For `IpcSubprocessRuntime` the `stdout` is what the child had streamed as `out` frames; text the child still held in its buffer (printed without a newline and under 8 KiB, not yet flushed) is lost. `timeout_tool` names an in-flight tool, whose thread may still be running (§3.1) |
| Timeout during a tool call | as above, `timeout_tool=<name>`; the tool is **not** stopped |
| Code raised `SystemExit(n)` | `return_code = n % 256` (`0` for `None`); captured output kept; no traceback. `SystemExit('msg')` → `return_code=1` with `msg` on `stderr` |
| Child exits without `done` (`os._exit(n)`, EOF) | Failure: `return_code = n`, or `1` when `n` is `0`; `stderr` ends with `Child process exited with status <n> without sending a result`. `os._exit(0)` is therefore **no longer** reported as success (this fixes the former `rc=0, stdout=''` ambiguity). `stdout` is what was streamed before the exit; text still in the child's unflushed buffer is lost |
| Fatal signal | `return_code` is the **negative** signal number (`-15` `SIGTERM`, `-9` `SIGKILL`), not a 0–255 exit status; `stderr` ends with `Child process was killed by signal <n> (<NAME>) without sending a result`; streamed `stdout` is kept. `SIGHUP` yields `-1`, which collides with the timeout sentinel — disambiguate with `timed_out` |
| Write to the child's stdin fails (`BrokenPipeError`, `OSError`) | Failure `CodeResult` (non-zero `return_code`, message naming the error and the child's exit); `execute()` does not raise and teardown still runs. A genuine `done` already queued from the child wins over the synthetic failure, also when the child ends without EOF being seen |
| User `stdin` is ignored, blocked, or the child exits early | Never raises or hangs: `CodeResult` comes from the execution/timeout path. The writer is stopped and joined during teardown; in IPC the payload is a bounded temp file on the executor's fd 0, not a stream whose writer could stall |
| Channel destroyed (the cell closed the executor's relocated output fd, or both relocated fds) | `return_code=1`, executor bootstrap traceback and the supervisor's executor-exit failure line in `stderr`; stdout streamed before the closure is kept. Closing only the relocated input fd is not itself a terminal failure; a pending or later tool call raises in the cell (`return_code=1`) |
| Protocol mismatch | `return_code=1`; the child's actionable `done.stderr` when `init` is wrong, or `"Protocol mismatch: child sent ..., expected 1"` when a child frame is wrong |
| Malformed frame, newline-terminated | ignored when it is not a JSON object; a JSON object with a wrong or missing `protocol` fails the call as a protocol mismatch |
| Malformed frame without a trailing newline | coalesces with the genuine `done` line, which is then dropped; the call ends at EOF as a failure (§6, child exit without `done`); stdout streamed earlier is kept. Measured before streaming, not re-measured |
| Tool failed | `return_code=1`, `ToolError` traceback in `stderr` |
| Descendant keeps the child's `stdout`/`stderr` open after the child exits | `SubprocessRuntime` follows the child's own exit instead of waiting for pipe EOF, kills the child's group, then reads what the pipe already holds through bounded buffers. An in-group descendant holding a pipe no longer turns a normal return into `timed_out=True`; an escaped descendant holding it open does not stall the call past the short drain wait (`_DRAIN_GRACE_SECONDS`). Non-UTF-8 bytes on either pipe decode to U+FFFD instead of raising |
| Tool result unencodable | `CodecError` at the call site; uncaught, `return_code=1` with its traceback |

A caller must treat `timed_out=True` as "the wrapper gave up", not "the work stopped":
0.3.0 kills the process group on POSIX (#6). On Windows only the direct child (the
supervisor) is signalled; the supervisor's Job Object with
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` kills the executor and its descendants when available,
and if Job Object creation failed (fallback after a warning) grandchildren may survive. A
tool call that was running in the main process is not killed at all (§3.1).

## 7. Backend compliance checklist

A new backend (`ContainerRuntime`, Wasm, remote sandbox) is contract-compliant when it:

- [ ] Implements the four message roles with the same field names and directions.
- [ ] Performs a version handshake and rejects an unknown protocol version with an
      actionable error (protocol v1 does this).
- [ ] Round-trips the documented codec types, or rejects an unencodable argument or result
      with a distinct codec error — never as a tool failure.
- [ ] Serializes concurrent tool calls, or rejects them with a clear error.
- [x] Makes the host protocol channel **unreachable**, not merely hidden: the writer lives
      in a separate supervisor process and the executor inherits only a data-only internal
      pipe (with `close_fds=True`); Linux marks the supervisor, the executor, and the
      calling parent (for the duration of `execute()`, refcounted and restored) non-dumpable
      so same-uid `/proc/<supervisor>/fd` and `/proc/<parent>/fd` reopening is denied.
      Residual same-uid limits (signalling the supervisor/parent, non-Linux debugger access,
      Windows Job Object API failure) are documented in §3 and `THREAT_MODEL.md`.
- [ ] Guarantees a terminal `done` frame on every exception-based exit path, including
      `SystemExit` and `KeyboardInterrupt`, and documents which exits still bypass it
      (`os._exit`, fatal signals, the executor closing its relocated output descriptor). An exit without `done` is reported
      as a failure.
- [ ] Preserves strict `call` → `result` alternation and blocks the code until answered.
- [ ] Distinguishes "code finished" (`done`) from "transport died" (EOF/exit) and
      reports both accurately — including `os._exit(0)`, which `IpcSubprocessRuntime` now
      reports as a failure.
- [ ] Implements cancellation as a lifecycle operation with defined semantics for
      in-flight calls, and terminates the whole process/container tree.
- [ ] Never interprets tool semantics (no filtering, authorization, caching, logging).
- [ ] Bounds the caller's stdout and stderr buffers, and the frame queue (256 frames, each
      frame bounded), with ceilings that do not depend on how much the executed code writes.
- [ ] Drains both child streams continuously, so neither pipe can backpressure the child.
- [ ] Truncates returned output consistently (64 KiB per stream).
- [ ] Keeps failures and successes distinct in both directions: a tool failure never
      arrives as a value, and a successful value never arrives as a failure (the defect
      #7 fixes).
- [ ] Propagates tool errors verbatim as `result.error` strings, with `error_type` and
      `error_message` as additive fields.
- [ ] Documents what happens to a tool that is still running when a time limit expires.
- [ ] Carries no state across executions: no module cache, variable, or namespace
      survives into the next call.
- [ ] Reports `rc`, `stdout`, `stderr`, and `timed_out` without deciding whether the
      outcome is acceptable.
- [ ] Documents any capability the channel adds or removes relative to the subprocess
      backend.

## 8. What changes in this document

### Already shipped on master

| Change | Issue | Effect on this document |
|---|---|---|
| Protocol channel hardening and terminal frame | #17 / #20 / #23 | §3 moved from gap to **hardened** for fd handles and `BaseException`; full enforcement was left to #21 (implemented below). The `/proc/<pid>/fd` reopen vector was the listed open residual |
| Process-group kill on timeout/cancellation | #6 | Cancellation semantics are a defined lifecycle operation (§6, §7): group SIGTERM→SIGKILL on POSIX; on Windows the supervisor's Job Object kills the executor tree with it when available, else direct child only |
| Continuous `stderr` drain | #5 | §3's `stderr` caveat becomes a guarantee: bounded buffer, returned on normal, timeout, and crash paths |
| Protocol v1, positional args, codec, `__name__`, call lock | #7 | §3 is v1 with a version field on every frame; §4/§5 define `CodecError` and the tagged codec; concurrency is serialized by the child |
| Bash backend and namespace stub removal | #8 | One tool-call path remains: `IpcSubprocessRuntime`. `SubprocessRuntime` rejects `namespace` with a clear error; `codecell.bash` no longer exists |

### Implemented on this branch (#21)

| Change | Issue | Effect on this document |
|---|---|---|
| Supervisor/executor split | #21 | §3 now names the process boundary: host frames are constructed only by the supervisor; executor user code has no host protocol fd and speaks a data-only internal `kind` protocol; Linux marks supervisor, executor, and the calling parent (for the duration of `execute()`, refcounted and restored) non-dumpable; Windows uses a supervisor-owned `KILL_ON_JOB_CLOSE` Job Object for the executor tree; both supervisor readers bound line length and apply 256-frame backpressure. Attacks from the pre-#21 evidence (frame walking, closure cells, `/proc` fd reopen) reach only the internal channel or fail |

### Implemented on this branch (#9)

| Change | Issue | Effect on this document |
|---|---|---|
| Execution context options | #9 | §3.2 and the `init` frame row add `env`, `cwd`, `workspace`, and `stdin`: safe allow-list environment by default, validated directory/workspace resolution before spawn, bounded stdin; `SubprocessRuntime` feeds stdin on a pipe/devnull via `Popen` or `posix_spawn` file actions, and `IpcSubprocessRuntime` carries stdin in the init frame into a temp file on the executor's fd 0 with no protocol-channel overlap |

### Remaining 0.3.0 work

| Change | Issue | Effect on this document |
|---|---|---|
| Transport/Protocol split | #10 | The four roles move behind an explicit `Protocol` object; the wire stays as specified here |
| Container backend | 0.4.0 | First backend that must pass the §7 checklist under a hostile-code threat model (same-uid signals/procfs and resource limits still need the container) |

## 9. Relation to ToolRegistry

ToolRegistry implements `registry.invoke()` as the canonical semantic handler. The
contract here is what codecell guarantees *to* such a caller: framed, ordered,
blocking tool calls and an honest execution result. `registry.invoke()` is what the
caller provides *back*: authorization, logging, execution, and error mapping. Neither
side reaches across the wire.

### 0.4.0

| Change | Issue | Effect on this document |
|---|---|---|
| Frame integrity across a shared interpreter | #21 | Implemented: supervisor/executor split, data-only internal channel, host frames built only by the supervisor, Linux non-dumpable (supervisor, executor, and calling parent during `execute()`), Windows Job Object with fallback, bounded supervisor queues. Residual same-uid kill/parent-proc after restore, non-Linux dumpable gaps, and Windows Job Object API failure are documented in §3 |

## 10. Dependency environments (epic #43, #45)

This section covers `codecell.deps._deps_env` (`EnvironmentCache`). It does not
change the execution contract in §2–§7. codecell provisions disposable virtual
environments for caller-declared dependencies and never modifies the host
interpreter or its site-packages.

### Configuration and immutability

- `EnvironmentCache` takes the frozen `DepsConfig` at construction and keeps
  it. It exposes read-only properties (`config`, `cache_root`, and internal
  `_config`) and no setters. Raw `OSError` during construction is mapped to
  `DependencyError` (`reason="cache-init-failed"`). Constructor test seams
  (`time_fn`, `wheel_source`, `command_runner`, lock/lease timings, unzip
  limits) are keyword-only and documented on the class.
- Environment variables are read once by `_deps_integrity.load_config` (#47),
  not by `EnvironmentCache`. `config.cache_dir` overrides the default root.
- Default cache root: `$XDG_CACHE_HOME/codecell` or `~/.cache/codecell` on
  Linux (also used for other POSIX systems); `~/Library/Caches/codecell` on
  macOS; `%LOCALAPPDATA%\codecell\Cache` on Windows. `load_config` resolves
  this default once from its environment snapshot and stores the absolute path
  in the sealed `DepsConfig`; later environment changes cannot move it. A bare
  `DepsConfig(cache_dir=None)` constructed outside `load_config` still falls
  back to the default root at `EnvironmentCache` construction only.

### Cache layout and permissions

- Key: the entry directory name `<key>` is the first 24 hex characters of the
  SHA-256 of the JSON-encoded key inputs; the manifest keeps the full 64-hex
  digest. Key inputs have `format_version` (`2`), runtime facts from the
  running interpreter (`implementation`, full `python` version, normalised
  `platform`, `abi` from `SOABI`/cache tag, `libc` from `platform.libc_ver()`,
  `free_threaded` for CPython, `pypy_abi` for PyPy, `pip_version`),
  `ResolvedSet.spec_hash()` and `wheel_digests` (a SHA-256 over the sorted
  wheel name/version/filename/sha256 lines). `_key_inputs` rejects a resolved
  set whose implementation, Python major.minor or normalised platform differs
  from the running interpreter, or whose wheel filenames have no tag supported
  by the running interpreter (`DependencyError`,
  `reason="interpreter-mismatch"`).
- Layout: `<root>/envs/<key>/venv/`, `<root>/envs/<key>/manifest.json`,
  `<root>/envs/<key>/building` (build marker until publish),
  `<root>/envs/<key>/inuse/<pid>-<token>` (transient lease markers),
  `<root>/locks/<key>.lock`, `<root>/tmp/build-<key>-*/` (temporary wheel
  download area), `<root>/manifests/<key>.json` (cache-side manifest index,
  §14.2), `<root>/last_sweep`.
- On POSIX the root, the fixed layout directories (`envs/`, `tmp/`, `locks/`,
  `manifests/`) and every ancestor below the user's home boundary must be real
  directories (not symlinks), owned by the effective uid, and not group- or
  world-writable (`st_mode & 0o022 == 0`). `EnvironmentCache` construction
  validates existing layout directories before creating anything and creates
  missing ones `0700` with the shared `check_cache_root`/`secure_mkdir` policy
  used by manifest-index writes, so a symlinked `manifests/` is refused before
  provisioning rather than failing after work. Failures surface as
  `IntegrityError` (a `DependencyError`) with reasons such as `symlink`,
  `permissions`, `owner`, `not_directory`, or `missing`.
- A configured `wheelhouse` that exists is refused the same way on POSIX: it
  must not be a symlink or non-directory (`wheelhouse-invalid`), must be owned
  by the effective uid (`wheelhouse-owner`) and must not be group- or
  world-writable (`wheelhouse-permissions`). A missing wheelhouse is not
  refused at construction; fetching from it fails with `wheel-missing` (or
  `OfflineMiss` offline).
- On Windows the POSIX owner/mode checks do not apply (owner/mode bits are
  not meaningful there); the root must still be a real directory. Directory
  ACLs are left to the deployment.

### Entry manifest

`manifest.json` uses the canonical entry-manifest API from `_deps_integrity`
(see §11.3; the cache owner does not define a separate format). Publish removes
the `building` marker first, then calls `write_entry_manifest(entry_dir,
key=<full key>, extra={...})`; because the canonical writer scans every path
except `manifest.json`, the marker must be gone before hashing. `created` and
`last_used` are then stamped from the cache clock (`time_fn`) by reading the
canonical manifest and atomically replacing it, so injected clocks stay
deterministic for TTLs; the canonical `files` list is unchanged. Venvs are not
relocatable, so the venv is built directly at its final path `envs/<key>/venv`
under the per-key lock; entry-point script shebangs and `activate` scripts
therefore contain the final interpreter path. Wheel-provided scripts work
because paths are final; `python -m` is always safe. Extra top-level keys are
`version` (`1`), `key_inputs` (`format_version`, `implementation`, `python`,
`platform`, `abi`, `libc`, `pip_version`, `spec_hash`, `wheel_digests`),
`interpreter` (relative path), and `wheels` (name, version, filename, sha256).
Canonical fields are `format` (`1`), `created`, `last_used`, `key` (full
64-hex digest whose first 24 characters name the directory), and `files`.
`files` lists every regular file and symlink below the entry except the root
`manifest.json`, including bytecode, sorted by POSIX-style relative path.
Regular files carry `sha256` and `size`; symlinks carry only `symlink` holding
the relative target when it stays inside the entry or `"external"` for
absolute/escaping targets (never the raw absolute path).
`read_entry_manifest` validates strictly and non-finite timestamps invalidate
an entry. Manifest write/replace failures raise `DependencyError`
(`reason="manifest-write-failed"`), including canonical tree/write
`IntegrityError` during publish. `verify_cache_entry` checks the list
(§11.3).

### Provisioning (atomic, wheel-only)

1. A cache hit requires a valid canonical manifest whose full key is recomputed
   from `key_inputs`, whose 24-hex prefix matches the directory name, an
   existing interpreter, and neither TTL expired. Before reuse the entry is
   verified with `verify_cache_entry` (re-hashing the whole tree on every
   unleased hit; point-in-time), then `last_used` is updated via
   `touch_entry_manifest`. On `IntegrityError` the entry is discarded and
   rebuilt once; if verification still fails after the rebuild,
   `DependencyError` is raised with `reason="integrity-failed"`. Entries with
   a live lease skip re-verification on hit because their transient `inuse/`
   markers are inside the entry; a new lease verifies before its marker is
   written.
2. A miss in offline mode requires every wheel to exist in
   `config.wheelhouse`; otherwise `OfflineMiss` is raised before any fetch or
   network attempt. Offline mode ignores an injected `WheelSource` and uses
   only `config.wheelhouse`.
3. Wheels are fetched through the injectable `WheelSource` protocol
   (`fetch(wheel, dest_dir, *, timeout=None, max_bytes=None) -> local path`).
   The remaining run deadline and remaining download-byte budget are passed to
   each fetch; the default source copies from `config.wheelhouse` while
   enforcing both, and the caller enforces them again after fetch. Online
   with no configured wheelhouse, the default source is `NetworkWheelSource`
   (wired in §14), which validates the wheel URL with the resolver's shared
   fetch-URL policy, enforces the remaining deadline and byte budget while
   reading, verifies the required SHA-256, and publishes the file atomically;
   it is never selected in offline mode. Every fetched wheel must
   carry a valid 64-character lowercase hex `sha256`: an empty digest raises
   `DependencyError` (`reason="no_digest"`), any malformed value raises
   `DependencyError` (`reason="bad_digest"`), and the fetched file's SHA-256
   must match (`reason="wheel-hash-mismatch"`). Digests are part of the key
   inputs (`wheel_digests`).
4. Budgets are enforced: package count, download bytes (including during
   fetch), unpacked wheel bytes (pre-checked from zip metadata and enforced
   while extracting), and one total wall-clock deadline from
   `Budgets.install_timeout` covering fetch, venv creation, pip probe, pip
   install and unzip fallback (`BudgetExceeded`, `reason="timeout"`). The
   unzip fallback also caps the total member count (`max_zip_members`
   constructor keyword, default 20000; `BudgetExceeded`,
   `reason="member-count"`) and each member's compression ratio
   (`max_compression_ratio`, default 200; `DependencyError`,
   `reason="compression-ratio"`).
5. The venv is created directly at its final path `envs/<key>/venv` under the
   per-key lock, after writing a `building` marker file in `envs/<key>/`, with
   the stdlib `venv` module (with pip). Subprocesses run with `-I`, `cwd` set
   to the build staging directory, and a minimal scrubbed environment that
   omits `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `VIRTUAL_ENV` and
   `PIP_*`. If `ensurepip` is unavailable (for example Debian system Python),
   the error names the missing `python3-venv` package.
6. A pip probe reports absent pip only for a known "no module named pip"
   failure; any other probe failure raises `DependencyError`
   (`reason="pip-probe-failed"`) instead of falling back silently. Wheels are
   installed inside the venv with `pip --isolated install --no-index --no-deps
   --only-binary=:all: --find-links <staging wheels>` and no cache. If pip is
   absent, wheels are unpacked into the venv's site-packages: wheel `Tag`
   metadata must match the running interpreter (`reason="incompatible-wheel"`),
   `Root-Is-Purelib` selects purelib or platlib for top-level files while
   `.data/purelib`/`.data/platlib` map to their own scheme roots, member names
   are validated (relative, no `..`, absolute path, drive letter, backslash or
   NUL; only the `purelib`/`platlib`/`scripts`/`data`/`headers` `.data`
   schemes; no target named `pyvenv.cfg` or `bin/python*`/`Scripts/python*`),
   symlink and special-file members are refused, every target must not already
   exist or be a symlink (file/directory collisions raise `unsafe-wheel`),
   parent directories are created without following symlinks, `realpath`
   containment of the parent against the venv root is checked, and files are
   opened `O_NOFOLLOW|O_CREAT|O_EXCL` on POSIX (`O_CREAT|O_EXCL` elsewhere).
   The fallback rewrites `#!python` shebangs in `.data/scripts`, generates
   `console_scripts` launchers only from dist-info directories extracted by
   this install (refusing duplicate script names across wheels), and writes
   `INSTALLER` (`codecell`) and `RECORD` with SHA-256 hashes. Package code is
   never executed at install time; `.pth` files are executed by Python's
   `site` module at interpreter startup (including `import` lines), so wheels
   in this fallback are trusted like pip-installed wheels. (`zipfile`
   truncates member names at NUL while reading; `_zip_member_parts` also
   rejects NUL defensively.)
7. A per-key lock file (`O_CREAT|O_EXCL`, created mode `0600`, carrying pid,
   host, timestamp and token) makes provisioning exclusive. A held lock
   refreshes its file mtime from a heartbeat thread during long builds; stale
   locks (older than `lock_stale_seconds`, default 600 s, not fresh by mtime,
   and not owned by a live pid on the same host) are broken with an atomic
   rename. An empty/corrupt lock file falls back to mtime age; waiters use a
   short bounded sleep and a timeout greater than the stale threshold.
   Concurrent callers wait for the winner and reuse the finished entry. Locks
   do not use `fcntl`; lock I/O errors raise `DependencyError`
   (`reason="cache-lock-error"`).
8. On success the `building` marker is removed and then the canonical manifest
   is written with `write_entry_manifest` (publish); an entry without a valid
   manifest is treated as a miss. Readers and sweep ignore entries
   that contain a `building` marker; a leftover directory whose marker is
   older than `lock_stale_seconds` is an orphan and is removed by sweep or the
   next provisioning run. On any failure after the entry directory is created
   (including `KeyboardInterrupt`) the whole entry directory is removed; no
   partial entry is left. Removal failures raise `DependencyError`
   (`reason="cache-remove-failed"`) and failed removals are never counted as
   removed; `rmtree` uses `onexc` on Python 3.12+ and `onerror` before. Only
   the temporary wheel download area stays under `<root>/tmp/build-<key>-*/`
   and is always removed in a `finally` block.

### TTL, size cap and sweep

- Defaults: per-entry idle TTL 24 h, total-cache absolute TTL 7 days from
  creation, size cap 2 GiB, sweep interval 1 h.
- An entry survives only while **both** clocks hold:
  `now - last_used <= entry_idle_ttl` and `now - created <= cache_ttl`.
  Expired entries are removed; then remaining entries are evicted
  oldest-first (by `last_used`) until the total size (entries, busy entries,
  `<root>/tmp`, and `<root>/manifests`) is under `cache_max_bytes`. If
  manifest-index files alone keep the cache over the cap, the oldest regular
  `*.json` files in `manifests/` are unlinked after environment eviction.
- A busy entry (its lock file is held by an active run) is never deleted.
- Entries containing a `building` marker are ignored by sweep and readers
  until the marker is older than `lock_stale_seconds`; then they are treated
  as orphans and removed.
- `sweep(force=False)` is synchronous and runs at construction and before
  provisioning, throttled by `<root>/last_sweep` to at most once per
  `sweep_interval`; `force=True` bypasses the throttle for tests. A
  future-dated `last_sweep` is treated as due. Sweep also collects orphan
  `tmp/build-*` trees older than the stale threshold (under that key's lock
  when the directory carries a key), stale `.sweep-*.tmp` files and stale
  `locks/*.lock` files; the returned count includes entries and orphans
  removed. Failure to write `last_sweep` emits `RuntimeWarning` and does not
  fail the sweep. A failed removal raises `cache-remove-failed` and is not
  counted. There is no background thread other than lock/lease heartbeats.
  The clock is injectable (`time_fn`, default `time.time`).

### Leases

- The per-key lock is released before user code runs, so `lease_for(resolved)`
  returns a `Lease` context manager object whose `interpreter` attribute is
  the interpreter path. On entry it writes `<entry>/inuse/<pid>-<token>` and
  starts a daemon heartbeat thread that touches the marker mtime every
  `lease_heartbeat` seconds (constructor keyword, default 30). `__enter__`
  returns the lease; `__exit__` and `release()` (idempotent) stop and join the
  thread and remove the marker. If attaching fails partway, `_attach` removes
  the partial marker and empty `inuse/` directory; `lease_for` releases the
  lease if `_ensure_entry` fails after attaching.
- A marker is stale when it is older than `lease_stale_seconds` (constructor
  keyword, default 180) and either its recorded pid is dead on the same host
  or it has no verifiable live local pid (no heartbeat). Stale markers are
  pruned. Leases are not recorded in `manifest.json`.
- Sweep, the hit-path expiry rebuild and size-cap eviction never remove an
  entry with a live lease. An expired but leased entry is reused as-is and
  evicted only after the lease ends; a corrupt/missing entry that is leased
  raises `DependencyError` (`reason="entry-leased"`) instead of being rebuilt.
- `interpreter_for(resolved)` provisions or reuses an entry and takes no
  lease; the entry can be evicted after it returns. Use `lease_for` while user
  code needs the interpreter.

### Platform verification status

Linux is verified in development and CI. The code uses portable paths,
`venv/Scripts/python.exe` on Windows vs `venv/bin/python` elsewhere, and
lock files in place of `fcntl`; it makes no symlink assumptions beyond
recording them in the manifest. macOS and Windows behaviour is written but
**unverified** in this change; it is expected to be covered by
`verify-published`. The resolver (#44), sealed config loading and integrity
verification (#47), and the networked wheel source are wired in their own
issues.


## 11. Dependency environments: configuration and integrity

Status: the configuration and integrity module `codecell.deps._deps_integrity` is
implemented for epic #43 / #47 and is wired into the runtime in §14. The
configuration is sealed by `configure_dependencies`/`get_dependency_config`
and `verify_codecell_files` runs before dependency provisioning; the other
functions remain the underlying API called by `EnvironmentCache` and the
manifest-index helpers. Tests are CI-only and were not run locally.

### 11.1 Sealed deployment configuration (`load_config`, `validate_config`)

`load_config(**overrides) -> DepsConfig` builds the deployment configuration
from explicit keyword arguments and `CODECELL_*` environment variables. The
environment, including `HOME` (`USERPROFILE` on Windows) used for `~`
expansion, is copied into one local snapshot at call time; no later
`os.environ` read happens. Explicit arguments win over the environment key by
key. The returned `DepsConfig` is a frozen dataclass: there is no setter,
assigning to a field raises `FrozenInstanceError`, and later environment
changes are ignored. `object.__setattr__` can still bypass a frozen dataclass
inside the same process; that is out of reach of this API.

`validate_config(config) -> DepsConfig` checks every field and returns a
normalised copy; `load_config` always calls it. **Bare `DepsConfig(...)`
construction is not validated.** Only a config that went through
`load_config` or `validate_config` carries the guarantees below.

| Setting | Environment variable | Default | Bound |
|---|---|---|---|
| `cache_dir` | `CODECELL_CACHE_DIR` | per-OS cache root, resolved to an absolute path from the snapshot | absolute or `~` |
| `offline` | `CODECELL_OFFLINE` | `False` | |
| `index_url` | `CODECELL_INDEX_URL` | `None` (PyPI) | |
| `wheelhouse` | `CODECELL_WHEELHOUSE` | `None` | absolute or `~` |
| `entry_idle_ttl` | `CODECELL_ENTRY_IDLE_TTL` | 24 h | (0, 10 years] |
| `cache_ttl` | `CODECELL_CACHE_TTL` | 7 days | (0, 10 years] |
| `cache_max_bytes` | `CODECELL_CACHE_MAX_BYTES` | 2 GiB | [1, 2^50] |
| `sweep_interval` | `CODECELL_SWEEP_INTERVAL` | 1 h | (0, 10 years] |
| `budgets.max_packages` | `CODECELL_MAX_PACKAGES` | 64 | [1, 10000] |
| `budgets.max_download_bytes` | `CODECELL_MAX_DOWNLOAD_BYTES` | 512 MiB | [1, 2^50] |
| `budgets.max_unpacked_bytes` | `CODECELL_MAX_UNPACKED_BYTES` | 1 GiB | [1, 2^50] |
| `budgets.install_timeout` | `CODECELL_INSTALL_TIMEOUT` | 300 s | (0, 24 h] |

Rules, uniform for all variables:

- An empty or all-whitespace environment value is treated as unset.
- An explicit `None` argument means "use the built-in default"; the
  environment is not consulted for that key.
- `CODECELL_OFFLINE` accepts `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off`
  (case-insensitive); anything else raises `ValueError`.
- Integers are plain ASCII decimal digits: no sign, no `_`, no whitespace, no
  non-ASCII digits, at most 20 digits. Floats must be finite and positive;
  overflow and out-of-bound values raise `ValueError`.
- `cache_dir` and `wheelhouse` must be absolute or start with `~` / `~/`
  (expanded from the snapshot). Relative paths and `~user` are rejected.
  When `cache_dir` is not configured (or an explicit `None` is passed), the
  per-OS default root (`XDG_CACHE_HOME`/`HOME` on POSIX, `LOCALAPPDATA` on
  Windows, `~/Library/Caches` on macOS) is resolved once from the same
  environment snapshot and stored as an absolute path in the sealed
  `DepsConfig`. Later `HOME`/`XDG_CACHE_HOME`/`CODECELL_CACHE_DIR` changes
  cannot move the cache root used by `EnvironmentCache` or manifest-index
  helpers.
- `wheelhouse` must exist and passes the same safety check as the cache root
  (section 11.2): not a symlink, owned by the current euid, not group- or
  world-writable on POSIX.
- `index_url` must be `http`/`https` with a host. `http` is accepted only for
  `localhost`, `127.0.0.1`, and `::1`. Userinfo, a fragment, whitespace,
  control characters, backslashes, and non-ASCII characters are rejected. The
  stored value is rebuilt from the parsed components (lowercase scheme and
  host).
- `offline=True` together with `index_url` raises `ValueError`
  (conflicting settings). Offline mode with neither a cache directory nor a
  wheelhouse is allowed; a cache miss fails later.
- Unknown override keys and unknown budget fields raise `ValueError`.
  Passing both `budgets` and an individual budget field raises `ValueError`.
  A mapping passed as `budgets` is copied.

### 11.2 Cache directory safety (`check_cache_root`, `secure_mkdir`, `secure_tree_perms`)

Properties checked today on POSIX:

- `check_cache_root(path, *, boundary=None)`: the root must be a real
  directory (opened with `O_DIRECTORY|O_NOFOLLOW`, so a symlink is refused),
  owned by the current euid, and not group- or world-writable. Every ancestor
  **below the boundary** must satisfy the same rules. The boundary defaults to
  the user's home directory from the account database. The boundary itself and
  everything above it (`/`, `/home`, `/tmp`) are not checked, so a root outside
  the home directory has only its own component checked. The ancestor walk is
  path-based and point-in-time.
- `secure_mkdir(path, *, boundary=None)`: creates missing directories 0700
  with `mkdir(dir_fd=...)` below an opened parent and fixes the mode with
  `fchmod` on an `O_NOFOLLOW` descriptor (no path-based `chmod`). An existing
  root must pass `check_cache_root` and is set to 0700 through a descriptor.
  The first pre-existing ancestor is opened following links and is never
  modified.
- `secure_tree_perms(path)`: sets directories to 0700 and regular files to
  0600 through descriptors, skips symlinks without following them, refuses
  FIFOs, sockets and devices (`special`) and foreign-owned entries (`owner`).
  Documented exception: a file that already has the owner-exec bit (venv `bin`
  entries) becomes 0700. It applies only to trees codecell creates.

Windows: only the symlink/junction (reparse point) and directory checks apply
to the root. ACLs and ownership are not inspected and `secure_tree_perms` is a
no-op; deployments on Windows must set the ACL themselves. Windows and macOS
code paths are written carefully but have not been exercised; development
verification is Linux only.

Failures raise `IntegrityError` with `.reason` one of `missing`, `symlink`,
`not_directory`, `owner`, `permissions`, `special`, `unreadable`, `bad_path`.

`EnvironmentCache` validates the cache root and its fixed layout directories
(`envs/`, `tmp/`, `locks/`, `manifests/`) at construction with the same shared
`check_cache_root`/`secure_mkdir` policy used by manifest-index writes, and
creates missing directories `0700`. Existing layout directories are checked
before anything is created; a symlinked or unsafe `manifests/` is refused at
construction (no target is followed or written), and on POSIX the same
ancestor rules below the home boundary apply to the cache root and layout
directories. This keeps environment provisioning and manifest-index writes on
one directory safety policy instead of failing only after provisioning.

### 11.3 Cache-entry manifest (`write_entry_manifest`, `read_entry_manifest`, `touch_entry_manifest`, `verify_cache_entry`)

The canonical manifest is `MANIFEST_NAME = "manifest.json"` in the cache entry
directory. It is the single source of truth; the cache owner (#45/#51) calls
these functions and does not define its own manifest format (it stamps
`created`/`last_used` from its injected clock after `write_entry_manifest`,
keeping the canonical `files` list):

```json
{"format": 1, "created": 1700000000.5, "last_used": 1700000000.5, "key": "<string>",
 "files": [
   {"path": "<relative posix path>", "sha256": "<64 lowercase hex>", "size": 123},
   {"path": "<relative posix path>", "symlink": "<relative target text or 'external'>"}
 ]}
```

Extra top-level keys supplied through `extra` are kept. `files` is sorted by
`path`. Every regular file and every symlink (file or directory) in the entry
tree is listed, **including `*.pyc` and `__pycache__` contents**; only the
entry-root `manifest.json` and entry-root `.manifest-*.tmp` leftovers are
outside the list. Symlinks are recorded, never followed. A symlink record has
no hash. Its target text is recorded only when the target is relative and
stays inside the entry (lexical check), otherwise the literal `"external"` is
recorded, so no absolute path leaks and the manifest is deterministic across
builds.

- `write_entry_manifest(path, *, key="", extra=None)` removes stale
  `.manifest-*.tmp` files, hashes the tree, and writes the manifest as a 0600
  temp file, fsync, `os.replace`. `extra` is validated (string keys, finite
  JSON values, no reserved keys) and deep-copied. Call it only after
  provisioning, including a pre-compile, is finished.
- `read_entry_manifest(path)` is the strict reader: finite numbers only (NaN
  and Infinity are rejected), duplicate JSON keys, duplicate or unsorted
  paths, absolute, `..`, `.`, empty-segment, NUL, backslash, drive-letter and
  any `:`-containing segments are rejected, as is a symlinked or non-regular
  `manifest.json`.
- `touch_entry_manifest(path, now)` reads strictly, sets `last_used`, and
  rewrites atomically. It does not re-hash.
- `verify_cache_entry(path)` requires **exact set equality**: every file and
  symlink on disk is listed and every listed record exists with the same kind.
  Files are re-hashed (and their size compared); symlinks are re-read with
  `readlink` and compared in the same representation. Symlinks are never
  followed, FIFOs/sockets/devices are refused without being opened, a
  symlinked entry root is refused, and every `OSError`/`ValueError` is
  converted to `IntegrityError`. A listed `external` symlink (for example a
  venv `bin/python` to the host interpreter) is accepted only when listed; the
  manifest cannot pin what an external target points to.

Bytecode is hashed and listed like any file, because an unchecked-hash or
sourceless `.pyc` is an import path. The tree must therefore be stable after
the manifest is written: provisioning must be followed by a pre-compile, and
the launcher integration (a later step) will set `PYTHONDONTWRITEBYTECODE=1`
and `-B` so runs do not add bytecode.

`.reason` is one of `missing`, `mismatch`, `unlisted`, `symlink`, `special`,
`not_directory`, `bad_manifest`, `bad_path`, `unreadable`. An unlisted symlink
and any retargeted, replaced or added symlink report `symlink`.

The cache owner runs `verify_cache_entry` on unleased cache hits and after
publishing; a mismatch discards the entry and rebuilds once, and a second
failure raises `DependencyError` (`reason="integrity-failed"`). Active leases
put transient `inuse/` markers inside the entry, so leased hits skip the
set-equality check.

Verification is point-in-time and detection only. A same-uid process can
rewrite a cache entry between verification and use, or rewrite the manifest
together with the files.

### 11.4 codecell module integrity (`verify_codecell_files`)

`verify_codecell_files(*, allow_unverified=False, tolerate_bytecode=True)`
compares the imported `codecell` package with the wheel `RECORD` in
`codecell-*.dist-info` (rows `path,sha256=<urlsafe-base64>,size`, parsed with
`csv.reader`). It returns a tri-state: `VERIFIED` or `UNVERIFIABLE`, and raises
`IntegrityError` on a mismatch.

- `UNVERIFIABLE`: no distribution or no `RECORD`, an editable or source-tree
  install, a `RECORD` without `codecell/` rows, or a distribution whose
  `codecell` directory realpath differs from `dirname(codecell.__file__)`
  (some other copy would be verified). With the default
  `allow_unverified=False` this raises `IntegrityError(reason="unverifiable")`;
  with `True` it returns `UNVERIFIABLE`.
- Every `codecell/` row is checked, whatever its file type. `.pyc` rows
  without a digest (as pip writes them) are accepted.
- Files under the package directory that `RECORD` does not list raise
  `unlisted`; symlinks raise `symlink`. Bytecode under `__pycache__` that
  `RECORD` does not list is what a running Python writes when
  `PYTHONDONTWRITEBYTECODE` is unset: it is tolerated by default
  (`tolerate_bytecode=True`) and refused as `unlisted_bytecode` when set to
  `False`. A `.pyc` outside `__pycache__` is always `unlisted`.

This is detection, not prevention: an attacker who can rewrite both a module
and the `RECORD` digest defeats it. OS-enforced read-only installation
requires #30 and the 0.4 container/namespace backend.

### 11.5 TOCTOU and what is not enforced

`verify_cache_entry` and `verify_codecell_files` are intended to run
immediately before an interpreter launch; **that wiring is a later step and
does not exist yet**. Once wired, there is still a time-of-check/time-of-use
window: a same-uid, non-sandboxed process can rewrite files in the cache or in
the codecell installation after verification and before use. Preventing that
needs an OS-enforced read-only view or a separate namespace (#30 and the 0.4
container/namespace backend). User code and dependency manifests cannot change
a `load_config` result through this API: it is a frozen object with no setter.
See `THREAT_MODEL.md` section 12 for the enforced / detected / not-enforced
table.

## 12. Dependency environment description (#46)

`codecell.deps._deps_describe` renders the execution environment from the running
interpreter and, when given, a `ResolvedSet`. The functions are pure: no
network, no installs, no side effects, deterministic ordering, ASCII output.

`describe_environment(resolved=None)` produces a multi-line text format
marked by `format_version: 1` on its first line:

- `interpreter:` line of space-separated `key=value` fields: `implementation`
  (`sys.implementation.name`), `version` (`platform.python_version()`),
  `platform` (`sysconfig.get_platform()` with `-` replaced by `_`, the wheel-tag
  spelling), `machine`, `os`, `venv_module=yes|no`, `ensurepip=yes|no`,
  `codecell_requires_python="<range>"` (the `Requires-Python` of the installed
  `codecell` distribution, double-quoted, with one shared fallback constant
  when the metadata is unavailable) and `supported=yes|no|unknown` for the
  running interpreter. `supported` is computed only for the simple `>=X.Y`
  form; any other specifier gives `unknown`.
- When `resolved` is given, `resolved_for:` records the set's
  `implementation`, `python` and `platform` (platform spelled as above). If any
  of them differs from the running interpreter, a `mismatch:` line follows with
  `<field> resolved=<x> running=<y>` items joined by `; ` (a resolved `3.12`
  matches the running `3.12.3`).
- Under `requested:` one indented line per requirement, sorted by name,
  specifier, extras and marker: `name[extras]specifier -> version (wheel
  filename)` (no space between name, extras and specifier). A requirement with pinned hashes carries a `[hashed]` flag (digests
  are never printed). When several wheels share a name the best one is shown:
  highest version (best-effort dotted ordering, pre-releases below the
  release), then first sorted filename; the others follow as
  `also: version (filename), ...` in this long form only.
- A requirement without a wheel prints `(skipped: marker <text>)` when it has
  an environment marker, else `(no matching wheel)`. The resolver may also drop
  a marker-excluded requirement silently; such requirements are not reported
  because a `ResolvedSet` carries no record of them.
- `transitive:` lists wheels not named by a requirement as
  `name==version (wheel filename)`, sorted; `none` when empty.

Every manifest-derived value (names, extras, specifiers, filenames, markers,
resolved facts) is reduced to the charset `[A-Za-z0-9._+\-~=<>!,;\[\]()*@: ]`:
control characters are dropped and any other character becomes `?`. The text
is meant for LLM-facing tool descriptions, so a crafted manifest cannot inject
extra lines or instructions.

`describe_for_tool_description(resolved=None, *, max_chars=1200)` returns a
single-paragraph variant (short form: no `also:` list). `max_chars` must be an
`int`, not a `bool`, and at least 64, else `ValueError`. The text is built from
whole pieces: interpreter facts, then requested entries in order, then
transitive wheels. When too long, whole entries are dropped from the tail of the
transitive list first, then from the tail of the requested list, and the text
ends with `...(N more requested, M more transitive)` (entry counts). Entries
are never cut. If even the interpreter facts plus that marker do not fit, whole
interpreter sentences are kept (word-boundary cut if not even one fits) and
`...(truncated)` is appended. The result never exceeds `max_chars`.

Example:

```
format_version: 1
interpreter: implementation=cpython version=3.12.3 platform=linux_x86_64 machine=x86_64 os=Linux venv_module=yes ensurepip=yes codecell_requires_python=">=3.10" supported=yes
resolved_for: implementation=cpython python=3.12.3 platform=linux_x86_64
requested:
  requests[socks]>=2 -> 2.32.0 (requests-2.32.0-py3-none-any.whl)
  pywin32>=300 -> (skipped: marker sys_platform == ?win32?)
transitive: idna==3.7 (idna-3.7-py3-none-any.whl)
```

## 13. Dependency manifests (#44)

Dependency input is data, not instructions. `parse_manifest` accepts only
PEP 508 requirements and two manifest shapes: `requirements.txt` text and
`pyproject.toml` text (`[project].dependencies` plus one named
`[project.optional-dependencies]` group). Everything that could change where
code comes from or what runs at install time is refused with
`ManifestRejected` and a `.package`/`.reason` pair:

| Refused form | Reason code |
|---|---|
| direct URLs (`name @ https://...`, bare URLs) | `url` |
| VCS (`git+`, `hg+`, `svn+`, `bzr+`) | `vcs` |
| local paths, `file:`, editable installs | `path`, `editable` |
| nested `-r`/`-c` files | `nested_file` |
| index options (`-i`, `--index-url`, `--extra-index-url`, `-f`, `--find-links`, `--no-index`, `--trusted-host`) | `index_option` |
| any other option (`--pre`, `-U`, stray `--hash`) | `option` |
| malformed requirement, specifier, or `--hash` digest | `bad_requirement` |
| invalid or unknown marker variable | `bad_marker` |
| invalid or unsupported TOML | `bad_toml` |

Markers are evaluated against the current interpreter; entries whose marker is
false are dropped. Names and extras are normalised per PEP 503/PEP 685.
`extra` comparisons in markers normalise both sides, including `in`/`not in`.
Hashes are accepted only as trailing `--hash=sha256|sha384|sha512:...` options
on a requirement and all three algorithms are enforced: index-advertised
digests filter candidates, and when a pinned algorithm is not advertised the
wheel is downloaded to hash and verify it. Manifest and metadata size caps,
marker nesting depth, and TOML nesting depth are bounded; an oversized manifest
is rejected with reason `too_large`.

`resolve` is wheel-only and never installs or executes package code. It uses
one index (`index_url`, PyPI by default; HTTPS for public hosts, plain HTTP only
for localhost/127.0.0.1/::1; the index URL rejects userinfo, query, fragment,
and private hosts). Every fetch URL — from JSON, HTML anchors, or a redirect —
is validated before opening: HTTPS for public hosts, HTTP only for loopback,
and no `file:`/`ftp:`/`data:`/private/loopback/link-local hosts; redirects
follow the same policy, so a CDN redirect to another HTTPS host is allowed.
It reads PEP 691 JSON or PEP 503 HTML with a linear bounded HTML parser (anchor
and attribute caps, deadline checks), uses PEP 658 metadata when exposed and
verifies the bytes against the advertised digest; a missing or mismatched
digest falls back to downloading the wheel. Wheel downloads are clamped to
`_MAX_WHEEL_BYTES`, metadata bytes count against `max_download_bytes`, and the
install deadline is passed to HTTP reads and parsers. No sdist is fetched or
built. Candidates are filtered by PEP 425 tags for the current
interpreter/platform (CPython including free-threaded `cpXYt` ABI, PyPy ABI tags,
manylinux down to the `manylinux_2_5` floor, musllinux only when the running
interpreter uses musl, macOS 10.4 floor, Windows, pure `py3-none-any`), numeric
PEP 427 build tags, and by `Requires-Python` (index field and metadata; an
invalid specifier skips that candidate). Yanked files are ignored unless an
exact pin selects them; prereleases are excluded unless a specifier mentions
one or only prereleases remain. `Requires-Dist` is resolved transitively with
extras and markers using bounded backtracking and conflict-driven candidate
narrowing (fixed backtrack and step limits, scaled with `max_packages`);
incompatible constraints raise `ResolutionError(reason="conflict")`, missing or
incompatible wheels raise `ResolutionError(reason="no_wheel")`. `Budgets` caps
package count, download bytes (including PEP 658 metadata), unpacked metadata
bytes (`max_unpacked_bytes`), and total resolution time; overruns raise
`BudgetExceeded`. `offline_wheelhouse` resolves only from regular local `*.whl`
files (symlinks refused; files opened with `O_NOFOLLOW`, size and digest
re-checked after reading, changes raise `ResolutionError(reason="bad_wheel")`)
and performs no network access. Wheel METADATA extraction requires exactly one
matching `*.dist-info/METADATA`, streams with a byte cap, and converts
zip/zlib/runtime errors to `ResolutionError(reason="bad_wheel")`. The index
layer is injectable (`Index` protocol with `list_files`/`fetch_metadata`/
`fetch_wheel`; methods may accept an optional `deadline` keyword), so unit tests
run with a fake index and no network.

## 14. Runtime integration: dependency environments in `execute()` (#43, #45, #46, #47)

This section describes how the pieces in §10–§13 are wired into the public
execution API. It is additive: `dependencies is None` (or `""`) keeps the
existing host-interpreter path in §3 and §3.2 unchanged.

### 14.1 Public entry points

All execution runtimes (`BaseRuntime` contract, `SubprocessRuntime`,
`IpcSubprocessRuntime`) accept the keyword-only arguments:

- `dependencies: str | None = None` — manifest text;
- `dependencies_kind: str = "requirements"` — `"requirements"` or
  `"pyproject"`;
- `dependencies_extra: str | None = None` — optional
  `[project.optional-dependencies]` group for `"pyproject"`.

A non-empty manifest is parsed with `parse_manifest` before any process is
spawned, so a refused manifest raises `ManifestRejected` (or a `ValueError`
for an invalid kind/extra) without provisioning. Dependency environments
require a Python validator; a validator whose `.lang` is not `"python"` raises
`NotImplementedError` before spawning.

`codecell` also exports:

- `configure_dependencies(**overrides) -> DepsConfig` — calls
  `_deps_integrity.load_config(**overrides)` once, thread-safely, and seals the
  result for the process. A second call raises `ConfigurationSealedError`,
  which subclasses both `DependencyError` and `RuntimeError`.
- `get_dependency_config() -> DepsConfig` — returns the sealed config. If
  `configure_dependencies` was never called, this performs the single default
  `load_config()` call (no overrides) and seals it. Environment-variable
  changes after that point have no effect.
- `describe_environment(dependencies=None, *, kind="requirements",
  extra=None) -> str` and the compact `describe_for_tool_description(...)` —
  use `_deps_describe` with interpreter facts alone or with a resolved set.
  They parse and resolve without installing or constructing an
  `EnvironmentCache`; offline they read the manifest index or resolve from a
  configured wheelhouse, and otherwise raise `OfflineMiss`. A wheelhouse
  resolution failure in offline mode is wrapped as `OfflineMiss` with the
  `ResolutionError` as its cause; manifest parse refusals still raise
  `ManifestRejected`. `describe_for_tool_description` validates `max_chars`
  before any resolution work.

### 14.2 Provisioning flow and the manifest index

For a manifest (online):

1. `parse_manifest` produces the accepted requirements.
2. `verify_codecell_files(allow_unverified=True)` runs before provisioning
   (see §14.5).
3. `EnvironmentCache(config)` is constructed from the sealed config.
4. `resolve(requirements, index_url=config.index_url, budgets=config.budgets)`
   resolves concrete wheels without installing or running package code.
5. `cache.lease_for(resolved)` verifies/reuses or builds the disposable venv
   and returns a `Lease`.
6. The cache-side manifest index entry is written atomically; if that write
   fails, the lease is released and the error propagates.

Offline (`config.offline=True`) performs no resolution against a network
index and makes no network call:

1. The cache-side manifest index is consulted first. A valid, unexpired entry
   yields the recorded `ResolvedSet`, and `lease_for` leases the cached
   environment. Expired, malformed, or unreadable entries are ignored and
   removed. A hit best-effort refreshes `last_used`.
2. With no index entry, a configured local `config.wheelhouse` is resolved
   with `resolve(..., offline_wheelhouse=config.wheelhouse)`, provisioned only
   from that wheelhouse, and recorded in the manifest index. A
   `ResolutionError` from this local resolution (for example `no_wheel` or an
   unusable wheelhouse) is wrapped as `OfflineMiss` with the original error as
   its cause; `BudgetExceeded` still propagates and invalid manifests remain
   `ManifestRejected` from the parse step.
3. Otherwise `OfflineMiss` is raised before any wheel source or network
   operation.

Manifest index layout: `<cache_root>/manifests/<key>.json`, where `<key>` is
the SHA-256 of a compact JSON object containing the normalised manifest text,
`kind`, normalised `extra`, and the same interpreter facts as the environment
cache key: implementation, full Python version, normalised platform,
ABI/SOABI, libc, free-threaded flag, and PyPy ABI. The file is a JSON object
with `format: 1`, `version: 1`, `created`, `last_used`, `python`,
`implementation`, `platform`, `requirements`, and `wheels` (`name`, `version`,
`filename`, `sha256`, `size`, plus `url` for completeness). Writes go through
an exclusive temporary file in the same directory followed by `os.replace`;
a failure leaves no temporary file and does not clobber an existing entry. A
valid existing entry for the same key keeps its `created` timestamp when an
online rewrite refreshes the payload; expired or malformed entries are removed
first and restart the absolute `cache_ttl` clock. Manifest-index files are
capped at 4 MiB (`MANIFEST_INDEX_MAX_BYTES`): writes reject larger payloads
(`manifest-index-too-large`) and reads treat larger files as malformed. JSON
parsing treats malformed, deeply nested (``RecursionError``), overflowing, or
out-of-range numbers as malformed; numeric timestamps and wheel sizes must be
finite and within ±2^53, so raw `OverflowError`/`RecursionError` never escapes
lookup or sweep. Entries follow the same two clocks as cached environments
(`entry_idle_ttl` and `cache_ttl`). `EnvironmentCache.sweep` cleans
expired/malformed/oversized manifest-index entries and stale temporary files;
their bytes count toward `cache_max_bytes`, and when the cache is still over
the cap after environment eviction the oldest regular `*.json` files in
`manifests/` are evicted until it fits; the `manifests/` directory is not
treated as an environment entry.

### 14.3 Lease lifetime

The lease returned by `lease_for` is held for the entire execution, including
spawn, dispatch, and teardown. Both runtimes release it in a `finally` block
so it is released on normal return, validation/runtime exceptions, timeout,
and cancellation (`KeyboardInterrupt` or task cancellation), and when the
manifest-index write fails after acquisition. `Lease._attach` removes a
partially created marker and empty `inuse/` directory if writing or starting
the heartbeat fails, and `lease_for` releases the lease if `_ensure_entry`
raises after attachment. Timeout and cancellation tear down the child process
group on POSIX as in §3; on Windows the supervisor's Job Object handles the
executor tree when available. Tests assert that no `inuse/` lease marker
remains after timeout, after an index-write failure, after an attach or
ensure-entry failure, and that the marker is live during an IPC tool callback.

### 14.4 Executor interpreter and isolation

- `SubprocessRuntime` runs user code as
  `[lease.interpreter, *validator_flags, code]`, replacing only the executable
  element of the validator's interpreter command and preserving any flags
  before `-c`. The validator command must be shaped `[executable, ..., "-c"]`;
  another shape raises `ValueError` before provisioning. Validation still
  happens in the host with the supplied validator. `env`, `cwd`, `workspace`,
  and `stdin` behave as in §3.2. A manifest that parses to no requirements
  (whitespace or comments only, or all entries removed by markers) is treated
  as no dependencies and uses the host interpreter without provisioning.
- `IpcSubprocessRuntime` runs the supervisor on the parent's own interpreter
  (it imports codecell and owns the host protocol channel). Only the executor
  process is started with the leased interpreter. The parent passes the path
  to the supervisor as an optional `--executor <path>` command-line argument
  to the bootstrap launcher; the supervisor passes it to
  `_executor_command(executable)` -> `_launcher_command(..., executable=...)`.
  The interpreter path is not placed in the executor's environment. The
  launcher loads the parent's `codecell` package with an explicit
  `importlib.util.spec_from_file_location` package spec instead of inserting
  the parent's package root at `sys.path[0]`: the filtered original `sys.path`
  (stdlib and, for the executor, the venv's site-packages) keeps its normal
  precedence during bootstrap, so a host site-packages sibling cannot shadow
  stdlib or venv modules while codecell imports, and the package root is never
  added (user code sees the original path restored right before execution).
  The supervisor body still relays only data frames and validates the internal
  protocol;
  `env` (allow-list default unless overridden), `cwd`, `workspace`, and
  `stdin` apply to the executor as in §3.2, and tool calls still run in the
  main process. For both runtimes the Python validator's interpreter command
  must be shaped `[executable, ..., "-c"]`; unsupported shapes raise
  `ValueError` before provisioning (the IPC executor does not consume the
  validator's flags because its user-code process is the bootstrap launcher).

### 14.5 Integrity checks

Before dependency provisioning, the runtime calls
`verify_codecell_files(allow_unverified=True)` from `_deps_integrity`. An
`IntegrityError` (hash mismatch, unlisted file, symlink, bad manifest, or
unreadable file) propagates and fails closed before any cache construction
or provisioning. When the result is `UNVERIFIABLE` (editable or source
install, missing `RECORD`, or a distribution that does not own the imported
package), the runtime emits one `RuntimeWarning` per process (attributed to
the caller at `stacklevel=3`) and continues so development and source
checkouts still work. The check itself still runs on each dependency
execution and is detection, not prevention: a same-uid process can still
rewrite both a cache entry or a module and its `RECORD`; OS-enforced read-only
isolation belongs to the 0.4 container/namespace backend.

### 14.6 Honest limits

- Dependency environments are not a sandbox. User code still runs with the
  caller's uid, filesystem, and network unless the caller applies OS controls;
  the disposable venv only isolates Python packages.
- `NetworkWheelSource` reuses the resolver's URL policy, requires a declared
  SHA-256, and maps transport failures including `http.client.HTTPException`
  (`IncompleteRead`, `BadStatusLine`) to `DependencyError(reason=
  "wheel-fetch-failed")`; `HttpIndex` maps the same exceptions to
  `ResolutionError(reason="index_error")`. The index response itself is
  trusted as resolver input;
  mirror compromise and same-uid cache tampering remain detectable (via
  manifest hashes) rather than preventable.
- The manifest index is a cache of resolved metadata, not a security boundary;
  offline lookup trusts only entries whose hashes still match the cached
  environment's own manifest, and `lease_for` verifies the cache entry before
  reuse.
- Resolution still resolves for the running interpreter only; the venv uses
  the same Python implementation/version/platform as the host. Selecting a
  different interpreter for resolution is not supported.
- The development environment is Linux. Windows and macOS behaviour is
  exercised only by CI, not verified locally.


## 15. Admission control and concurrency limits (#54)

Status: implemented in `codecell.runtime._admission` and wired into both
`SubprocessRuntime` and `IpcSubprocessRuntime`; tests are CI-only and were not
run locally. Admission control is **advisory**: it bounds how many executions
and dependency provisioning runs this process starts at once and reserves
weighted capacity from a cheap payload estimate. It does not replace OS
resource limits; hard per-process limits remain #30 (rlimits
`RLIMIT_CPU`/`RLIMIT_AS`/`RLIMIT_NOFILE` and the 0.4 container backend).

### 15.1 Sealed configuration

`configure_admission(**overrides) -> AdmissionConfig` loads and validates one
configuration snapshot once and seals the frozen `AdmissionConfig` for the
life of the process; a second call raises
`ConfigurationSealedError` (the same class as `configure_dependencies`).
`get_admission_config() -> AdmissionConfig` returns it; if
`configure_admission` was never called, the first admission operation loads
and seals one environment snapshot with the built-in defaults. Later
environment changes have no effect. Explicit keyword arguments win over the
environment; an explicit `None` means the built-in default for that field; an
empty or whitespace-only environment value is unset. Unknown keys, wrong
types (including booleans for numbers), non-finite values, and out-of-range
values raise `ValueError`; error messages preview at most 64 characters of a
rejected value. Fields are validated in `AdmissionConfig` field order, so an
invalid environment reports the same first error on every run. Both functions
and both types are exported from `codecell`.

| Field | Environment variable | Default |
|---|---|---|
| `max_concurrent` | `CODECELL_MAX_CONCURRENT` | `4` (integer >= 1) |
| `max_queued` | `CODECELL_MAX_QUEUED` | `0` (integer >= 0) |
| `wait_timeout` | `CODECELL_ADMISSION_WAIT_TIMEOUT` | `0.0` seconds (>= 0, <= 86400) |
| `capacity_units` | `CODECELL_ADMISSION_CAPACITY_UNITS` | `64.0` (> 0) |
| `base_units` | `CODECELL_ADMISSION_BASE_UNITS` | `1.0` |
| `code_units_per_kib` | `CODECELL_ADMISSION_CODE_UNITS_PER_KIB` | `0.01` |
| `stdin_units_per_kib` | `CODECELL_ADMISSION_STDIN_UNITS_PER_KIB` | `0.02` |
| `dependency_units_per_package` | `CODECELL_ADMISSION_DEP_UNITS_PER_PACKAGE` | `0.5` |
| `timeout_units_per_second` | `CODECELL_ADMISSION_TIMEOUT_UNITS_PER_SECOND` | `0.005` |
| `cpu_units_per_second` | `CODECELL_ADMISSION_CPU_UNITS_PER_SECOND` | `1.0` |
| `wall_units_per_second` | `CODECELL_ADMISSION_WALL_UNITS_PER_SECOND` | `0.05` |
| `rss_units_per_mib` | `CODECELL_ADMISSION_RSS_UNITS_PER_MIB` | `0.25` |
| `ewma_alpha` | `CODECELL_ADMISSION_EWMA_ALPHA` | `0.25` (`(0, 1]`) |
| `max_provision` | `CODECELL_ADMISSION_MAX_PROVISION` | `1` (integer >= 1) |

Integer fields are capped at 100000. Float fields are capped at 1e9 except
`wait_timeout` (<= 86400) and `ewma_alpha` (<= 1). Positive-only fields reject
zero.

### 15.2 Payload estimate, gate, and rejection

Each `execute()` computes a deterministic payload estimate before spawning or
provisioning:

`payload = base_units + ceil(code_utf8_bytes / 1024) * code_units_per_kib +
ceil(stdin_bytes / 1024) * stdin_units_per_kib + parsed_requirement_count *
dependency_units_per_package + timeout_term`

where `timeout_term = max(0, timeout) * timeout_units_per_second` only for a
finite timeout. `None`, negative, infinite, and NaN timeouts contribute zero.
`code_utf8_bytes` uses `len(code)` directly for ASCII strings and UTF-8 length
otherwise. A total that overflows to a non-finite value (for example a huge
finite timeout multiplied by a large per-second weight) is treated as
`math.inf` and refused with `reason="budget"`, never as a free `0.0` estimate.
The dependency term uses the parsed manifest's requirement count (not resolved
wheel sizes) so admission never needs the resolver or the network. The
workload class is `"plain"` when no requirements are present and
`"dependencies"` otherwise.

The gate reserves `estimate = min(payload * ewma_factor[class],
capacity_units)` against `capacity_units` and consumes one of `max_concurrent`
execution slots. A payload estimate that alone exceeds `capacity_units` (or is
non-finite) is refused with `reason="budget"` and `estimated_units` set to the
unclamped scaled estimate. A factor-driven estimate above capacity is clamped
to `capacity_units` instead of refusing: a heavy workload class is serialized
(one reservation fills capacity) rather than permanently locked out. One
process-wide thread-safe gate applies to both runtimes; an IPC execution's
supervisor and executor count as one execution.

Admission runs after code, argument, and manifest validation and after
`_prepare_context` validation, but before workspace creation, lease
acquisition, dependency provisioning, or subprocess spawn. When dependencies
are requested, the provisioning permit is acquired before workspace creation,
so a provisioning rejection leaves no workspace created by this call. When a
slot or capacity is unavailable:

- if `wait_timeout == 0` or `max_queued == 0`, it refuses immediately
  (`reason="concurrency"` when execution slots are full, `reason="capacity"`
  when weighted capacity is full);
- otherwise callers queue up to `max_queued` waiters; excess waiters get
  `reason="queue_full"`;
- a queued caller that does not obtain both a slot and capacity within
  `wait_timeout` seconds gets `reason="timeout"`;
- an estimate that alone exceeds `capacity_units` gets `reason="budget"`
  without queueing.

Refusal raises `AdmissionRejected` (`RuntimeError`, exported from `codecell`,
picklable with `reason` and `estimated_units` preserved) with `.reason` and
`.estimated_units`. No process is spawned, no workspace is created, no lease
is taken, and no cache entry is written. Waiting is best-effort and not FIFO.

### 15.3 Dependency provisioning cap

`max_provision` bounds concurrent dependency provisioning runs (resolve,
venv creation, pip install, and lease acquisition) across the process,
independently of execution slots. The permit is acquired before workspace
creation and `lease_dependency_environment`, and released as soon as the lease
returns (or on failure), so it is not held while user code runs. A refusal
raises `AdmissionRejected(reason="provisioning")`, creates no workspace, and
leaks no lease marker or cache entry; the execution reservation is still
released by the outer `finally`. A provisioning waiter is bounded by
`wait_timeout`.

### 15.4 Measurement, EWMA feedback, and refund

The reservation is released in a `finally` block on every exit path (normal
return, exception, timeout, cancellation, and `KeyboardInterrupt`). Just
before spawning the child, `acquire_execution`'s reservation calls
`begin_execution()` to reset the wall-clock and `RUSAGE_CHILDREN` baselines,
so provisioning children are excluded from the execution measurement and wall
time runs from execution start to release, not from admission. A call whose
child never started (workspace creation, lease/provisioning, or spawn failure)
releases its slot and capacity with `measured=False`: it updates no EWMA
factor and adds no consumed/refunded accounting. `AdmissionReservation.release`
and `ProvisioningPermit.release` are idempotent and thread-safe; the gate
release completes before the reservation is marked released.

Best-effort measurement records wall time, child CPU time, and peak child RSS:

- wall time is `_CLOCK()` (default `time.monotonic()`) from execution start
  to release;
- default Linux measurement takes a `resource.getrusage(RUSAGE_CHILDREN)`
  delta from the post-provisioning baseline to release for CPU seconds and
  peak-RSS growth. `RUSAGE_CHILDREN` is process-wide and includes all
  children of the process, so with overlapping executions the delta is
  attributed approximately to the finishing execution; the default check is
  not a per-child counter. If `resource` is unavailable or fails,
  measurement falls back to wall time only. Failures in measurement or in
  the injected hook never change the result of `execute()`; a non-finite
  measured total is ignored rather than under-reported;
- current peak RSS from `/proc/<pid>/status` is not sampled after the child is
  reaped; the `RUSAGE_CHILDREN` growth is the documented lower-bound
  approximation.

Measured cost in weighted units is `base_units + wall_seconds *
wall_units_per_second + cpu_seconds * cpu_units_per_second + (max_rss_bytes /
1MiB) * rss_units_per_mib`. The observed ratio `actual / payload` (clamped to
`[0.05, 50]`) updates the class's EWMA factor with `ewma_alpha`; future
reservations for that class use `min(payload * factor, capacity_units)`, so
repeated heavy runs reserve more (up to capacity) and repeated light runs
reserve less. The difference `max(0, reserved_units - actual_units)` is
accounted as refunded for measured runs: the full reserved capacity is
returned to the gate on release and the measured actual feeds the EWMA.
Tests inject deterministic measurements via the internal
`_set_measurement_hook_for_tests` seam, a fake clock via
`_set_clock_for_tests`, and queue/acquire hooks via
`_set_queue_wait_hook_for_tests` / `_set_acquire_hook_for_tests`.

### 15.5 Lease/cache interaction, lock ordering, and nested execute

The admission gate lock is only held while checking/updating in-memory
counters; it is never held across process spawn, lease, read/write, or
network work. The ordering is execution reservation (gate, released) ->
provisioning permit (separate condition, held only around provisioning) ->
cache/lease and filesystem locks. Lease release runs before the outer
admission release; neither path acquires the other while holding a lock, so
cache sweeps, lease heartbeats, and admission waiters cannot deadlock with
each other. A rejected or cancelled call releases its execution reservation
even when provisioning fails after admission.

A nested `execute()` from an IPC tool callback is a new execution: it needs
another execution slot and capacity, and may reject or wait if the process is
at `max_concurrent`. With `max_concurrent=1` an IPC tool callback that calls
`execute()` cannot obtain a slot while the outer call holds it; it is refused
immediately (or after `wait_timeout`), not deadlocked, because the outer
execution waits for the tool callback while holding its slot. Configure
enough slots (or avoid nested `execute()`) for tool callbacks that execute
code themselves.

### 15.6 Honest limits

- Admission is advisory and process-local. It limits codecell's own
  concurrency and records estimated usage; memory, CPU, disk, process count,
  and wall time remain unbounded unless `timeout` or OS limits apply. Hard
  per-process bounds belong to rlimits (#30) and the 0.4 container backend.
- Estimates are deterministic and cheap, not accurate predictors. A run can
  exceed its reservation; capacity is not a memory quota and an attacker in
  the same process can monkeypatch the gate or config. The sealed
  configuration is an API contract, not an OS enforcement boundary.
- Measurement is best effort and approximate under concurrency (process-wide
  `RUSAGE_CHILDREN` delta); Windows/macOS behavior is exercised by CI only.
- `max_provision` bounds provisioning concurrency inside one process only;
  multiple processes or hosts need external coordination.
