<p align="center">
  <h1 align="center">codecell</h1>
</p>

<p align="center">
  <a href="https://pypi.org/project/codecell/"><img src="https://img.shields.io/pypi/v/codecell?color=green" alt="PyPI"></a>
  <a href="https://test.pypi.org/project/codecell/"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Ftest.pypi.org%2Fpypi%2Fcodecell%2Fjson&query=%24.info.version&label=TestPyPI&color=blue" alt="TestPyPI"></a>
  <a href="https://github.com/Oaklight/codecell/releases/latest"><img src="https://img.shields.io/github/v/release/Oaklight/codecell?color=green" alt="Release"></a>
  <a href="https://github.com/Oaklight/codecell/actions/workflows/ci.yml"><img src="https://github.com/Oaklight/codecell/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

<p align="center">
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/runtime%20deps-zero-brightgreen.svg" alt="zero runtime dependencies">
</p>

<p align="center">
  English | <a href="https://github.com/Oaklight/codecell/blob/master/README_zh.md">中文</a>
</p>

Stateless code execution for LLM agents, one fresh subprocess per call. Zero dependencies.

> Unlike a Jupyter cell, there's no shared kernel — each call runs in a fresh subprocess, and only the callables you route to it are injected as tools.

**Scope:** codecell is a small, stateless execution kernel: run one code string in a fresh subprocess, optionally expose callables as tools, and return structured output. It is not a sandbox. Read [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md) before executing code you would not run yourself.

> **Security model:** codecell isolates crashes, not adversaries. A child process inherits your uid, filesystem, and network; by default its environment is limited to a small allow-list (see `env` below), and `env=dict(os.environ)` restores full inheritance. `PythonValidator` is an advisory AST check, not a boundary. Container-based isolation is targeted for 0.4.0, and only a container backend may be described as untrusted-code isolation.

## Quick start

```python
from codecell import SubprocessRuntime
from codecell.python import PythonValidator

runtime = SubprocessRuntime(PythonValidator())
result = runtime.execute("print(1 + 2)", timeout=10)
print(result.stdout)  # "3\n"
```

## Languages

### Python (AST-checked, advisory)

`PythonValidator` walks the AST and rejects imports outside an allow-list, blocked built-in calls, and a small set of `os.*` attributes. That catches accidents and keeps obviously destructive code out of the agent's loop, but it is **not** a security boundary: `import io; io.open('/etc/hostname').read()`, `getattr(__builtins__, 'open')(...)`, and `__subclasses__` traversal all execute. The reproduced list lives in [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md#71-pythonvalidator-ast-allow-list).

```python
from codecell import SubprocessRuntime
from codecell.python import PythonValidator

py = SubprocessRuntime(PythonValidator())

# Computation works
py.execute("import math; print(math.sqrt(16))")

# Rejected early by the advisory allow-list (readable error for accidental misuse; not a boundary)
py.execute("import os; os.system('rm -rf /')")  # raises ValueError
```

### Trusted code (no validation)

```python
from codecell import SubprocessRuntime, NullValidator

trusted = SubprocessRuntime(NullValidator("python"))
trusted.execute("import os; print(os.getpid())")  # runs without validation
```

## Security

The subprocess gives crash isolation and a fresh interpreter per call. The validator gives early, readable errors for accidental misuse. Neither contains a determined attempt. Trust tiers (see [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md)): **T0**, your own trusted code, is sound; **T1**, LLM-written code that may be prompt-injected, gets accident reduction only (advisory); **T2**, hostile tenants or third-party agents, is unsupported until the 0.4.0 container backend. Run codecell with the privileges you would give the code it executes.

### Guarantees by backend

Guarantees are per backend and only count when the OS enforces them. Full table, adversary tiers, and the reproduced bypasses: [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md).

| Backend | Isolates | Does not isolate |
|---------|----------|------------------|
| `SubprocessRuntime` | Crashes, interpreter state (fresh process), caller memory (separate address space), the child's process group on timeout/cancel (POSIX; a descendant that calls `setsid()` escapes it; direct child only on Windows) | Filesystem, network, environment, uid, resource use, output volume (the returned string is truncated at 64 KB; the parent drains both pipes into a buffer capped at that size) |
| `IpcSubprocessRuntime` | Same | Same, and every tool call runs with the main process's full authority |
| `ContainerRuntime` — **target, 0.4.0, not shipped** | Nothing yet; the design targets filesystem, network, PIDs, and resource limits | — |

`Validator` implementations are advisory: they catch accidents and steer the model's behaviour, and a determined author bypasses them in one line. In PTC the capability boundary is the injected tool namespace plus the process or container the code runs in — never the code check.

## Namespace injection (Python only)

Inject callables into the execution namespace. `SubprocessRuntime` has no call channel and raises `NotImplementedError` when `namespace` is passed; use `IpcSubprocessRuntime` (next section) so tools actually run.

```python
from codecell import IpcSubprocessRuntime
from codecell.python import PythonValidator


def search(query: str) -> list:
    """Search for documents."""
    return [f"result for {query}"]


result = IpcSubprocessRuntime(PythonValidator()).execute(
    "print(search(query='x'))",
    namespace={"search": search},
)
# stdout: "['result for x']\n"
```

### Tool calls over IPC

`IpcSubprocessRuntime` routes stub calls back to the main process, so tools actually run.
Positional and keyword arguments both work:

```python
from codecell import IpcSubprocessRuntime, NullValidator

runtime = IpcSubprocessRuntime(NullValidator("python"))
result = runtime.execute(
    "print(add(3, 4), add(3, b=4))",
    namespace={"add": lambda a, b: a + b},
)
# stdout: "7 7\n"
```

Arguments and results share a JSON codec (`codecell.ipc._wire`). JSON-native values pass
through, and `datetime`, `date`, `time`, `timedelta`, `Decimal`, `UUID`, `Path`, `set`,
`frozenset`, `bytes`, and `bytearray` round-trip through tagged objects. Anything else
raises `CodecError` (a `TypeError` subclass) instead of being reported as a tool failure.
Arguments and results are capped at 1 MiB encoded; `stdout`/`stderr` remain capped at
64 KiB each. Every frame carries `protocol: 1`, and a mismatch fails the call with an
actionable error.

## Dependency environments

`execute()` accepts an optional dependency manifest. codecell parses it,
resolves concrete wheels for the current interpreter without installing
anything, provisions a disposable venv under its cache, and runs the user
code with that venv's interpreter. The host interpreter and its site-packages
are never modified.

```python
from codecell import NullValidator, SubprocessRuntime, configure_dependencies

configure_dependencies(cache_dir="/var/cache/codecell")  # once per process
runtime = SubprocessRuntime(NullValidator("python"))
result = runtime.execute(
    "import numpy; print(numpy.__version__)",
    dependencies="numpy>=1.26",
    dependencies_kind="requirements",
)
```

- `dependencies` is `requirements.txt` text by default; pass
  `dependencies_kind="pyproject"` for `pyproject.toml` text
  (`[project].dependencies` plus one optional group named by
  `dependencies_extra`). `None`, `""`, or a manifest that parses to no
  requirements (whitespace/comments only) keeps the existing host-interpreter
  path. Only Python validators are supported; other languages raise
  `NotImplementedError`. The Python validator's interpreter command must end
  with `-c` (for example `[python, "-c"]`); its flags are preserved and only
  the executable is replaced by the leased interpreter. A refused manifest
  raises `ManifestRejected`.
- Deployment configuration is `configure_dependencies(**overrides)`, which
  wraps `load_config()` and seals the process for the rest of its life. A
  second call raises `ConfigurationSealedError` (a `DependencyError` and a
  `RuntimeError`). If it is never called, the first dependency use calls
  `load_config()` with no overrides once. `get_dependency_config()` returns the
  sealed `DepsConfig`; later environment-variable changes are ignored. When no
  cache directory is configured, the per-OS default root is resolved once from
  the configuration snapshot and sealed as an absolute path.
- `CODECELL_CACHE_DIR`, `CODECELL_OFFLINE`, `CODECELL_INDEX_URL`,
  `CODECELL_WHEELHOUSE`, `CODECELL_ENTRY_IDLE_TTL`, `CODECELL_CACHE_TTL`,
  `CODECELL_CACHE_MAX_BYTES`, `CODECELL_SWEEP_INTERVAL`,
  `CODECELL_MAX_PACKAGES`, `CODECELL_MAX_DOWNLOAD_BYTES`,
  `CODECELL_MAX_UNPACKED_BYTES`, and `CODECELL_INSTALL_TIMEOUT` are read once
  at configuration time. Explicit arguments win over the environment.
- Online resolution uses the single configured HTTPS index (PyPI by default),
  fetches wheels with SHA-256 verification, and writes an atomic cache-side
  manifest index under `<cache_root>/manifests/` keyed by the normalised
  manifest, kind, extra, and interpreter facts (implementation, Python,
  platform, ABI/SOABI, libc, free-threaded flag, and PyPy ABI). Index files
  are capped at 4 MiB, preserve `created` when a valid entry is rewritten, and
  are capped/evicted along with the rest of the cache. With `offline=True`, no
  network call is made: cached environments (found through that manifest
  index) and a configured local `wheelhouse` are the only sources, and a miss
  or wheelhouse resolution failure raises `OfflineMiss` (with the resolution
  error as its cause).
- The lease on the provisioned environment is held for the whole execution
  and released on every exit path, including timeout, cancellation, and
  exceptions. `SubprocessRuntime` runs `[lease.interpreter, *validator_flags,
  code]`, replacing only the validator executable and keeping flags before
  `-c`.
  `IpcSubprocessRuntime` keeps the supervisor on the host interpreter (it owns
  the protocol) and starts only the executor with the leased interpreter; the
  interpreter path is passed as a supervisor command-line argument, never in
  the user-visible environment. `env`, `cwd`, `workspace`, and `stdin` still
  apply to the user-code process.
- Before provisioning, codecell verifies its own package files against the
  installed wheel `RECORD` (`verify_codecell_files(allow_unverified=True)`).
  A mismatch fails closed; editable or source installs where verification is
  unavailable emit one `RuntimeWarning` per process and continue.
- Describe without installing: `describe_environment(dependencies=None, *,
  kind="requirements", extra=None)` returns the interpreter facts and, when a
  manifest is given, the resolved wheel set (the compact variant is
  `describe_for_tool_description`). Offline description reads the manifest
  index or resolves from the configured wheelhouse; it never provisions.
  `describe_for_tool_description` validates `max_chars` before any resolution
  work.

## Admission control and concurrency limits

`execute()` is bounded by a process-wide, deployment-time admission gate. The
gate limits concurrent executions and dependency provisioning runs and reserves
weighted capacity from a cheap payload estimate before any process, lease, or
cache entry is created.

```python
from codecell import AdmissionRejected, configure_admission

configure_admission(max_concurrent=2, max_queued=4, wait_timeout=2.0)
```

- `configure_admission(**overrides)` seals a frozen `AdmissionConfig` once per
  process; a second call raises `ConfigurationSealedError` (a `DependencyError`
  and `RuntimeError`). `get_admission_config()` returns it. If neither is
  called, the first execution loads defaults from one environment snapshot
  once; later environment changes are ignored.
- Defaults: `max_concurrent=4`, `max_queued=0` (refuse when full, no queue),
  `wait_timeout=0.0` s, `capacity_units=64.0`, `max_provision=1`,
  `base_units=1.0`, code `0.01` units/KiB, stdin `0.02` units/KiB, parsed
  dependencies `0.5` units/package, timeout `0.005` units/s; measured wall
  `0.05` units/s, CPU `1.0` units/s, peak RSS `0.25` units/MiB;
  `ewma_alpha=0.25`.
- Environment variables (read once; explicit arguments win):
  `CODECELL_MAX_CONCURRENT`, `CODECELL_MAX_QUEUED`,
  `CODECELL_ADMISSION_WAIT_TIMEOUT`, `CODECELL_ADMISSION_CAPACITY_UNITS`,
  `CODECELL_ADMISSION_MAX_PROVISION`, `CODECELL_ADMISSION_BASE_UNITS`,
  `CODECELL_ADMISSION_CODE_UNITS_PER_KIB`,
  `CODECELL_ADMISSION_STDIN_UNITS_PER_KIB`,
  `CODECELL_ADMISSION_DEP_UNITS_PER_PACKAGE`,
  `CODECELL_ADMISSION_TIMEOUT_UNITS_PER_SECOND`,
  `CODECELL_ADMISSION_CPU_UNITS_PER_SECOND`,
  `CODECELL_ADMISSION_WALL_UNITS_PER_SECOND`,
  `CODECELL_ADMISSION_RSS_UNITS_PER_MIB`,
  `CODECELL_ADMISSION_EWMA_ALPHA`.
- Refusal raises `AdmissionRejected` (a picklable `RuntimeError`) with
  `.reason` (`"budget"`, `"concurrency"`, `"capacity"`, `"queue_full"`,
  `"timeout"`, or `"provisioning"`) and `.estimated_units`. An admission or
  provisioning refusal spawns no process, creates no workspace, takes no
  lease, and writes no cache entry. The gate applies to both
  `SubprocessRuntime` and `IpcSubprocessRuntime` (supervisor plus executor
  count as one execution) and separately caps dependency provisioning with
  `max_provision`. A non-finite or overflowing payload estimate (for example a
  huge finite timeout with a large weight) is refused with `reason="budget"`,
  never treated as a free estimate. A high EWMA factor clamps the reservation
  to `capacity_units` instead of locking the workload class out.
- After each completed execution (not after a pre-spawn failure), wall time,
  child CPU time, and peak RSS (best effort via
  `resource.getrusage(RUSAGE_CHILDREN)` from a baseline taken after
  provisioning just before spawn, so provisioning children are excluded;
  approximate when executions overlap, fallback to wall time elsewhere) update
  a per-workload EWMA (`plain` vs `dependencies`) so future reservations
  adapt, and unused capacity is refunded. Measurement failures never fail
  `execute()`.
- Admission is advisory, not a resource limit: memory, CPU, disk, and process
  count remain bounded only by the OS and rlimits (#30); `timeout` is the kill
  bound. A nested `execute()` from an IPC tool callback is a new admission
  request that needs another slot and can be refused. Details are in
  `RUNTIME_CONTRACT.md` section 15 and `THREAT_MODEL.md` section 13.

## API

### `SubprocessRuntime(validator)`

Execute code in a subprocess. The validator provides language identity and code validation.

#### `runtime.execute(code, *, namespace=None, timeout=None, env=None, cwd=None, workspace=None, stdin=None, dependencies=None, dependencies_kind="requirements", dependencies_extra=None) -> CodeResult`

Both `SubprocessRuntime` and `IpcSubprocessRuntime` accept the context options below
(`IpcSubprocessRuntime` also accepts `max_tool_calls` and `tool_timeout`).

| Parameter | Type | Description |
|-----------|------|-------------|
| `code` | `str` | Source code to execute |
| `namespace` | `dict[str, Callable] \| None` | Not supported here: a non-empty value raises `NotImplementedError`; use `IpcSubprocessRuntime` to inject callables |
| `timeout` | `float \| None` | Max seconds before kill; `0` expires immediately, `None` is unbounded |
| `env` | `Mapping[str, str] \| None` | Child environment. `None` (default) copies only an allow-list from the caller: POSIX `PATH`, `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TMPDIR`, `USER`, `LOGNAME`; Windows (case-insensitive) `Path`, `SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PATHEXT`, `USERPROFILE`, `TEMP`, `TMP`, `SYSTEMDRIVE`. An explicit mapping replaces the default (no merge); `{}` is empty. Tokens and credentials are not forwarded by default; `env=dict(os.environ)` restores the old full inheritance |
| `cwd` | `str \| os.PathLike[str] \| None` | Child working directory; `None` inherits the caller's directory. Relative paths resolve against the caller's cwd at call time; a missing or non-directory path raises `ValueError` before spawning. Cannot be combined with `workspace` |
| `workspace` | `str \| os.PathLike[str] \| None` | Explicit directory for file work: created (including parents) when missing, used as the child's working directory, and its contents persist after the call. Cannot be combined with `cwd` |
| `stdin` | `str \| bytes \| None` | Data fed to the child's stdin before EOF. `str` is encoded as UTF-8, `bytes` pass verbatim; `None` points stdin at `os.devnull` (immediate EOF). Capped at `MAX_INPUT_BYTES` (1 MiB). Ignored, early-exiting, or blocked stdin never raises or hangs `execute()`; the writer is bounded by `timeout` |
| `dependencies` | `str \| None` | Optional manifest text. `None`/`""` keeps the host interpreter. Otherwise codecell parses, resolves, and leases a disposable venv and runs the code with the leased interpreter; only Python validators are supported |
| `dependencies_kind` | `str` | `"requirements"` (default) or `"pyproject"` |
| `dependencies_extra` | `str \| None` | Optional `[project.optional-dependencies]` group for `"pyproject"` manifests |

> **Changed default environment.** The default `env` no longer carries `PYTHONPATH`,
> `VIRTUAL_ENV`, `LD_LIBRARY_PATH`, `SSL_CERT_FILE`, proxy variables, `TZ`, or `TERM`. Pass
> what the code needs, for example `env={"PATH": os.environ["PATH"], "HTTPS_PROXY": "..."}`
> (an explicit mapping replaces the default, it is not merged), or `env=dict(os.environ)` for
> full inheritance. Names must
> be non-empty and free of `=` and NUL; values must not contain NUL (`ValueError` before
> anything starts).

For `IpcSubprocessRuntime`, `env`, `cwd`, and `workspace` apply to the executor process that
runs user code. User `stdin` is delivered on a path separate from the host protocol channel:
it is carried as a bounded base64 field in the internal init frame and installed as the
executor's fd 0 through a temporary file, so user code cannot read or forge protocol frames
through stdin.

### `CodeResult`

| Field | Type | Description |
|-------|------|-------------|
| `stdout` | `str` | Captured standard output (truncated at 64 KB) |
| `stderr` | `str` | Captured standard error (drained continuously, truncated at 64 KB) |
| `return_code` | `int` | Exit code, `-1` for timeout |
| `timed_out` | `bool` | Whether killed by timeout |

### Validators

| Validator | Security level | Language |
|-----------|---------------|----------|
| `PythonValidator` | Advisory (AST allow-list, bypassable) | Python |
| `NullValidator(lang)` | None — trusted code only | Any |

## Documentation

- [RUNTIME_CONTRACT.md](https://github.com/Oaklight/codecell/blob/master/RUNTIME_CONTRACT.md) — the IPC wire protocol, the runtime/caller division of responsibility, and the checklist a new backend must satisfy.
- [MIGRATION.md](https://github.com/Oaklight/codecell/blob/master/MIGRATION.md) — breaking changes, including the 0.3.0 bash backend and namespace stub-mode removal.

## License

MIT
