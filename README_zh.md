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
  <img src="https://img.shields.io/badge/runtime%20deps-zero-brightgreen.svg" alt="零运行时依赖">
</p>

<p align="center">
  <a href="README_en.md">English</a> | 中文
</p>

面向 LLM Agent 的无状态代码执行，每次调用一个全新的子进程。零依赖。

> 与 Jupyter 单元不同，这里没有共享内核：每次调用都在全新的子进程里运行，只有你路由给它的可调用对象会作为工具注入。

**范围：** codecell 是一个小型的无状态执行内核：在全新的子进程里运行一段代码，可选地把可调用对象暴露为工具，并返回结构化输出。它**不是沙箱**。执行你自己都不会直接运行的代码之前，请先阅读 [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md)。

> **安全模型：** codecell 隔离的是崩溃，不是攻击者。子进程继承你的 uid、文件系统和网络；默认情况下它的环境变量只包含一个很小的白名单（见下文 `env`），传入 `env=dict(os.environ)` 可恢复完整继承。`PythonValidator` 只是提示性的 AST 检查，不是边界。基于容器的隔离计划在 0.4.0 提供，只有容器后端才可以被描述为不可信代码的隔离。

## 快速开始

```python
from codecell import SubprocessRuntime
from codecell.python import PythonValidator

runtime = SubprocessRuntime(PythonValidator())
result = runtime.execute("print(1 + 2)", timeout=10)
print(result.stdout)  # "3\n"
```

## 支持的语言

### Python（AST 检查，仅提示）

`PythonValidator` 遍历 AST，拒绝白名单之外的导入、被屏蔽的内置调用和少量 `os.*` 属性。它能挡住意外、让明显具有破坏性的代码不进入 Agent 循环，但它**不是**安全边界：`import io; io.open('/etc/hostname').read()`、`getattr(__builtins__, 'open')(...)` 和 `__subclasses__` 遍历都能执行。已复现的绕过清单见 [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md#71-pythonvalidator-ast-allow-list)。

```python
from codecell import SubprocessRuntime
from codecell.python import PythonValidator

py = SubprocessRuntime(PythonValidator())

# 计算类代码可以运行
py.execute("import math; print(math.sqrt(16))")

# 被提示性白名单提前拒绝（给出可读的错误，防止误用；不是边界）
py.execute("import os; os.system('rm -rf /')")  # 抛出 ValueError
```

### 可信代码（不做校验）

```python
from codecell import SubprocessRuntime, NullValidator

trusted = SubprocessRuntime(NullValidator("python"))
trusted.execute("import os; print(os.getpid())")  # 不校验，直接运行
```

## 安全

子进程提供崩溃隔离，并保证每次调用都是全新的解释器。校验器只为误用给出早期、可读的错误。两者都挡不住有意的攻击。信任层级（见 [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md)）：**T0**，你自己的可信代码，是可靠的；**T1**，可能被提示注入的 LLM 生成代码，只能降低意外风险（仅提示）；**T2**，恶意租户或第三方 Agent，在 0.4.0 容器后端之前不受支持。请以你愿意授予被执行代码的权限来运行 codecell。

### 各后端的保证

保证按后端区分，只有操作系统真正强制执行的才算数。完整表格、对手层级和已复现的绕过见 [THREAT_MODEL.md](https://github.com/Oaklight/codecell/blob/master/THREAT_MODEL.md)。

| 后端 | 隔离 | 不隔离 |
|------|------|--------|
| `SubprocessRuntime` | 崩溃、解释器状态（全新进程）、调用方内存（独立地址空间）、超时或取消时子进程所在的进程组（POSIX；调用 `setsid()` 的后代会逃出；Windows 上只终止直接子进程） | 文件系统、网络、环境变量、uid、资源占用、输出量（返回的字符串截断为 64 KB，父进程读取两个管道时最多保留这么多） |
| `IpcSubprocessRuntime` | 同上 | 同上，并且每次工具调用都以主进程的全部权限运行 |
| `ContainerRuntime` —— **目标，0.4.0，尚未发布** | 目前什么都不隔离；设计目标是文件系统、网络、PID 和资源限制 | — |

`Validator` 的实现都是提示性的：它们能挡住意外、引导模型的行为，而有意的作者一行代码就能绕过。在 PTC 中，能力边界是被注入的工具命名空间，加上代码所在的进程或容器，而不是代码检查。

## 命名空间注入（仅 Python）

向执行命名空间注入可调用对象。`SubprocessRuntime` 没有调用通道，传入 `namespace` 会抛出 `NotImplementedError`；请使用 `IpcSubprocessRuntime`（见下一节），工具才会真正运行。

```python
from codecell import IpcSubprocessRuntime
from codecell.python import PythonValidator


def search(query: str) -> list:
    """搜索文档。"""
    return [f"result for {query}"]


result = IpcSubprocessRuntime(PythonValidator()).execute(
    "print(search(query='x'))",
    namespace={"search": search},
)
# stdout: "['result for x']\n"
```

### 通过 IPC 调用工具

`IpcSubprocessRuntime` 把桩函数的调用转发回主进程，工具因此真正运行。位置参数和关键字参数都可以使用：

```python
from codecell import IpcSubprocessRuntime, NullValidator

runtime = IpcSubprocessRuntime(NullValidator("python"))
result = runtime.execute(
    "print(add(3, 4), add(3, b=4))",
    namespace={"add": lambda a, b: a + b},
)
# stdout: "7 7\n"
```

参数和返回值共用一套 JSON 编解码（`codecell.ipc._wire`）。JSON 原生类型原样通过，`datetime`、`date`、`time`、`timedelta`、`Decimal`、`UUID`、`Path`、`set`、`frozenset`、`bytes` 和 `bytearray` 通过带标签的对象往返。其他类型会抛出 `CodecError`（`TypeError` 的子类），而不会被报告为工具失败。参数和返回值编码后上限为 1 MiB；`stdout`/`stderr` 各自仍然上限 64 KiB。每个帧都带 `protocol: 1`，版本不一致时调用会失败并给出可操作的错误信息。

## 依赖环境

`execute()` 可以接受可选的依赖清单。codecell 会解析清单，在没有安装任何东西的情况下为当前解释器解析出具体 wheel，在缓存目录中准备一个一次性 venv，然后用该 venv 的解释器运行用户代码。宿主解释器及其 site-packages 永远不会被修改。

```python
from codecell import NullValidator, SubprocessRuntime, configure_dependencies

configure_dependencies(cache_dir="/var/cache/codecell")  # 每个进程调用一次
runtime = SubprocessRuntime(NullValidator("python"))
result = runtime.execute(
    "import numpy; print(numpy.__version__)",
    dependencies="numpy>=1.26",
    dependencies_kind="requirements",
)
```

- `dependencies` 默认是 `requirements.txt` 文本；传入 `dependencies_kind="pyproject"` 时按 `pyproject.toml` 解析（读取 `[project].dependencies` 以及由 `dependencies_extra` 指定的一个可选依赖组）。`None`、`""` 或解析后没有任何依赖（只有空白或注释）的清单保持原有的宿主解释器路径。目前只支持 Python 校验器，其他语言会抛出 `NotImplementedError`。Python 校验器的解释器命令必须以 `-c` 结尾（例如 `[python, "-c"]`）；标志位会保留，只会把可执行文件元素替换为租到的解释器。被拒绝的清单会抛出 `ManifestRejected`。
- 部署期配置通过 `configure_dependencies(**overrides)` 设置，它封装 `load_config()` 并在进程剩余生命周期内固定配置。第二次调用会抛出 `ConfigurationSealedError`（同时是 `DependencyError` 和 `RuntimeError`）。如果从未调用，第一次使用依赖时会在不传覆盖参数的情况下调用一次 `load_config()`。`get_dependency_config()` 返回已固定的 `DepsConfig`；之后再修改环境变量不会生效。未配置缓存目录时，会从同一配置快照一次性解析各平台的默认根目录，并以绝对路径固定在配置中。
- `CODECELL_CACHE_DIR`、`CODECELL_OFFLINE`、`CODECELL_INDEX_URL`、`CODECELL_WHEELHOUSE`、`CODECELL_ENTRY_IDLE_TTL`、`CODECELL_CACHE_TTL`、`CODECELL_CACHE_MAX_BYTES`、`CODECELL_SWEEP_INTERVAL`、`CODECELL_MAX_PACKAGES`、`CODECELL_MAX_DOWNLOAD_BYTES`、`CODECELL_MAX_UNPACKED_BYTES`、`CODECELL_INSTALL_TIMEOUT` 只在配置时读取一次。显式参数优先于环境变量。
- 在线解析使用唯一配置的 HTTPS 索引（默认 PyPI），下载 wheel 时校验 SHA-256，并在 `<cache_root>/manifests/` 下以规范化的清单、kind、extra 和解释器信息（implementation、Python 版本、平台、ABI/SOABI、libc、free-threaded 标志和 PyPy ABI）为键，原子地写入缓存侧清单索引。索引文件上限为 4 MiB；重写有效条目时保留原来的 `created`；并会计入总缓存上限并在超出时按最旧优先淘汰。`offline=True` 时不会发起任何网络请求：只能使用已缓存环境（通过该清单索引找到）和配置的本地 `wheelhouse`，未命中或 wheelhouse 解析失败会抛出 `OfflineMiss`（原始 `ResolutionError` 作为 cause）。
- 已准备环境的租约在整个执行期间保持，并在所有退出路径上释放，包括超时、取消和异常。`SubprocessRuntime` 使用 `[lease.interpreter, *validator_flags, code]` 运行代码，只替换校验器的可执行文件并保留 `-c` 之前的标志位。`IpcSubprocessRuntime` 让 supervisor 继续运行在宿主解释器上（它持有协议通道），只让 executor 使用租到的解释器启动；解释器路径只作为 supervisor 的命令行参数传递，绝不写入用户可见的环境变量。`env`、`cwd`、`workspace`、`stdin` 仍然作用于运行用户代码的进程。
- 在准备环境之前，codecell 会根据已安装 wheel 的 `RECORD` 校验自身包文件（`verify_codecell_files(allow_unverified=True)`）。校验不一致会直接失败；可编辑安装或源码安装无法校验时每个进程发出一次 `RuntimeWarning` 并继续。
- 只描述不安装：`describe_environment(dependencies=None, *, kind="requirements", extra=None)` 返回解释器信息；提供清单时还会返回解析出的 wheel 集合（紧凑版本是 `describe_for_tool_description`）。离线描述读取清单索引或从已配置的 wheelhouse 解析，绝不会创建环境。`describe_for_tool_description` 会在任何解析工作之前校验 `max_chars`。

## 准入控制与并发限制

`execute()` 受进程级的部署期准入门控约束。门控限制并发执行和依赖环境准备的数量，并在创建任何进程、租约或缓存条目前，根据低成本载荷估算预留加权容量。

```python
from codecell import AdmissionRejected, configure_admission

configure_admission(max_concurrent=2, max_queued=4, wait_timeout=2.0)
```

- `configure_admission(**overrides)` 每个进程只能调用一次，固定一个不可变的 `AdmissionConfig`；第二次调用会抛出 `ConfigurationSealedError`（同时是 `DependencyError` 和 `RuntimeError`）。`get_admission_config()` 返回该配置。两者都未调用时，第一次执行会从一次环境快照加载默认值并固定，之后环境变量的修改不会生效。
- 默认值：`max_concurrent=4`、`max_queued=0`（满时直接拒绝，不排队）、`wait_timeout=0.0` 秒、`capacity_units=64.0`、`max_provision=1`、`base_units=1.0`、代码 `0.01` 单位/KiB、标准输入 `0.02` 单位/KiB、解析出的依赖 `0.5` 单位/包、超时 `0.005` 单位/秒；实测墙钟 `0.05` 单位/秒、CPU `1.0` 单位/秒、峰值 RSS `0.25` 单位/MiB；`ewma_alpha=0.25`。
- 环境变量（只读取一次；显式参数优先）：`CODECELL_MAX_CONCURRENT`、`CODECELL_MAX_QUEUED`、`CODECELL_ADMISSION_WAIT_TIMEOUT`、`CODECELL_ADMISSION_CAPACITY_UNITS`、`CODECELL_ADMISSION_MAX_PROVISION`、`CODECELL_ADMISSION_BASE_UNITS`、`CODECELL_ADMISSION_CODE_UNITS_PER_KIB`、`CODECELL_ADMISSION_STDIN_UNITS_PER_KIB`、`CODECELL_ADMISSION_DEP_UNITS_PER_PACKAGE`、`CODECELL_ADMISSION_TIMEOUT_UNITS_PER_SECOND`、`CODECELL_ADMISSION_CPU_UNITS_PER_SECOND`、`CODECELL_ADMISSION_WALL_UNITS_PER_SECOND`、`CODECELL_ADMISSION_RSS_UNITS_PER_MIB`、`CODECELL_ADMISSION_EWMA_ALPHA`。
- 被拒绝时抛出 `AdmissionRejected`（可 pickle 的 `RuntimeError` 子类），带有 `.reason`（`"budget"`、`"concurrency"`、`"capacity"`、`"queue_full"`、`"timeout"` 或 `"provisioning"`）和 `.estimated_units`。准入或依赖准备被拒绝的调用不会启动进程、不会创建工作目录、不会获取租约，也不会写入缓存条目。该门控同时作用于 `SubprocessRuntime` 和 `IpcSubprocessRuntime`（supervisor 与 executor 合计为一次执行），并通过 `max_provision` 单独限制依赖环境准备并发。非有限或溢出的载荷估算（例如极大的有限超时乘以较大的每秒权重）会以 `reason="budget"` 拒绝，绝不会被当作零成本估算。较高的 EWMA 系数会把预留限制在 `capacity_units`，不会让某个工作负载类别被永久拒绝。
- 每次执行完成之后（启动前的失败不计入），墙钟时间、子进程 CPU 时间和峰值 RSS（尽力而为：通过 `resource.getrusage(RUSAGE_CHILDREN)` 取得，基线在依赖准备之后、启动子进程之前重置，因此排除依赖准备子进程；并发执行时是近似值，其他平台回退为仅墙钟时间）会更新按工作负载类别（`plain` 与 `dependencies`）区分的 EWMA，使之后的预留估算自适应，并退还多预留的容量。测量失败绝不会导致 `execute()` 失败。
- 准入控制是提示性的，不是资源限制：内存、CPU、磁盘和进程数仍只受操作系统和 rlimits（#30）约束；`timeout` 是唯一的终止时限。在 IPC 工具回调中嵌套调用 `execute()` 会被视为一次新的准入请求，需要额外槽位，可能被拒绝。详细说明见 `RUNTIME_CONTRACT.md` 第 15 节和 `THREAT_MODEL.md` 第 13 节。

## API

### `SubprocessRuntime(validator)`

在子进程中执行代码。校验器提供语言标识和代码校验。

#### `runtime.execute(code, *, namespace=None, timeout=None, env=None, cwd=None, workspace=None, stdin=None, dependencies=None, dependencies_kind="requirements", dependencies_extra=None) -> CodeResult`

`SubprocessRuntime` 与 `IpcSubprocessRuntime` 都接受以下上下文参数（`IpcSubprocessRuntime` 还接受 `max_tool_calls` 和 `tool_timeout`）。

| 参数 | 类型 | 说明 |
|------|------|------|
| `code` | `str` | 要执行的源代码 |
| `namespace` | `dict[str, Callable] \| None` | 此处不支持：传入非空值会抛出 `NotImplementedError`；要注入可调用对象，请使用 `IpcSubprocessRuntime` |
| `timeout` | `float \| None` | 终止前的最长秒数；`0` 立即到期，`None` 表示不限时 |
| `env` | `Mapping[str, str] \| None` | 子进程环境变量。`None`（默认）只从调用方环境复制白名单：POSIX 为 `PATH`、`HOME`、`LANG`、`LC_ALL`、`LC_CTYPE`、`TMPDIR`、`USER`、`LOGNAME`；Windows（不区分大小写）为 `Path`、`SYSTEMROOT`、`WINDIR`、`COMSPEC`、`PATHEXT`、`USERPROFILE`、`TEMP`、`TMP`、`SYSTEMDRIVE`。显式映射会完全替换默认值（不合并）；`{}` 表示空环境。默认不会转发令牌和凭据；传入 `env=dict(os.environ)` 可恢复原有的完整继承 |
| `cwd` | `str \| os.PathLike[str] \| None` | 子进程工作目录；`None` 继承调用方的目录。相对路径在调用时按调用方当前目录解析；路径不存在或不是目录会在启动前抛出 `ValueError`。不能与 `workspace` 同时使用 |
| `workspace` | `str \| os.PathLike[str] \| None` | 显式的文件工作目录：不存在时自动创建（含父目录），作为子进程的工作目录，调用结束后内容保留。不能与 `cwd` 同时使用 |
| `stdin` | `str \| bytes \| None` | 在 EOF 前写入子进程标准输入的数据。`str` 按 UTF-8 编码，`bytes` 原样写入；`None` 让标准输入指向 `os.devnull`（立即 EOF）。上限为 `MAX_INPUT_BYTES`（1 MiB）。被忽略、提前退出或被阻塞的标准输入都不会让 `execute()` 抛错或挂起；写入受 `timeout` 约束 |
| `dependencies` | `str \| None` | 可选的清单文本。`None`/`""` 保持宿主解释器。其他值会让 codecell 解析、准备并租用一个一次性 venv，并用该解释器运行代码；只支持 Python 校验器 |
| `dependencies_kind` | `str` | `"requirements"`（默认）或 `"pyproject"` |
| `dependencies_extra` | `str \| None` | `"pyproject"` 清单可选使用的 `[project.optional-dependencies]` 组名 |

> **默认环境变量已变更。** 默认 `env` 不再包含 `PYTHONPATH`、`VIRTUAL_ENV`、`LD_LIBRARY_PATH`、`SSL_CERT_FILE`、代理变量、`TZ` 和 `TERM`。需要时请显式传入，例如 `env={"PATH": os.environ["PATH"], "HTTPS_PROXY": "..."}`（显式映射会整体替换默认值，不会合并），或用 `env=dict(os.environ)` 恢复完整继承。变量名不能为空，且不能含 `=` 或 NUL；值不能含 NUL（违反时在启动任何进程之前抛出 `ValueError`）。

对 `IpcSubprocessRuntime`，`env`、`cwd`、`workspace` 作用于运行用户代码的 executor 进程。用户 `stdin` 走一条与宿主协议通道分离的路径：它作为有长度上限的 base64 字段随内部 init 帧传递，再通过临时文件安装为 executor 的 fd 0，因此用户代码无法通过标准输入读取或伪造协议帧。

### `CodeResult`

| 字段 | 类型 | 说明 |
|------|------|------|
| `stdout` | `str` | 捕获的标准输出（截断为 64 KB） |
| `stderr` | `str` | 捕获的标准错误（持续排空，截断为 64 KB） |
| `return_code` | `int` | 退出码，超时为 `-1` |
| `timed_out` | `bool` | 是否因超时被终止 |

### 校验器

| 校验器 | 安全级别 | 语言 |
|--------|----------|------|
| `PythonValidator` | 仅提示（AST 白名单，可绕过） | Python |
| `NullValidator(lang)` | 无 —— 仅用于可信代码 | 任意 |

## 文档

- [RUNTIME_CONTRACT.md](https://github.com/Oaklight/codecell/blob/master/RUNTIME_CONTRACT.md) —— IPC 线路协议、运行时与调用方的职责划分，以及新后端必须满足的检查清单。
- [MIGRATION.md](https://github.com/Oaklight/codecell/blob/master/MIGRATION.md) —— 破坏性变更，包括 0.3.0 移除 bash 后端和命名空间桩模式。

## 许可证

MIT
