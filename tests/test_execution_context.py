"""Tests for execute() context options: env, cwd, workspace, and stdin (#9)."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest

import codecell.runtime._runtime as runtime_module
from codecell import (
    MAX_INPUT_BYTES,
    IpcSubprocessRuntime,
    NullValidator,
    SubprocessRuntime,
)

RUNTIME_CLASSES = [SubprocessRuntime, IpcSubprocessRuntime]
READ_STDIN_HEX = (
    "import binascii, sys\nprint(binascii.hexlify(sys.stdin.buffer.read()).decode('ascii'))\n"
)


@pytest.fixture(params=RUNTIME_CLASSES, ids=["subprocess", "ipc"])
def runtime(request):
    return request.param(NullValidator("python"))


def _same_path(left: str | os.PathLike[str], right: str | os.PathLike[str]) -> bool:
    return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def _child_env(runtime, **kwargs) -> dict[str, str]:
    result = runtime.execute(
        "import json, os\nprint(json.dumps(dict(os.environ)))\n",
        timeout=15,
        **kwargs,
    )
    assert result.return_code == 0, result.stderr
    child_env = json.loads(result.stdout)
    # Under a C/POSIX locale the interpreter coerces LC_CTYPE to C.UTF-8
    # (PEP 538) when it starts, so the variable can appear without the
    # caller having passed it.  Drop that one value; anything else is real.
    coerced = child_env.get("LC_CTYPE") in ("C.UTF-8", "C.utf8", "UTF-8")
    supplied = kwargs.get("env")
    if supplied is None:
        supplied = runtime_module._default_env()
    if coerced and "LC_CTYPE" not in supplied:
        child_env.pop("LC_CTYPE")
    # macOS injects __CF_USER_TEXT_ENCODING (even into an empty environment)
    # and a framework-venv interpreter sets __PYVENV_LAUNCHER__; the runner's
    # own environment may already contain either name, so the check is
    # against what the caller supplied, not against os.environ.
    for injected in ("__CF_USER_TEXT_ENCODING", "__PYVENV_LAUNCHER__"):
        if injected not in supplied:
            child_env.pop(injected, None)
    return child_env


def _stdin_threads() -> list[threading.Thread]:
    """Return live stdin writer threads, allowing a thread that just finished to exit."""
    deadline = time.monotonic() + 2.0
    while True:
        alive = [
            t for t in threading.enumerate() if t.name == "codecell-stdin-write" and t.is_alive()
        ]
        if not alive or time.monotonic() >= deadline:
            return alive
        time.sleep(0.02)


class TestEnvironment:
    def test_default_is_allowlist_without_secrets(self, runtime, monkeypatch):
        monkeypatch.setenv("CODECELL_SECRET", "s3cr3t")
        monkeypatch.setenv("CODECELL_EXTRA", "leak")
        if os.name == "posix":
            monkeypatch.setenv("LANG", "C.UTF-8")
        else:
            monkeypatch.setenv("TEMP", os.environ.get("TEMP", "."))
        expected = runtime_module._default_env()
        child_env = _child_env(runtime)
        assert "CODECELL_SECRET" not in child_env
        assert "CODECELL_EXTRA" not in child_env
        for key, value in expected.items():
            assert child_env.get(key) == value
        if os.name == "posix":
            assert child_env.get("LANG") == "C.UTF-8"
        else:
            assert any(key.casefold() == "temp" for key in child_env)

    def test_explicit_mapping_replaces_default(self, runtime, monkeypatch):
        monkeypatch.setenv("CODECELL_SECRET", "s3cr3t")
        child_env = _child_env(runtime, env={"FOO": "bar"})
        assert child_env == {"FOO": "bar"}

    def test_empty_mapping_is_empty_environment(self, runtime):
        assert _child_env(runtime, env={}) == {}

    def test_dict_os_environ_restores_full_inheritance(self, runtime, monkeypatch):
        monkeypatch.setenv("CODECELL_SECRET", "s3cr3t")
        child_env = _child_env(runtime, env=dict(os.environ))
        assert child_env.get("CODECELL_SECRET") == "s3cr3t"

    def test_default_drops_ambient_python_and_proxy_variables(self, runtime, monkeypatch):
        for name in ("PYTHONPATH", "VIRTUAL_ENV", "HTTPS_PROXY", "TZ", "TERM", "SSL_CERT_FILE"):
            monkeypatch.setenv(name, "ambient")
        child_env = _child_env(runtime)
        for name in ("PYTHONPATH", "VIRTUAL_ENV", "HTTPS_PROXY", "TZ", "TERM", "SSL_CERT_FILE"):
            assert name not in child_env

    @pytest.mark.skipif(os.name != "posix", reason="POSIX PATH handling")
    def test_missing_path_is_not_invented(self, runtime, monkeypatch):
        monkeypatch.delenv("PATH", raising=False)
        assert "PATH" not in runtime_module._default_env()
        child_env = _child_env(runtime)
        assert "PATH" not in child_env

    @pytest.mark.parametrize(
        ("env", "exc", "match"),
        [
            ({"": "x"}, ValueError, "empty"),
            ({"A=B": "x"}, ValueError, "'='"),
            ({"A\0B": "x"}, ValueError, "NUL"),
            ({"A": "x\0y"}, ValueError, "NUL"),
            ({"A": 1}, TypeError, "str"),
            ({1: "x"}, TypeError, "str"),
            (["A=1"], TypeError, "mapping"),
        ],
    )
    def test_invalid_env_raises_before_any_side_effect(self, runtime, tmp_path, env, exc, match):
        workspace = tmp_path / "never-created"
        with pytest.raises(exc, match=match):
            runtime.execute("print('never')", env=env, workspace=workspace)
        assert not workspace.exists()


class TestDefaultEnvSource:
    def test_windows_allowlist_is_case_insensitive_and_keeps_spelling(self):
        source = {
            "PATH": "C:\\bin",
            "systemroot": "C:\\Windows",
            "Temp": "C:\\tmp",
            "OPENAI_API_KEY": "secret",
            "path": "duplicate",
        }
        selected = runtime_module._default_env(source, windows=True)
        assert selected == {"PATH": "C:\\bin", "systemroot": "C:\\Windows", "Temp": "C:\\tmp"}

    def test_windows_allowlist_without_path(self):
        assert runtime_module._default_env({"TEMP": "t"}, windows=True) == {"TEMP": "t"}

    def test_posix_allowlist_is_case_sensitive_and_partial(self):
        source = {"HOME": "/h", "path": "/x", "LANG": "C", "PYTHONPATH": "/p"}
        assert runtime_module._default_env(source, windows=False) == {"HOME": "/h", "LANG": "C"}


class TestWorkingDirectory:
    def test_cwd_is_honoured(self, runtime, tmp_path):
        target = tmp_path / "work"
        target.mkdir()
        result = runtime.execute("import os\nprint(os.getcwd())\n", cwd=target, timeout=15)
        assert result.return_code == 0, result.stderr
        assert _same_path(result.stdout.strip(), target)

    def test_relative_cwd_resolves_at_call_time(self, runtime, tmp_path, monkeypatch):
        target = tmp_path / "relative"
        target.mkdir()
        monkeypatch.chdir(tmp_path)
        result = runtime.execute("import os\nprint(os.getcwd())\n", cwd="relative", timeout=15)
        assert result.return_code == 0, result.stderr
        assert _same_path(result.stdout.strip(), target)

    def test_missing_cwd_raises_before_spawn(self, runtime, tmp_path):
        with pytest.raises(ValueError, match="cwd"):
            runtime.execute("print('never')", cwd=tmp_path / "missing")

    def test_file_cwd_raises_before_spawn(self, runtime, tmp_path):
        path = tmp_path / "file.txt"
        path.write_text("x", encoding="utf-8")
        with pytest.raises(ValueError, match="cwd"):
            runtime.execute("print('never')", cwd=path)

    def test_cwd_and_workspace_together_raise(self, runtime, tmp_path):
        target = tmp_path / "dir"
        target.mkdir()
        with pytest.raises(ValueError, match="cwd and workspace"):
            runtime.execute("print('never')", cwd=target, workspace=target)

    def test_workspace_created_used_and_persists(self, runtime, tmp_path):
        workspace = tmp_path / "nested" / "work"
        code = (
            "import os, pathlib\n"
            "pathlib.Path('note.txt').write_text('kept', encoding='utf-8')\n"
            "print(os.getcwd())\n"
        )
        result = runtime.execute(code, workspace=workspace, timeout=15)
        assert result.return_code == 0, result.stderr
        assert workspace.is_dir()
        assert _same_path(result.stdout.strip(), workspace)
        assert (workspace / "note.txt").read_text(encoding="utf-8") == "kept"

    def test_workspace_file_path_raises(self, runtime, tmp_path):
        path = tmp_path / "occupied"
        path.write_text("x", encoding="utf-8")
        with pytest.raises(ValueError, match="workspace"):
            runtime.execute("print('never')", workspace=path)

    @pytest.mark.skipif(os.name != "posix", reason="needs symlinks")
    def test_dotdot_after_symlink_uses_physical_parent(self, runtime, tmp_path):
        real = tmp_path / "real" / "deep"
        real.mkdir(parents=True)
        (tmp_path / "link").symlink_to(real, target_is_directory=True)
        via_link = os.path.join(str(tmp_path), "link", "..")
        result = runtime.execute("import os\nprint(os.getcwd())\n", cwd=via_link, timeout=15)
        assert result.return_code == 0, result.stderr
        assert _same_path(result.stdout.strip(), tmp_path / "real")
        assert not _same_path(result.stdout.strip(), tmp_path)

    def test_invalid_stdin_does_not_create_workspace(self, runtime, tmp_path):
        workspace = tmp_path / "never-created"
        with pytest.raises(ValueError, match="stdin"):
            runtime.execute(
                "print('never')", workspace=workspace, stdin=b"x" * (MAX_INPUT_BYTES + 1)
            )
        with pytest.raises(TypeError, match="stdin"):
            runtime.execute("print('never')", workspace=workspace, stdin=123)
        assert not workspace.exists()


class TestStdin:
    def test_str_round_trips_as_utf8(self, runtime):
        data = "héllo\n世界\n"
        result = runtime.execute(READ_STDIN_HEX, stdin=data, timeout=15)
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == data.encode("utf-8").hex()

    def test_bytes_round_trip_verbatim(self, runtime):
        data = b"line1\r\nline2\x00\xff\n"
        result = runtime.execute(READ_STDIN_HEX, stdin=data, timeout=15)
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == data.hex()

    def test_none_gives_immediate_eof(self, runtime):
        code = "import sys\nprint(sys.stdin.buffer.read() == b'', sys.stdin.read() == '')\n"
        result = runtime.execute(code, timeout=15)
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == "True True"

    def test_bytearray_and_memoryview_are_accepted(self, runtime):
        data = bytearray(b"ab\x00cd")
        result = runtime.execute(READ_STDIN_HEX, stdin=data, timeout=15)
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == bytes(data).hex()
        view = memoryview(b"view")
        result = runtime.execute(READ_STDIN_HEX, stdin=view, timeout=15)
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == b"view".hex()

    def test_ignored_stdin_and_early_exit_do_not_hang(self, runtime):
        started = time.monotonic()
        result = runtime.execute("print('ignored')", stdin=b"x" * MAX_INPUT_BYTES, timeout=10)
        elapsed = time.monotonic() - started
        assert result.return_code == 0, result.stderr
        assert result.timed_out is False
        assert result.stdout.strip() == "ignored"
        assert elapsed < 10
        assert _stdin_threads() == []

    def test_blocked_stdin_is_bounded_by_timeout(self, runtime):
        started = time.monotonic()
        result = runtime.execute(
            "import time\ntime.sleep(30)\n",
            stdin=b"z" * MAX_INPUT_BYTES,
            timeout=0.5,
        )
        elapsed = time.monotonic() - started
        assert result.timed_out is True
        assert result.return_code == -1
        assert elapsed < 10
        assert _stdin_threads() == []

    def test_blocking_pipe_writer_is_unblocked_without_set_blocking(self, monkeypatch):
        def no_set_blocking(fd, blocking):
            raise OSError("set_blocking unavailable")

        monkeypatch.setattr(os, "set_blocking", no_set_blocking)
        runtime = SubprocessRuntime(NullValidator("python"))
        started = time.monotonic()
        result = runtime.execute(
            "import time\ntime.sleep(30)\n",
            stdin=b"z" * MAX_INPUT_BYTES,
            timeout=0.5,
        )
        assert result.timed_out is True
        assert time.monotonic() - started < 10
        assert _stdin_threads() == []

    @pytest.mark.skipif(not hasattr(signal, "SIGPIPE"), reason="POSIX SIGPIPE")
    def test_early_exit_does_not_kill_host_with_default_sigpipe(self, runtime):
        previous = signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        try:
            for _ in range(3):
                result = runtime.execute("pass", stdin=b"x" * MAX_INPUT_BYTES, timeout=15)
                assert result.return_code == 0, result.stderr
        finally:
            signal.signal(signal.SIGPIPE, previous)

    def test_stdin_over_limit_raises_before_spawn(self, runtime):
        with pytest.raises(ValueError, match="stdin"):
            runtime.execute("print('never')", stdin=b"x" * (MAX_INPUT_BYTES + 1))


class TestIpcExecutionContext:
    def test_env_workspace_stdin_and_tool_call_together(self, tmp_path, monkeypatch):
        monkeypatch.setenv("CODECELL_SECRET", "s3cr3t")
        workspace = tmp_path / "ws"
        runtime = IpcSubprocessRuntime(NullValidator("python"))

        def add(a: int, b: int) -> int:
            return a + b

        code = (
            "import binascii, json, os, pathlib, sys\n"
            "payload = sys.stdin.buffer.read()\n"
            "pathlib.Path('out.txt').write_text('written', encoding='utf-8')\n"
            "print(json.dumps({\n"
            "    'env': os.environ.get('CODE_CELL_FOO'),\n"
            "    'secret': os.environ.get('CODECELL_SECRET'),\n"
            "    'cwd': os.getcwd(),\n"
            "    'stdin': binascii.hexlify(payload).decode('ascii'),\n"
            "    'sum': add(2, 3),\n"
            "}))\n"
        )
        result = runtime.execute(
            code,
            namespace={"add": add},
            env={"CODE_CELL_FOO": "bar"},
            workspace=workspace,
            stdin="hi",
            timeout=15,
        )
        assert result.return_code == 0, result.stderr
        data = json.loads(result.stdout)
        assert data["env"] == "bar"
        assert data["secret"] is None
        assert _same_path(data["cwd"], workspace)
        assert data["stdin"] == b"hi".hex()
        assert data["sum"] == 5
        assert (workspace / "out.txt").read_text(encoding="utf-8") == "written"

    def test_user_stdin_is_separate_from_protocol(self):
        runtime = IpcSubprocessRuntime(NullValidator("python"))

        def add(a: int, b: int) -> int:
            return a + b

        code = (
            "import binascii, sys\n"
            "line = sys.stdin.readline()\n"
            "print(binascii.hexlify(line.encode('utf-8')).decode('ascii'), "
            "add(1, 2), sys.stdin.read())\n"
        )
        result = runtime.execute(
            code,
            namespace={"add": add},
            stdin="abc\nrest",
            timeout=15,
        )
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == "6162630a 3 rest"

    def test_workspace_with_shadow_modules_does_not_break_executor(self, tmp_path):
        workspace = tmp_path / "shadow"
        workspace.mkdir()
        (workspace / "json.py").write_text("raise RuntimeError('shadow json')\n", encoding="utf-8")
        shadow_pkg = workspace / "codecell"
        shadow_pkg.mkdir()
        (shadow_pkg / "__init__.py").write_text(
            "raise RuntimeError('shadow codecell')\n", encoding="utf-8"
        )
        runtime = IpcSubprocessRuntime(NullValidator("python"))
        result = runtime.execute("print('ok')", workspace=workspace, timeout=15)
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == "ok"

    def test_workspace_shadowing_launcher_imports_is_harmless(self, tmp_path):
        workspace = tmp_path / "shadow-std"
        workspace.mkdir()
        for name in ("ctypes", "resource", "msvcrt", "tempfile"):
            (workspace / f"{name}.py").write_text(
                f"raise RuntimeError('shadow {name}')\n", encoding="utf-8"
            )
        runtime = IpcSubprocessRuntime(NullValidator("python"))
        result = runtime.execute("print('ok')", workspace=workspace, stdin="x", timeout=15)
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == "ok"

    def test_user_code_sees_the_original_sys_path(self, tmp_path):
        workspace = tmp_path / "paths"
        workspace.mkdir()
        probe = "import json, sys\nprint(json.dumps(sys.path))\n"
        env = runtime_module._default_env()
        plain = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=workspace,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        runtime = IpcSubprocessRuntime(NullValidator("python"))
        result = runtime.execute(probe, workspace=workspace, timeout=15)
        assert result.return_code == 0, result.stderr
        assert json.loads(result.stdout) == json.loads(plain.stdout)

    def test_malformed_env_in_init_frame_fails_the_init(self):
        from codecell.runtime._runtime import _bootstrap_command

        init = {
            "type": "init",
            "protocol": 1,
            "tools": {},
            "code": "print('never')",
            "env": {"A=B": "x"},
        }
        proc = subprocess.run(
            _bootstrap_command(),
            input=json.dumps(init) + "\n",
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        done = json.loads(proc.stdout.strip().splitlines()[-1])
        assert done["type"] == "done"
        assert done["rc"] == 1
        assert "env" in done["stderr"]

    def test_oversize_init_frame_is_refused_cleanly(self):
        from codecell.ipc._ipc_bootstrap import _MAX_INIT_LINE_CHARS
        from codecell.runtime._runtime import _bootstrap_command

        line = json.dumps(
            {
                "type": "init",
                "protocol": 1,
                "tools": {},
                "code": "x" * (_MAX_INIT_LINE_CHARS + 16),
            }
        )
        proc = subprocess.run(
            _bootstrap_command(),
            input=line + "\n",
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        done = json.loads(proc.stdout.strip().splitlines()[-1])
        assert done["rc"] == 1
        assert "init frame exceeds" in done["stderr"]


@pytest.mark.skipif(
    not (sys.platform.startswith("linux") and hasattr(os, "posix_spawn")),
    reason="posix_spawn fast path is Linux-only",
)
class TestPosixSpawnFastPath:
    def test_fast_path_honours_env_and_stdin(self, monkeypatch):
        original = runtime_module._posix_spawn_session
        calls: list[tuple[dict, bool]] = []

        def spy(argv, **kwargs):
            spawned = original(argv, **kwargs)
            calls.append((kwargs, spawned is not None))
            return spawned

        monkeypatch.setattr(runtime_module, "_posix_spawn_session", spy)
        runtime = SubprocessRuntime(NullValidator("python"))
        result = runtime.execute(
            "import os, sys\n"
            "print(os.environ.get('FOO'), sys.stdin.buffer.read().decode('utf-8'))\n",
            env={"FOO": "bar"},
            stdin="fast",
            timeout=15,
        )
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == "bar fast"
        assert calls == [({"env": {"FOO": "bar"}, "cwd": None, "stdin_data": b"fast"}, True)]

    def test_cwd_always_falls_back_to_popen(self, monkeypatch, tmp_path):
        original = runtime_module._posix_spawn_session
        used: list[bool] = []

        def spy(argv, **kwargs):
            spawned = original(argv, **kwargs)
            used.append(spawned is not None)
            return spawned

        monkeypatch.setattr(runtime_module, "_posix_spawn_session", spy)
        runtime = SubprocessRuntime(NullValidator("python"))
        result = runtime.execute("import os\nprint(os.getcwd())\n", cwd=tmp_path, timeout=15)
        assert result.return_code == 0, result.stderr
        assert used == [False]
        assert _same_path(result.stdout.strip(), tmp_path)

    def test_forced_popen_fallback_honours_all_options(self, monkeypatch, tmp_path):
        monkeypatch.setattr(runtime_module, "_posix_spawn_session", lambda *args, **kwargs: None)
        workspace = tmp_path / "ws"
        runtime = SubprocessRuntime(NullValidator("python"))
        code = (
            "import json, os, sys\n"
            "print(json.dumps({'env': os.environ.get('FOO'), "
            "'cwd': os.getcwd(), "
            "'stdin': sys.stdin.buffer.read().decode('utf-8')}))\n"
        )
        result = runtime.execute(
            code,
            env={"FOO": "bar"},
            workspace=workspace,
            stdin="fallback",
            timeout=15,
        )
        assert result.return_code == 0, result.stderr
        data = json.loads(result.stdout)
        assert data["env"] == "bar"
        assert _same_path(data["cwd"], workspace)
        assert data["stdin"] == "fallback"
