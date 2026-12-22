"""Tests for execute() context options: env, cwd, workspace, and stdin (#9)."""

from __future__ import annotations

import json
import os
import sys

import pytest

import codecell._runtime as runtime_module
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
    if coerced and "LC_CTYPE" not in (kwargs.get("env") or {}) and "LC_CTYPE" not in os.environ:
        child_env.pop("LC_CTYPE")
    return child_env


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

    def test_ignored_stdin_and_early_exit_do_not_hang(self, runtime):
        result = runtime.execute("print('ignored')", stdin=b"x" * MAX_INPUT_BYTES, timeout=10)
        assert result.return_code == 0, result.stderr
        assert result.timed_out is False
        assert result.stdout.strip() == "ignored"

    def test_blocked_stdin_is_bounded_by_timeout(self, runtime):
        result = runtime.execute(
            "import time\ntime.sleep(30)\n",
            stdin=b"z" * MAX_INPUT_BYTES,
            timeout=0.5,
        )
        assert result.timed_out is True
        assert result.return_code == -1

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

    def test_cwd_falls_back_to_popen_without_chdir_action(self, monkeypatch, tmp_path):
        if hasattr(os, "POSIX_SPAWN_CHDIR"):
            pytest.skip("platform exposes POSIX_SPAWN_CHDIR")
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

    def test_legacy_one_argument_fallback_hook_still_works(self, monkeypatch):
        monkeypatch.setattr(runtime_module, "_posix_spawn_session", lambda argv: None)
        runtime = SubprocessRuntime(NullValidator("python"))
        result = runtime.execute(
            "import os, sys\nprint(os.environ.get('FOO'), sys.stdin.buffer.read().decode())\n",
            env={"FOO": "bar"},
            stdin="legacy",
            timeout=15,
        )
        assert result.return_code == 0, result.stderr
        assert result.stdout.strip() == "bar legacy"
