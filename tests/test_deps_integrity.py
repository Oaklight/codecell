"""Tests for sealed dependency configuration and integrity checks (#47).

These tests are CI-only: they are not run locally.  They use tmp_path and
monkeypatching only; no network and no sleeps.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import json
import os
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from codecell._deps_integrity import (
    MANIFEST_NAME,
    check_cache_root,
    load_config,
    secure_mkdir,
    verify_cache_entry,
    verify_codecell_files,
    write_entry_manifest,
)
from codecell._deps_types import Budgets, DepsConfig, IntegrityError

_POSIX_ONLY = pytest.mark.skipif(
    os.name != "posix", reason="POSIX ownership, mode, and symlink semantics"
)

_ENV_VARS = (
    "CODECELL_CACHE_DIR",
    "CODECELL_OFFLINE",
    "CODECELL_INDEX_URL",
    "CODECELL_WHEELHOUSE",
    "CODECELL_ENTRY_IDLE_TTL",
    "CODECELL_CACHE_TTL",
    "CODECELL_CACHE_MAX_BYTES",
    "CODECELL_SWEEP_INTERVAL",
    "CODECELL_MAX_PACKAGES",
    "CODECELL_MAX_DOWNLOAD_BYTES",
    "CODECELL_MAX_UNPACKED_BYTES",
    "CODECELL_INSTALL_TIMEOUT",
)


@pytest.fixture(autouse=True)
def _clean_codecell_env(monkeypatch):
    for name in _ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _write_files(root: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def _entry_with_manifest(tmp_path: Path, files: dict[str, bytes] | None = None) -> Path:
    entry = tmp_path / "entry"
    entry.mkdir()
    _write_files(entry, files or {"site-packages/pkg/__init__.py": b"x = 1\n"})
    write_entry_manifest(entry, {"created": 1000.0, "last_used": 2000.0, "key": "k"})
    return entry


# ---------------------------------------------------------------------------
# load_config: environment parsing, precedence, validation, immutability
# ---------------------------------------------------------------------------


def test_load_config_defaults():
    cfg = load_config()
    assert isinstance(cfg, DepsConfig)
    assert cfg.cache_dir is None
    assert cfg.offline is False
    assert cfg.index_url is None
    assert cfg.wheelhouse is None
    assert cfg.entry_idle_ttl == 24 * 3600.0
    assert cfg.cache_ttl == 7 * 24 * 3600.0
    assert cfg.cache_max_bytes == 2 * 1024 * 1024 * 1024
    assert cfg.sweep_interval == 3600.0
    assert cfg.budgets == Budgets()


def test_load_config_reads_all_env_vars(monkeypatch, tmp_path):
    cache = tmp_path / "cache"
    wheels = tmp_path / "wheels"
    cache.mkdir()
    wheels.mkdir()
    monkeypatch.setenv("CODECELL_CACHE_DIR", str(cache))
    monkeypatch.setenv("CODECELL_OFFLINE", "YES")
    monkeypatch.setenv("CODECELL_INDEX_URL", "https://pypi.example/simple")
    monkeypatch.setenv("CODECELL_WHEELHOUSE", str(wheels))
    monkeypatch.setenv("CODECELL_ENTRY_IDLE_TTL", "120")
    monkeypatch.setenv("CODECELL_CACHE_TTL", "240.5")
    monkeypatch.setenv("CODECELL_CACHE_MAX_BYTES", "1024")
    monkeypatch.setenv("CODECELL_SWEEP_INTERVAL", "60")
    monkeypatch.setenv("CODECELL_MAX_PACKAGES", "7")
    monkeypatch.setenv("CODECELL_MAX_DOWNLOAD_BYTES", "2048")
    monkeypatch.setenv("CODECELL_MAX_UNPACKED_BYTES", "4096")
    monkeypatch.setenv("CODECELL_INSTALL_TIMEOUT", "30.5")

    cfg = load_config()
    assert cfg.cache_dir == str(cache)
    assert cfg.offline is True
    assert cfg.index_url == "https://pypi.example/simple"
    assert cfg.wheelhouse == str(wheels)
    assert cfg.entry_idle_ttl == 120.0
    assert cfg.cache_ttl == 240.5
    assert cfg.cache_max_bytes == 1024
    assert cfg.sweep_interval == 60.0
    assert cfg.budgets == Budgets(
        max_packages=7,
        max_download_bytes=2048,
        max_unpacked_bytes=4096,
        install_timeout=30.5,
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1", True),
        ("true", True),
        ("TRUE", True),
        ("yes", True),
        ("on", True),
        (" On ", True),
        ("0", False),
        ("false", False),
        ("FALSE", False),
        ("no", False),
        ("off", False),
        (" off ", False),
    ],
)
def test_offline_env_boolean_table(monkeypatch, text, expected):
    monkeypatch.setenv("CODECELL_OFFLINE", text)
    assert load_config().offline is expected


@pytest.mark.parametrize("text", ["maybe", "2", "", "enabled", "n"])
def test_offline_env_rejects_other_values(monkeypatch, text):
    monkeypatch.setenv("CODECELL_OFFLINE", text)
    with pytest.raises(ValueError):
        load_config()


@pytest.mark.parametrize(
    ("env_name", "value"),
    [
        ("CODECELL_ENTRY_IDLE_TTL", "0"),
        ("CODECELL_ENTRY_IDLE_TTL", "-1"),
        ("CODECELL_ENTRY_IDLE_TTL", "abc"),
        ("CODECELL_ENTRY_IDLE_TTL", "nan"),
        ("CODECELL_ENTRY_IDLE_TTL", "inf"),
        ("CODECELL_ENTRY_IDLE_TTL", ""),
        ("CODECELL_CACHE_TTL", "0"),
        ("CODECELL_SWEEP_INTERVAL", "-5"),
        ("CODECELL_CACHE_MAX_BYTES", "0"),
        ("CODECELL_CACHE_MAX_BYTES", "-10"),
        ("CODECELL_CACHE_MAX_BYTES", "1.5"),
        ("CODECELL_CACHE_MAX_BYTES", "abc"),
        ("CODECELL_MAX_PACKAGES", "0"),
        ("CODECELL_MAX_PACKAGES", "3.2"),
        ("CODECELL_MAX_DOWNLOAD_BYTES", "-1"),
        ("CODECELL_MAX_UNPACKED_BYTES", "zero"),
        ("CODECELL_INSTALL_TIMEOUT", "0"),
        ("CODECELL_INSTALL_TIMEOUT", "inf"),
    ],
)
def test_numeric_env_rejects_invalid_values(monkeypatch, env_name, value):
    monkeypatch.setenv(env_name, value)
    with pytest.raises(ValueError):
        load_config()


def test_explicit_arguments_win_over_env(monkeypatch, tmp_path):
    monkeypatch.setenv("CODECELL_OFFLINE", "1")
    monkeypatch.setenv("CODECELL_ENTRY_IDLE_TTL", "5")
    monkeypatch.setenv("CODECELL_CACHE_MAX_BYTES", "10")
    monkeypatch.setenv("CODECELL_MAX_PACKAGES", "2")
    monkeypatch.setenv("CODECELL_CACHE_DIR", "/from/env")

    cfg = load_config(
        offline=False,
        entry_idle_ttl=50,
        cache_max_bytes=500,
        max_packages=9,
        cache_dir=str(tmp_path),
    )
    assert cfg.offline is False
    assert cfg.entry_idle_ttl == 50.0
    assert cfg.cache_max_bytes == 500
    assert cfg.budgets.max_packages == 9
    assert cfg.cache_dir == str(tmp_path)


def test_explicit_argument_ignores_invalid_env_for_same_key(monkeypatch):
    monkeypatch.setenv("CODECELL_OFFLINE", "not-a-bool")
    monkeypatch.setenv("CODECELL_ENTRY_IDLE_TTL", "not-a-number")
    cfg = load_config(offline=True, entry_idle_ttl=12.5)
    assert cfg.offline is True
    assert cfg.entry_idle_ttl == 12.5


def test_unknown_override_and_budget_keys_rejected():
    with pytest.raises(ValueError):
        load_config(unknown_key=1)
    with pytest.raises(ValueError):
        load_config(budgets={"no_such_budget": 1})
    with pytest.raises(ValueError):
        load_config(budgets={"max_packages": 1}, max_packages=2)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"cache_dir": "relative/cache"},
        {"cache_dir": ""},
        {"cache_dir": 12},
        {"offline": 1},
        {"offline": "maybe_nope"},
        {"entry_idle_ttl": 0},
        {"entry_idle_ttl": -1},
        {"entry_idle_ttl": True},
        {"entry_idle_ttl": "5"},
        {"cache_max_bytes": 1.5},
        {"cache_max_bytes": True},
        {"budgets": "not-a-budget"},
        {"budgets": Budgets(max_packages=0)},
        {"budgets": {"install_timeout": 0}},
    ],
)
def test_invalid_explicit_values_rejected(kwargs):
    with pytest.raises(ValueError):
        load_config(**kwargs)


def test_cache_dir_expands_home():
    cfg = load_config(cache_dir="~/codecell-cache-test")
    expected = os.path.normpath(os.path.expanduser("~/codecell-cache-test"))
    assert cfg.cache_dir == expected
    assert os.path.isabs(cfg.cache_dir)


@pytest.mark.parametrize(
    "url",
    [
        "https://pypi.example/simple",
        "http://localhost:8080/simple",
        "http://127.0.0.1/simple",
        "http://[::1]:8080/simple",
    ],
)
def test_index_url_accepts_https_and_loopback_http(url):
    assert load_config(index_url=url).index_url == url


@pytest.mark.parametrize(
    "url",
    [
        "http://pypi.example/simple",
        "http://10.0.0.1/simple",
        "ftp://pypi.example/simple",
        "https:///no-host",
        "",
    ],
)
def test_index_url_rejects_remote_http_and_invalid_urls(url):
    with pytest.raises(ValueError):
        load_config(index_url=url)


def test_wheelhouse_must_exist_and_be_a_directory(tmp_path):
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    assert load_config(wheelhouse=str(wheels)).wheelhouse == str(wheels)
    with pytest.raises(ValueError):
        load_config(wheelhouse=str(tmp_path / "missing"))
    not_dir = tmp_path / "file.txt"
    not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(wheelhouse=str(not_dir))


def test_offline_with_index_url_and_without_cache_is_allowed():
    url = "https://pypi.example/simple"
    cfg = load_config(offline=True, index_url=url)
    assert cfg.offline is True
    assert cfg.index_url == url
    cfg2 = load_config(offline=True)
    assert cfg2.offline is True
    assert cfg2.cache_dir is None
    assert cfg2.wheelhouse is None


def test_budgets_mapping_is_copied_and_env_fills_omitted_fields(monkeypatch):
    monkeypatch.setenv("CODECELL_MAX_DOWNLOAD_BYTES", "1234")
    supplied = {"max_packages": 5}
    cfg = load_config(budgets=supplied)
    supplied["max_packages"] = 99
    assert cfg.budgets.max_packages == 5
    assert cfg.budgets.max_download_bytes == 1234


def test_env_mutation_after_load_config_has_no_effect(monkeypatch):
    cfg = load_config()
    monkeypatch.setenv("CODECELL_OFFLINE", "1")
    monkeypatch.setenv("CODECELL_ENTRY_IDLE_TTL", "7")
    assert cfg.offline is False
    assert cfg.entry_idle_ttl == 24 * 3600.0


def test_config_is_frozen_and_has_no_setter():
    cfg = load_config(offline=False)
    with pytest.raises(FrozenInstanceError):
        cfg.offline = True
    with pytest.raises(FrozenInstanceError):
        cfg.budgets.max_packages = 1
    assert not hasattr(cfg, "set")
    assert not hasattr(cfg, "update")


# ---------------------------------------------------------------------------
# Cache root checks
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_secure_mkdir_creates_0700_chain(tmp_path):
    target = tmp_path / "a" / "b" / "cache"
    result = secure_mkdir(str(target))
    assert result == str(target)
    assert target.is_dir()
    for directory in (tmp_path / "a", tmp_path / "a" / "b", target):
        assert directory.stat().st_mode & 0o777 == 0o700
    check_cache_root(str(target))


@_POSIX_ONLY
def test_check_cache_root_accepts_private_owned_dir(tmp_path):
    root = tmp_path / "cache"
    root.mkdir(mode=0o700)
    os.chmod(root, 0o700)
    check_cache_root(str(root))


@_POSIX_ONLY
@pytest.mark.parametrize("mode", [0o777, 0o775, 0o757, 0o720])
def test_check_cache_root_rejects_group_or_world_writable(tmp_path, mode):
    root = tmp_path / "cache"
    root.mkdir()
    os.chmod(root, mode)
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(root))
    assert exc.value.reason == "permissions"


@_POSIX_ONLY
def test_check_cache_root_rejects_other_owner_via_stat(tmp_path, monkeypatch):
    root = tmp_path / "cache"
    root.mkdir(mode=0o700)
    os.chmod(root, 0o700)
    original_stat = os.stat

    def fake_stat(path, *args, **kwargs):
        st = original_stat(path, *args, **kwargs)
        return os.stat_result(
            (
                st.st_mode,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                st.st_uid + 1,
                st.st_gid,
                st.st_size,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )

    monkeypatch.setattr(os, "stat", fake_stat)
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(root))
    assert exc.value.reason == "owner"


@_POSIX_ONLY
def test_check_cache_root_rejects_symlink(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    os.chmod(real, 0o700)
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(link))
    assert exc.value.reason == "symlink"
    with pytest.raises(IntegrityError) as exc_secure:
        secure_mkdir(str(link))
    assert exc_secure.value.reason == "symlink"


def test_check_cache_root_rejects_missing_and_non_directory(tmp_path):
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(tmp_path / "missing"))
    assert exc.value.reason == "missing"
    file_path = tmp_path / "file"
    file_path.write_text("x", encoding="utf-8")
    with pytest.raises(IntegrityError) as exc_file:
        check_cache_root(str(file_path))
    assert exc_file.value.reason == "not_directory"


@_POSIX_ONLY
def test_secure_mkdir_rejects_existing_unsafe_directory(tmp_path):
    root = tmp_path / "unsafe"
    root.mkdir()
    os.chmod(root, 0o777)
    with pytest.raises(IntegrityError) as exc:
        secure_mkdir(str(root))
    assert exc.value.reason == "permissions"


# ---------------------------------------------------------------------------
# Cache-entry manifest write and verify
# ---------------------------------------------------------------------------


def test_manifest_round_trip_and_exclusions(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    _write_files(
        entry,
        {
            "site-packages/pkg/__init__.py": b"x = 1\n",
            "site-packages/pkg/mod.py": b"y = 2\n",
            "site-packages/pkg/__pycache__/mod.cpython-311.pyc": b"cache",
            "site-packages/pkg/mod.pyc": b"bytecode",
        },
    )
    manifest = write_entry_manifest(
        str(entry), {"created": 100.0, "last_used": 200.0, "key": "abc"}
    )
    assert manifest["key"] == "abc"
    files = manifest["files"]
    assert isinstance(files, dict)
    assert set(files) == {
        "site-packages/pkg/__init__.py",
        "site-packages/pkg/mod.py",
    }
    assert files["site-packages/pkg/__init__.py"] == hashlib.sha256(b"x = 1\n").hexdigest()
    assert MANIFEST_NAME not in files
    manifest_path = entry / MANIFEST_NAME
    on_disk = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert on_disk["files"] == files
    verify_cache_entry(str(entry))


def test_write_entry_manifest_defaults_and_rejections(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / "a.txt").write_text("a", encoding="utf-8")
    manifest = write_entry_manifest(str(entry))
    assert isinstance(manifest["created"], float)
    assert isinstance(manifest["last_used"], float)
    assert manifest["key"] == ""
    with pytest.raises(ValueError):
        write_entry_manifest(str(entry), {"files": {}})
    with pytest.raises(ValueError):
        write_entry_manifest(str(entry), ["not", "a", "mapping"])  # type: ignore[arg-type]
    with pytest.raises(IntegrityError) as exc:
        write_entry_manifest(str(tmp_path / "missing-entry"))
    assert exc.value.reason == "missing"


@_POSIX_ONLY
def test_manifest_file_is_written_0600(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    mode = (entry / MANIFEST_NAME).stat().st_mode & 0o777
    assert mode == 0o600


def test_verify_ignores_ignored_files_added_later(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    _write_files(
        entry,
        {
            "site-packages/pkg/__pycache__/new.cpython-311.pyc": b"cache",
            "site-packages/pkg/new.pyc": b"bytecode",
        },
    )
    verify_cache_entry(str(entry))


def test_verify_missing_manifest(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "missing"


def test_verify_missing_entry_directory(tmp_path):
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(tmp_path / "nope"))
    assert exc.value.reason == "missing"


def test_verify_missing_listed_file(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    (entry / "site-packages" / "pkg" / "__init__.py").unlink()
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "missing"


def test_verify_hash_mismatch(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    (entry / "site-packages" / "pkg" / "__init__.py").write_bytes(b"x = 2\n")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "mismatch"


def test_verify_unlisted_file(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    _write_files(entry, {"site-packages/pkg/extra.py": b"evil = True\n"})
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "unlisted"


@_POSIX_ONLY
def test_verify_symlink_outside_entry_rejected(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_bytes(b"x = 1\n")
    entry = _entry_with_manifest(tmp_path)
    target = entry / "site-packages" / "pkg" / "__init__.py"
    target.unlink()
    target.symlink_to(outside)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_verify_unlisted_symlink_outside_entry_rejected(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_bytes(b"evil = True\n")
    entry = _entry_with_manifest(tmp_path)
    (entry / "site-packages" / "pkg" / "link.py").symlink_to(outside)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@pytest.mark.parametrize(
    "payload",
    [
        "not valid json",
        "[]",
        json.dumps({"files": []}),
        json.dumps({"files": {"site-packages/pkg/__init__.py": "not-a-digest"}}),
        json.dumps({"files": {"../escape.py": "a" * 64}}),
        json.dumps({"files": {"/abs/path.py": "a" * 64}}),
        json.dumps({"files": {MANIFEST_NAME: "a" * 64}}),
        json.dumps({"created": "yesterday", "files": {}}),
    ],
)
def test_verify_bad_manifest(tmp_path, payload):
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / MANIFEST_NAME).write_text(payload, encoding="utf-8")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "bad_manifest"


# ---------------------------------------------------------------------------
# Installed codecell RECORD verification
# ---------------------------------------------------------------------------


class _FakeDist:
    def __init__(self, root: Path, record_text: str | None):
        self._root = root
        self._record_text = record_text

    def locate_file(self, path: str) -> Path:
        return self._root / path

    def read_text(self, filename: str) -> str | None:
        if filename != "RECORD":
            return None
        return self._record_text


def _b64_sha256(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def _fake_install(tmp_path: Path, files: dict[str, bytes]) -> _FakeDist:
    _write_files(tmp_path, files)
    lines = []
    for rel, data in files.items():
        lines.append(f"{rel},sha256={_b64_sha256(data)},{len(data)}")
    record_text = "\n".join(lines) + ("\n" if lines else "")
    dist_info = tmp_path / "codecell-0.3.1.dist-info"
    dist_info.mkdir(exist_ok=True)
    (dist_info / "RECORD").write_text(record_text, encoding="utf-8")
    return _FakeDist(tmp_path, record_text)


def _patch_distribution(monkeypatch, fake_dist) -> None:
    def fake_distribution(name: str):
        assert name == "codecell"
        return fake_dist

    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)


def test_verify_codecell_files_against_fake_record(monkeypatch, tmp_path):
    fake = _fake_install(
        tmp_path,
        {
            "codecell/__init__.py": b"VERSION = '1'\n",
            "codecell/_inner.py": b"def f():\n    return 1\n",
            "codecell-0.3.1.dist-info/METADATA": b"Name: codecell\n",
        },
    )
    _patch_distribution(monkeypatch, fake)
    assert verify_codecell_files() is True


def test_verify_codecell_files_detects_tampered_module(monkeypatch, tmp_path):
    fake = _fake_install(
        tmp_path,
        {
            "codecell/__init__.py": b"VERSION = '1'\n",
            "codecell/_inner.py": b"def f():\n    return 1\n",
        },
    )
    _patch_distribution(monkeypatch, fake)
    (tmp_path / "codecell" / "_inner.py").write_bytes(b"def f():\n    return 999\n")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "mismatch"


def test_verify_codecell_files_detects_missing_module(monkeypatch, tmp_path):
    fake = _fake_install(
        tmp_path,
        {
            "codecell/__init__.py": b"VERSION = '1'\n",
            "codecell/_inner.py": b"def f():\n    return 1\n",
        },
    )
    _patch_distribution(monkeypatch, fake)
    (tmp_path / "codecell" / "_inner.py").unlink()
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "missing"


@_POSIX_ONLY
def test_verify_codecell_files_rejects_symlink_outside_package(monkeypatch, tmp_path):
    fake = _fake_install(
        tmp_path,
        {
            "codecell/__init__.py": b"VERSION = '1'\n",
            "codecell/_inner.py": b"def f():\n    return 1\n",
        },
    )
    _patch_distribution(monkeypatch, fake)
    outside = tmp_path / "outside.py"
    outside.write_bytes(b"def f():\n    return 1\n")
    inner = tmp_path / "codecell" / "_inner.py"
    inner.unlink()
    inner.symlink_to(outside)
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "symlink"


def test_verify_codecell_files_without_dist_info_returns_false(monkeypatch):
    def missing_distribution(name: str):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "distribution", missing_distribution)
    assert verify_codecell_files() is False


def test_verify_codecell_files_without_record_returns_false(monkeypatch, tmp_path):
    _patch_distribution(monkeypatch, _FakeDist(tmp_path, None))
    assert verify_codecell_files() is False


def test_verify_codecell_files_record_without_package_entries_returns_false(monkeypatch, tmp_path):
    record = "codecell-0.3.1.dist-info/METADATA,sha256=abc,1\n"
    _patch_distribution(monkeypatch, _FakeDist(tmp_path, record))
    assert verify_codecell_files() is False


@pytest.mark.parametrize(
    "row",
    [
        "codecell/_inner.py,md5=abc,1",
        "codecell/_inner.py,sha256=***,1",
        "codecell/_inner.py,sha256=abc",
        "codecell/../escape.py,sha256=" + "A" * 43 + ",1",
        "codecell/_inner.py",
    ],
)
def test_verify_codecell_files_bad_record_manifest(monkeypatch, tmp_path, row):
    _write_files(tmp_path, {"codecell/_inner.py": b"x = 1\n"})
    _patch_distribution(monkeypatch, _FakeDist(tmp_path, row + "\n"))
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "bad_manifest"
