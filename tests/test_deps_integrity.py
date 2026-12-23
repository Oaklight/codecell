"""Tests for sealed dependency configuration and integrity checks (#47).

These tests are CI-only: they are not run locally.  They use tmp_path and
monkeypatching only; no network and no sleeps.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import importlib.metadata
import json
import os
import stat
import sys
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from codecell.deps import _deps_integrity as integrity
from codecell.deps._deps_integrity import (
    MANIFEST_NAME,
    UNVERIFIABLE,
    VERIFIED,
    check_cache_root,
    default_cache_root,
    load_config,
    read_entry_manifest,
    secure_mkdir,
    secure_tree_perms,
    touch_entry_manifest,
    validate_config,
    verify_cache_entry,
    verify_codecell_files,
    write_entry_manifest,
)
from codecell.deps._deps_types import Budgets, DepsConfig, IntegrityError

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
    write_entry_manifest(entry, key="k")
    return entry


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _raw_manifest(**overrides) -> str:
    data = {"format": 1, "created": 1.0, "last_used": 2.0, "key": "k", "files": []}
    data.update(overrides)
    return json.dumps(data)


# ---------------------------------------------------------------------------
# load_config: environment parsing, precedence, validation, immutability
# ---------------------------------------------------------------------------


def test_load_config_defaults():
    cfg = load_config()
    assert isinstance(cfg, DepsConfig)
    assert cfg.cache_dir == os.path.abspath(default_cache_root())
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
    wheels = _private_dir(tmp_path / "wheels")
    cache.mkdir()
    monkeypatch.setenv("CODECELL_CACHE_DIR", str(cache))
    monkeypatch.setenv("CODECELL_OFFLINE", "YES")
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


def test_load_config_reads_index_url_env(monkeypatch):
    monkeypatch.setenv("CODECELL_INDEX_URL", "https://pypi.example/simple")
    assert load_config().index_url == "https://pypi.example/simple"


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


@pytest.mark.parametrize("text", ["maybe", "2", "enabled", "n"])
def test_offline_env_rejects_other_values(monkeypatch, text):
    monkeypatch.setenv("CODECELL_OFFLINE", text)
    with pytest.raises(ValueError):
        load_config()


@pytest.mark.parametrize("env_name", _ENV_VARS)
@pytest.mark.parametrize("value", ["", "   "])
def test_empty_env_value_is_unset_for_every_variable(monkeypatch, env_name, value):
    monkeypatch.setenv(env_name, value)
    expected = DepsConfig(cache_dir=os.path.abspath(default_cache_root()))
    assert load_config() == load_config()
    assert load_config() == expected


@pytest.mark.parametrize(
    ("env_name", "value"),
    [
        ("CODECELL_ENTRY_IDLE_TTL", "0"),
        ("CODECELL_ENTRY_IDLE_TTL", "-1"),
        ("CODECELL_ENTRY_IDLE_TTL", "abc"),
        ("CODECELL_ENTRY_IDLE_TTL", "nan"),
        ("CODECELL_ENTRY_IDLE_TTL", "inf"),
        ("CODECELL_ENTRY_IDLE_TTL", "1e999"),
        ("CODECELL_ENTRY_IDLE_TTL", "1_0"),
        ("CODECELL_ENTRY_IDLE_TTL", "1e12"),
        ("CODECELL_CACHE_TTL", "0"),
        ("CODECELL_SWEEP_INTERVAL", "-5"),
        ("CODECELL_CACHE_MAX_BYTES", "0"),
        ("CODECELL_CACHE_MAX_BYTES", "-10"),
        ("CODECELL_CACHE_MAX_BYTES", "+10"),
        ("CODECELL_CACHE_MAX_BYTES", "1_000"),
        ("CODECELL_CACHE_MAX_BYTES", "1.5"),
        ("CODECELL_CACHE_MAX_BYTES", "abc"),
        ("CODECELL_CACHE_MAX_BYTES", "9" * 30),
        ("CODECELL_CACHE_MAX_BYTES", "\u0663"),
        ("CODECELL_CACHE_MAX_BYTES", str(1 << 51)),
        ("CODECELL_MAX_PACKAGES", "0"),
        ("CODECELL_MAX_PACKAGES", "3.2"),
        ("CODECELL_MAX_PACKAGES", "10001"),
        ("CODECELL_MAX_DOWNLOAD_BYTES", "-1"),
        ("CODECELL_MAX_UNPACKED_BYTES", "zero"),
        ("CODECELL_INSTALL_TIMEOUT", "0"),
        ("CODECELL_INSTALL_TIMEOUT", "inf"),
        ("CODECELL_INSTALL_TIMEOUT", "86401"),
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


def test_explicit_none_means_default_and_skips_env(monkeypatch):
    monkeypatch.setenv("CODECELL_OFFLINE", "1")
    monkeypatch.setenv("CODECELL_ENTRY_IDLE_TTL", "5")
    monkeypatch.setenv("CODECELL_CACHE_DIR", "/from/env")
    monkeypatch.setenv("CODECELL_MAX_PACKAGES", "3")
    cfg = load_config(offline=None, entry_idle_ttl=None, cache_dir=None, max_packages=None)
    assert cfg == DepsConfig(cache_dir=os.path.abspath(default_cache_root()))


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
        {"cache_dir": "~user-not-expanded/x"},
        {"cache_dir": ""},
        {"cache_dir": 12},
        {"cache_dir": "/a\x00b"},
        {"wheelhouse": "relative/wheels"},
        {"offline": 1},
        {"offline": "maybe_nope"},
        {"entry_idle_ttl": 0},
        {"entry_idle_ttl": -1},
        {"entry_idle_ttl": True},
        {"entry_idle_ttl": "5"},
        {"entry_idle_ttl": float("nan")},
        {"entry_idle_ttl": 10**400},
        {"entry_idle_ttl": 1e12},
        {"cache_max_bytes": 1.5},
        {"cache_max_bytes": True},
        {"cache_max_bytes": 1 << 51},
        {"max_packages": 10_001},
        {"budgets": "not-a-budget"},
        {"budgets": Budgets(max_packages=0)},
        {"budgets": {"install_timeout": 0}},
    ],
)
def test_invalid_explicit_values_rejected(kwargs):
    with pytest.raises(ValueError):
        load_config(**kwargs)


def test_cache_dir_expands_home_from_env_snapshot(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    cfg = load_config(cache_dir="~/codecell-cache-test")
    assert cfg.cache_dir == os.path.normpath(str(tmp_path / "codecell-cache-test"))
    assert os.path.isabs(cfg.cache_dir)
    assert load_config(cache_dir="~").cache_dir == os.path.normpath(str(tmp_path))


def test_home_is_snapshotted_before_any_later_environ_read(monkeypatch, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    cfg = load_config(cache_dir="~/c")
    monkeypatch.setenv("HOME", str(other))
    monkeypatch.setenv("USERPROFILE", str(other))
    assert cfg.cache_dir == os.path.normpath(str(tmp_path / "c"))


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


def test_index_url_is_canonicalised():
    assert load_config(index_url=" HTTPS://PyPI.Example/Simple ").index_url == (
        "https://pypi.example/Simple"
    )
    assert load_config(index_url="http://LOCALHOST:80/x").index_url == "http://localhost:80/x"


@pytest.mark.parametrize(
    "url",
    [
        "http://pypi.example/simple",
        "http://10.0.0.1/simple",
        "ftp://pypi.example/simple",
        "https:///no-host",
        "",
        "https://user:pw@pypi.example/simple",
        "https://user@pypi.example/simple",
        "https://@pypi.example/simple",
        "https://pypi.example/a b",
        "https://pypi.example/a\tb",
        "https://pypi.example/a\nb",
        "https://pypi.example/a\x00b",
        "https://pypi.example\\evil/simple",
        "https://pypi.example/simple#frag",
        "https://pypi.example:notaport/simple",
        "https://pypi.\u00e9xample/simple",
    ],
)
def test_index_url_rejects_remote_http_and_invalid_urls(url):
    with pytest.raises(ValueError):
        load_config(index_url=url)


@_POSIX_ONLY
def test_wheelhouse_must_exist_be_absolute_and_safe(tmp_path):
    wheels = _private_dir(tmp_path / "wheels")
    assert load_config(wheelhouse=str(wheels)).wheelhouse == str(wheels)
    with pytest.raises(ValueError):
        load_config(wheelhouse=str(tmp_path / "missing"))
    not_dir = tmp_path / "file.txt"
    not_dir.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(wheelhouse=str(not_dir))
    writable = tmp_path / "open-wheels"
    writable.mkdir()
    os.chmod(writable, 0o777)
    with pytest.raises(ValueError):
        load_config(wheelhouse=str(writable))
    link = tmp_path / "wheels-link"
    link.symlink_to(wheels, target_is_directory=True)
    with pytest.raises(ValueError):
        load_config(wheelhouse=str(link))


@_POSIX_ONLY
def test_wheelhouse_foreign_owner_rejected(tmp_path, monkeypatch):
    wheels = _private_dir(tmp_path / "wheels")
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(wheels).st_uid + 1)
    with pytest.raises(ValueError):
        load_config(wheelhouse=str(wheels))


def test_wheelhouse_env_uses_same_path_rules(monkeypatch):
    monkeypatch.setenv("CODECELL_WHEELHOUSE", "relative/wheels")
    with pytest.raises(ValueError):
        load_config()


def test_offline_with_index_url_conflicts():
    url = "https://pypi.example/simple"
    with pytest.raises(ValueError):
        load_config(offline=True, index_url=url)


def test_offline_with_env_index_url_conflicts(monkeypatch):
    monkeypatch.setenv("CODECELL_OFFLINE", "1")
    monkeypatch.setenv("CODECELL_INDEX_URL", "https://pypi.example/simple")
    with pytest.raises(ValueError):
        load_config()
    # An explicit offline=False resolves the conflict.
    assert load_config(offline=False).index_url == "https://pypi.example/simple"


def test_offline_without_cache_is_allowed():
    cfg = load_config(offline=True)
    assert cfg.offline is True
    assert cfg.cache_dir == os.path.abspath(default_cache_root())
    assert cfg.wheelhouse is None


def _expected_default_cache_dir(home: Path, xdg: Path | None, local: Path) -> str:
    if sys.platform.startswith("win"):
        return os.path.abspath(str(local / "codecell" / "Cache"))
    if sys.platform == "darwin":
        return os.path.abspath(str(home / "Library" / "Caches" / "codecell"))
    base = xdg if xdg is not None else home / ".cache"
    return os.path.abspath(str(base / "codecell"))


def test_default_cache_dir_is_resolved_once_from_env_snapshot(monkeypatch, tmp_path):
    home_a = tmp_path / "home-a"
    home_b = tmp_path / "home-b"
    xdg_a = tmp_path / "xdg-a"
    local_a = tmp_path / "local-a"
    monkeypatch.setenv("HOME", str(home_a))
    monkeypatch.setenv("USERPROFILE", str(home_a))
    monkeypatch.setenv("LOCALAPPDATA", str(local_a))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.delenv("CODECELL_CACHE_DIR", raising=False)
    cfg = load_config()
    expected_a = _expected_default_cache_dir(home_a, None, local_a)
    assert cfg.cache_dir == expected_a
    monkeypatch.setenv("HOME", str(home_b))
    monkeypatch.setenv("USERPROFILE", str(home_b))
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_a))
    monkeypatch.setenv("CODECELL_CACHE_DIR", str(tmp_path / "other"))
    assert load_config().cache_dir == os.path.abspath(str(tmp_path / "other"))
    monkeypatch.delenv("CODECELL_CACHE_DIR")
    assert load_config().cache_dir == _expected_default_cache_dir(home_b, xdg_a, local_a)
    monkeypatch.delenv("XDG_CACHE_HOME")
    assert load_config().cache_dir == _expected_default_cache_dir(home_b, None, local_a)
    assert cfg.cache_dir == expected_a


def test_validate_config_checks_bare_construction():
    bare = DepsConfig(entry_idle_ttl=-1.0)  # bare construction does not validate
    assert bare.entry_idle_ttl == -1.0
    with pytest.raises(ValueError):
        validate_config(bare)
    with pytest.raises(ValueError):
        validate_config(DepsConfig(offline="yes"))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_config(DepsConfig(cache_dir="relative"))
    with pytest.raises(ValueError):
        validate_config(DepsConfig(offline=True, index_url="https://pypi.example/simple"))
    with pytest.raises(ValueError):
        validate_config(DepsConfig(budgets=Budgets(max_packages=0)))
    with pytest.raises(ValueError):
        validate_config(DepsConfig(cache_max_bytes=True))  # type: ignore[arg-type]
    good = validate_config(DepsConfig(index_url="HTTPS://Pypi.Example/x"))
    assert good.index_url == "https://pypi.example/x"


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
        cfg.offline = True  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        cfg.budgets.max_packages = 1  # type: ignore[misc]
    assert not hasattr(cfg, "set")
    assert not hasattr(cfg, "update")


# ---------------------------------------------------------------------------
# Cache root checks
# ---------------------------------------------------------------------------


def _fake_stat_uid(monkeypatch, delta: int = 1) -> None:
    """Make every os.stat/os.fstat/os.lstat report a foreign owner."""

    def wrap(real):
        def fake(*args, **kwargs):
            st = real(*args, **kwargs)
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid + delta,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )

        return fake

    monkeypatch.setattr(os, "stat", wrap(os.stat))
    monkeypatch.setattr(os, "fstat", wrap(os.fstat))
    monkeypatch.setattr(os, "lstat", wrap(os.lstat))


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
def test_secure_mkdir_existing_root_is_set_to_0700(tmp_path):
    root = tmp_path / "cache"
    root.mkdir()
    os.chmod(root, 0o750)
    secure_mkdir(str(root))
    assert root.stat().st_mode & 0o777 == 0o700


def test_secure_mkdir_rejects_relative_path():
    with pytest.raises(ValueError):
        secure_mkdir("relative/cache")
    with pytest.raises(ValueError):
        check_cache_root("relative/cache")


@_POSIX_ONLY
def test_secure_mkdir_uses_descriptor_calls_not_path_chmod(tmp_path, monkeypatch):
    calls: list[str] = []
    real_chmod = os.chmod
    monkeypatch.setattr(os, "chmod", lambda *a, **k: calls.append("chmod") or real_chmod(*a, **k))
    secure_mkdir(str(tmp_path / "x" / "y"))
    assert calls == []


@_POSIX_ONLY
def test_check_cache_root_accepts_private_owned_dir(tmp_path):
    check_cache_root(str(_private_dir(tmp_path / "cache")))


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
    root = _private_dir(tmp_path / "cache")
    _fake_stat_uid(monkeypatch)
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(root))
    assert exc.value.reason == "owner"


@_POSIX_ONLY
def test_check_cache_root_rejects_symlink(tmp_path):
    real = _private_dir(tmp_path / "real")
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(link))
    assert exc.value.reason == "symlink"
    with pytest.raises(IntegrityError) as exc_secure:
        secure_mkdir(str(link))
    assert exc_secure.value.reason == "symlink"


@_POSIX_ONLY
def test_check_cache_root_walks_ancestors_below_boundary(tmp_path):
    boundary = _private_dir(tmp_path / "home")
    real = _private_dir(boundary / "real")
    _private_dir(real / "cache")
    (boundary / "link").symlink_to(real, target_is_directory=True)
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(boundary / "link" / "cache"), boundary=str(boundary))
    assert exc.value.reason == "symlink"
    check_cache_root(str(real / "cache"), boundary=str(boundary))


@_POSIX_ONLY
def test_check_cache_root_rejects_writable_ancestor_below_boundary(tmp_path):
    boundary = _private_dir(tmp_path / "home")
    middle = boundary / "middle"
    middle.mkdir()
    os.chmod(middle, 0o777)
    _private_dir(middle / "cache")
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(middle / "cache"), boundary=str(boundary))
    assert exc.value.reason == "permissions"


@_POSIX_ONLY
def test_check_cache_root_ignores_ancestors_at_or_above_boundary(tmp_path):
    loose = tmp_path / "loose"
    loose.mkdir()
    os.chmod(loose, 0o777)
    root = _private_dir(loose / "cache")
    check_cache_root(str(root), boundary=str(loose))


@_POSIX_ONLY
def test_check_cache_root_rejects_foreign_ancestor_below_boundary(tmp_path, monkeypatch):
    boundary = _private_dir(tmp_path / "home")
    _private_dir(boundary / "middle" / "cache")
    _fake_stat_uid(monkeypatch)
    with pytest.raises(IntegrityError) as exc:
        check_cache_root(str(boundary / "middle" / "cache"), boundary=str(boundary))
    assert exc.value.reason == "owner"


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
def test_check_cache_root_nul_in_path_is_integrity_error(tmp_path):
    with pytest.raises(IntegrityError):
        check_cache_root(str(tmp_path) + "/a\x00b")


@_POSIX_ONLY
def test_secure_mkdir_rejects_existing_unsafe_directory(tmp_path):
    root = tmp_path / "unsafe"
    root.mkdir()
    os.chmod(root, 0o777)
    with pytest.raises(IntegrityError) as exc:
        secure_mkdir(str(root))
    assert exc.value.reason == "permissions"


@_POSIX_ONLY
def test_secure_tree_perms_sets_dirs_0700_files_0600_and_keeps_owner_exec(tmp_path):
    root = tmp_path / "tree"
    _write_files(root, {"a.txt": b"a", "sub/b.py": b"b", "venv/bin/python-ish": b"#!x\n"})
    os.chmod(root / "a.txt", 0o666)
    os.chmod(root / "sub" / "b.py", 0o644)
    os.chmod(root / "venv" / "bin" / "python-ish", 0o755)
    os.chmod(root / "sub", 0o755)
    secure_tree_perms(str(root))
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert stat.S_IMODE((root / "sub").stat().st_mode) == 0o700
    assert stat.S_IMODE((root / "a.txt").stat().st_mode) == 0o600
    assert stat.S_IMODE((root / "sub" / "b.py").stat().st_mode) == 0o600
    assert stat.S_IMODE((root / "venv" / "bin" / "python-ish").stat().st_mode) == 0o700


@_POSIX_ONLY
def test_secure_tree_perms_does_not_follow_symlinks(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("x", encoding="utf-8")
    os.chmod(outside, 0o644)
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    os.chmod(outside_dir, 0o755)
    root = tmp_path / "tree"
    root.mkdir()
    (root / "link.txt").symlink_to(outside)
    (root / "dirlink").symlink_to(outside_dir, target_is_directory=True)
    secure_tree_perms(str(root))
    assert stat.S_IMODE(outside.stat().st_mode) == 0o644
    assert stat.S_IMODE(outside_dir.stat().st_mode) == 0o755


@_POSIX_ONLY
def test_secure_tree_perms_refuses_fifo_without_opening(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    os.mkfifo(root / "pipe")
    with pytest.raises(IntegrityError) as exc:
        secure_tree_perms(str(root))
    assert exc.value.reason == "special"


@_POSIX_ONLY
def test_secure_tree_perms_rejects_symlink_root_and_foreign_owner(tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(IntegrityError) as exc:
        secure_tree_perms(str(link))
    assert exc.value.reason == "symlink"
    _fake_stat_uid(monkeypatch)
    with pytest.raises(IntegrityError) as exc_owner:
        secure_tree_perms(str(real))
    assert exc_owner.value.reason == "owner"


# ---------------------------------------------------------------------------
# Canonical manifest: write, read, touch
# ---------------------------------------------------------------------------


def _records(entry: Path) -> dict[str, dict]:
    return {r["path"]: r for r in read_entry_manifest(str(entry))["files"]}


def test_manifest_format_and_bytecode_is_listed(tmp_path):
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
    manifest = write_entry_manifest(str(entry), key="abc", extra={"interpreter": "bin/python"})
    assert manifest["format"] == 1
    assert manifest["key"] == "abc"
    assert manifest["interpreter"] == "bin/python"
    assert isinstance(manifest["created"], float)
    assert manifest["created"] == manifest["last_used"]
    paths = [r["path"] for r in manifest["files"]]
    assert paths == sorted(paths)
    assert set(paths) == {
        "site-packages/pkg/__init__.py",
        "site-packages/pkg/mod.py",
        "site-packages/pkg/__pycache__/mod.cpython-311.pyc",
        "site-packages/pkg/mod.pyc",
    }
    first = next(r for r in manifest["files"] if r["path"].endswith("__init__.py"))
    assert first == {
        "path": "site-packages/pkg/__init__.py",
        "sha256": hashlib.sha256(b"x = 1\n").hexdigest(),
        "size": 6,
    }
    on_disk = json.loads((entry / MANIFEST_NAME).read_text(encoding="utf-8"))
    assert on_disk == manifest
    assert read_entry_manifest(str(entry)) == manifest
    verify_cache_entry(str(entry))


def test_write_entry_manifest_defaults_and_rejections(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / "a.txt").write_text("a", encoding="utf-8")
    manifest = write_entry_manifest(str(entry))
    assert manifest["key"] == ""
    for bad in ({"files": []}, {"format": 2}, {"created": 1.0}, {"last_used": 1}, {"key": "x"}):
        with pytest.raises(ValueError):
            write_entry_manifest(str(entry), extra=bad)
    with pytest.raises(ValueError):
        write_entry_manifest(str(entry), extra=["not", "a", "mapping"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        write_entry_manifest(str(entry), extra={1: "x"})  # type: ignore[dict-item]
    with pytest.raises(ValueError):
        write_entry_manifest(str(entry), extra={"n": float("nan")})
    with pytest.raises(ValueError):
        write_entry_manifest(str(entry), extra={"o": object()})
    with pytest.raises(ValueError):
        write_entry_manifest(str(entry), key=5)  # type: ignore[arg-type]
    with pytest.raises(IntegrityError) as exc:
        write_entry_manifest(str(tmp_path / "missing-entry"))
    assert exc.value.reason == "missing"


def test_write_entry_manifest_deep_copies_extra(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / "a.txt").write_text("a", encoding="utf-8")
    extra = {"inputs": {"names": ["a", "b"]}}
    manifest = write_entry_manifest(str(entry), extra=extra)
    extra["inputs"]["names"].append("c")
    assert manifest["inputs"]["names"] == ["a", "b"]
    assert read_entry_manifest(str(entry))["inputs"]["names"] == ["a", "b"]


@_POSIX_ONLY
def test_manifest_file_is_written_0600(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    assert (entry / MANIFEST_NAME).stat().st_mode & 0o777 == 0o600


def test_write_removes_stale_tmp_and_does_not_list_it(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / "a.txt").write_text("a", encoding="utf-8")
    (entry / ".manifest-abc.tmp").write_text("junk", encoding="utf-8")
    manifest = write_entry_manifest(str(entry))
    assert not (entry / ".manifest-abc.tmp").exists()
    assert [r["path"] for r in manifest["files"]] == ["a.txt"]


def test_verify_ignores_stale_tmp_leftover(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    (entry / ".manifest-zzz.tmp").write_text("junk", encoding="utf-8")
    verify_cache_entry(str(entry))


def test_touch_entry_manifest_updates_last_used_only(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    before = read_entry_manifest(str(entry))
    after = touch_entry_manifest(str(entry), 12345.5)
    assert after["last_used"] == 12345.5
    assert after["created"] == before["created"]
    assert after["files"] == before["files"]
    assert read_entry_manifest(str(entry))["last_used"] == 12345.5
    verify_cache_entry(str(entry))
    for bad in (float("nan"), float("inf"), -1.0, True, "now"):
        with pytest.raises(ValueError):
            touch_entry_manifest(str(entry), bad)  # type: ignore[arg-type]


def test_touch_refuses_bad_manifest(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / MANIFEST_NAME).write_text("{", encoding="utf-8")
    with pytest.raises(IntegrityError) as exc:
        touch_entry_manifest(str(entry), 1.0)
    assert exc.value.reason == "bad_manifest"


_GOOD = "a" * 64


@pytest.mark.parametrize(
    "payload",
    [
        "not valid json",
        "[]",
        "{}",
        _raw_manifest(format=2),
        _raw_manifest(format=True),
        _raw_manifest(format=1.0),
        _raw_manifest(created="yesterday"),
        _raw_manifest(created=True),
        _raw_manifest(key=5),
        _raw_manifest(files={}),
        _raw_manifest(files=["x"]),
        '{"format": 1, "created": NaN, "last_used": 2.0, "key": "k", "files": []}',
        '{"format": 1, "created": 1, "last_used": Infinity, "key": "k", "files": []}',
        '{"format": 1, "created": 1, "created": 2, "last_used": 2.0, "key": "k", "files": []}',
        _raw_manifest(files=[{"path": "a", "sha256": "x" * 64, "size": 1}]),
        _raw_manifest(files=[{"path": "a", "sha256": "A" * 64, "size": 1}]),
        _raw_manifest(files=[{"path": "a", "sha256": _GOOD, "size": -1}]),
        _raw_manifest(files=[{"path": "a", "sha256": _GOOD, "size": True}]),
        _raw_manifest(files=[{"path": "a", "sha256": _GOOD}]),
        _raw_manifest(files=[{"path": "a", "sha256": _GOOD, "size": 1, "symlink": "b"}]),
        _raw_manifest(files=[{"path": "a", "symlink": ""}]),
        _raw_manifest(files=[{"path": "a", "symlink": "/abs/target"}]),
        _raw_manifest(files=[{"path": "a", "symlink": "../../escape"}]),
        _raw_manifest(files=[{"path": "a", "symlink": 5}]),
        _raw_manifest(
            files=[
                {"path": "a", "sha256": _GOOD, "size": 1},
                {"path": "a", "sha256": _GOOD, "size": 1},
            ]
        ),
        _raw_manifest(
            files=[
                {"path": "b", "sha256": _GOOD, "size": 1},
                {"path": "a", "sha256": _GOOD, "size": 1},
            ]
        ),
    ],
)
def test_read_entry_manifest_rejects_bad_payloads(tmp_path, payload):
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / MANIFEST_NAME).write_text(payload, encoding="utf-8")
    with pytest.raises(IntegrityError) as exc:
        read_entry_manifest(str(entry))
    assert exc.value.reason == "bad_manifest"
    with pytest.raises(IntegrityError) as exc_verify:
        verify_cache_entry(str(entry))
    assert exc_verify.value.reason == "bad_manifest"


@pytest.mark.parametrize(
    "bad_path",
    [
        "../escape.py",
        "/abs/path.py",
        "a/../b",
        "a//b",
        "./a",
        "a/.",
        "a\\b",
        "a\x00b",
        "C:/x",
        "C:x",
        "dir/C:x",
        "dir:name/x",
        "a:b",
        "",
        MANIFEST_NAME,
        ".manifest-x.tmp",
    ],
)
def test_read_entry_manifest_rejects_bad_paths(tmp_path, bad_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    payload = _raw_manifest(files=[{"path": bad_path, "sha256": _GOOD, "size": 1}])
    (entry / MANIFEST_NAME).write_text(payload, encoding="utf-8")
    with pytest.raises(IntegrityError) as exc:
        read_entry_manifest(str(entry))
    assert exc.value.reason == "bad_manifest"


def test_read_entry_manifest_missing_and_non_utf8(tmp_path):
    entry = tmp_path / "entry"
    entry.mkdir()
    with pytest.raises(IntegrityError) as exc:
        read_entry_manifest(str(entry))
    assert exc.value.reason == "missing"
    (entry / MANIFEST_NAME).write_bytes(b"\xff\xfe\x00")
    with pytest.raises(IntegrityError) as exc_bad:
        read_entry_manifest(str(entry))
    assert exc_bad.value.reason == "bad_manifest"


@_POSIX_ONLY
def test_read_entry_manifest_refuses_symlinked_manifest(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    real = tmp_path / "real-manifest.json"
    (entry / MANIFEST_NAME).replace(real)
    (entry / MANIFEST_NAME).symlink_to(real)
    with pytest.raises(IntegrityError) as exc:
        read_entry_manifest(str(entry))
    assert exc.value.reason == "symlink"


# ---------------------------------------------------------------------------
# verify_cache_entry
# ---------------------------------------------------------------------------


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


def test_verify_entry_that_is_a_file(tmp_path):
    path = tmp_path / "file"
    path.write_text("x", encoding="utf-8")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(path))
    assert exc.value.reason == "not_directory"


def test_verify_nul_and_overlong_paths_are_integrity_errors(tmp_path):
    with pytest.raises(IntegrityError):
        verify_cache_entry(str(tmp_path) + "/a\x00b")
    with pytest.raises(IntegrityError):
        verify_cache_entry(str(tmp_path / ("x" * 5000)))


def test_verify_through_a_file_component_is_integrity_error(tmp_path):
    path = tmp_path / "file"
    path.write_text("x", encoding="utf-8")
    with pytest.raises(IntegrityError):
        verify_cache_entry(str(path / "entry"))


@_POSIX_ONLY
def test_verify_refuses_symlinked_entry_root(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    link = tmp_path / "entry-link"
    link.symlink_to(entry, target_is_directory=True)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(link))
    assert exc.value.reason == "symlink"
    with pytest.raises(IntegrityError) as exc_write:
        write_entry_manifest(str(link))
    assert exc_write.value.reason == "symlink"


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


def test_verify_size_mismatch_with_same_hash_field_is_detected(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    data = json.loads((entry / MANIFEST_NAME).read_text(encoding="utf-8"))
    data["files"][0]["size"] += 1
    (entry / MANIFEST_NAME).write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "mismatch"


def test_verify_unlisted_file(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    _write_files(entry, {"site-packages/pkg/extra.py": b"evil = True\n"})
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "unlisted"


@pytest.mark.parametrize(
    "rel",
    [
        "site-packages/pkg/__pycache__/new.cpython-311.pyc",
        "site-packages/pkg/new.pyc",
    ],
)
def test_verify_refuses_unlisted_bytecode(tmp_path, rel):
    entry = _entry_with_manifest(tmp_path)
    _write_files(entry, {rel: b"bytecode"})
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "unlisted"


def test_verify_detects_tampered_listed_bytecode(tmp_path):
    entry = _entry_with_manifest(
        tmp_path,
        {
            "pkg/__init__.py": b"x = 1\n",
            "pkg/__pycache__/__init__.cpython-311.pyc": b"good",
        },
    )
    verify_cache_entry(str(entry))
    (entry / "pkg" / "__pycache__" / "__init__.cpython-311.pyc").write_bytes(b"evil")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "mismatch"


def test_verify_unlisted_empty_directory_is_tolerated_but_file_in_it_is_not(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    (entry / "emptydir").mkdir()
    verify_cache_entry(str(entry))
    (entry / "emptydir" / "f").write_text("x", encoding="utf-8")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "unlisted"


@_POSIX_ONLY
def test_symlink_records_never_leak_absolute_paths(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_bytes(b"x = 1\n")
    entry = tmp_path / "entry"
    _write_files(entry, {"real.py": b"y = 1\n"})
    (entry / "ext.py").symlink_to(outside)
    (entry / "rel.py").symlink_to("real.py")
    (entry / "sub").mkdir()
    (entry / "sub" / "up.py").symlink_to("../real.py")
    (entry / "sub" / "esc.py").symlink_to("../../outside.py")
    (entry / "dirlink").symlink_to("sub", target_is_directory=True)
    write_entry_manifest(str(entry))
    records = _records(entry)
    assert records["ext.py"] == {"path": "ext.py", "symlink": "external"}
    assert records["rel.py"]["symlink"] == "real.py"
    assert records["sub/up.py"]["symlink"] == "../real.py"
    assert records["sub/esc.py"]["symlink"] == "external"
    assert records["dirlink"]["symlink"] == "sub"
    assert str(tmp_path) not in (entry / MANIFEST_NAME).read_text(encoding="utf-8")
    assert "sha256" not in records["ext.py"]
    verify_cache_entry(str(entry))


@_POSIX_ONLY
def test_symlinked_directory_contents_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    _write_files(outside, {"secret.py": b"s = 1\n"})
    entry = tmp_path / "entry"
    entry.mkdir()
    (entry / "ext-dir").symlink_to(outside, target_is_directory=True)
    write_entry_manifest(str(entry))
    assert set(_records(entry)) == {"ext-dir"}
    (outside / "secret.py").write_bytes(b"changed\n")
    (outside / "new.py").write_bytes(b"new\n")
    verify_cache_entry(str(entry))


@_POSIX_ONLY
def test_symlink_retargeted_is_mismatch_even_inside_entry(tmp_path):
    entry = tmp_path / "entry"
    _write_files(entry, {"a.py": b"a\n", "b.py": b"b\n"})
    (entry / "link.py").symlink_to("a.py")
    write_entry_manifest(str(entry))
    verify_cache_entry(str(entry))
    (entry / "link.py").unlink()
    (entry / "link.py").symlink_to("b.py")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_symlink_retargeted_to_external_is_detected(tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_bytes(b"x\n")
    entry = tmp_path / "entry"
    _write_files(entry, {"a.py": b"a\n"})
    (entry / "link.py").symlink_to("a.py")
    write_entry_manifest(str(entry))
    (entry / "link.py").unlink()
    (entry / "link.py").symlink_to(outside)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_unlisted_symlink_is_refused_as_symlink(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    (entry / "site-packages" / "pkg" / "link.py").symlink_to("__init__.py")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_unlisted_directory_symlink_is_refused(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    entry = _entry_with_manifest(tmp_path)
    (entry / "dirlink").symlink_to(outside, target_is_directory=True)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_listed_file_replaced_by_symlink_is_refused(tmp_path):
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
def test_listed_symlink_replaced_by_regular_file_is_refused(tmp_path):
    entry = tmp_path / "entry"
    _write_files(entry, {"a.py": b"a\n"})
    (entry / "link.py").symlink_to("a.py")
    write_entry_manifest(str(entry))
    (entry / "link.py").unlink()
    (entry / "link.py").write_bytes(b"a\n")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_venv_like_tree_with_external_interpreter_symlink_round_trips(tmp_path):
    entry = tmp_path / "entry"
    _write_files(
        entry,
        {
            "venv/pyvenv.cfg": b"home = /usr/bin\n",
            "venv/lib/python3.12/site-packages/pkg/__init__.py": b"x = 1\n",
            "venv/lib/python3.12/site-packages/pkg/__pycache__/__init__.cpython-312.pyc": b"c",
        },
    )
    bin_dir = entry / "venv" / "bin"
    bin_dir.mkdir()
    (bin_dir / "python").symlink_to("/usr/bin/env")
    (bin_dir / "python3").symlink_to("python")
    (bin_dir / "python3.12").symlink_to("python3")
    (entry / "venv" / "lib64").symlink_to("lib", target_is_directory=True)
    write_entry_manifest(str(entry), key="venv-key")
    records = _records(entry)
    assert records["venv/bin/python"]["symlink"] == "external"
    assert records["venv/bin/python3"]["symlink"] == "python"
    assert records["venv/lib64"]["symlink"] == "lib"
    verify_cache_entry(str(entry))
    # Retargeting the interpreter to another external binary still reads "external",
    # which the manifest cannot pin; retargeting it inside the entry is detected.
    (bin_dir / "python").unlink()
    (bin_dir / "python").symlink_to("python3.12")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_unlisted_external_interpreter_symlink_is_refused(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    (entry / "python").symlink_to("/usr/bin/env")
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_fifo_in_tree_is_refused_without_opening(tmp_path, monkeypatch):
    entry = tmp_path / "entry"
    _write_files(entry, {"a.py": b"a\n"})
    os.mkfifo(entry / "pipe")
    with pytest.raises(IntegrityError) as exc:
        write_entry_manifest(str(entry))
    assert exc.value.reason == "special"
    (entry / "pipe").unlink()
    write_entry_manifest(str(entry))
    os.mkfifo(entry / "pipe")
    opened: list[str] = []
    real_open = os.open
    monkeypatch.setattr(
        os, "open", lambda p, *a, **k: opened.append(str(p)) or real_open(p, *a, **k)
    )
    with pytest.raises(IntegrityError) as exc_verify:
        verify_cache_entry(str(entry))
    assert exc_verify.value.reason == "special"
    assert not any(p.endswith("pipe") for p in opened)


@_POSIX_ONLY
def test_listed_file_replaced_by_fifo_is_refused_without_hanging(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    target = entry / "site-packages" / "pkg" / "__init__.py"
    target.unlink()
    os.mkfifo(target)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "special"


@_POSIX_ONLY
def test_permission_error_on_listed_file_is_integrity_error(tmp_path, monkeypatch):
    entry = _entry_with_manifest(tmp_path)
    real_open = os.open

    def deny(path, *args, **kwargs):
        if str(path).endswith("__init__.py"):
            raise PermissionError(errno.EACCES, "denied")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "unreadable"


@_POSIX_ONLY
def test_unreadable_directory_is_integrity_error(tmp_path, monkeypatch):
    entry = _entry_with_manifest(tmp_path)

    def boom(path):
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "scandir", boom)
    with pytest.raises(IntegrityError) as exc:
        verify_cache_entry(str(entry))
    assert exc.value.reason == "unreadable"


def test_file_where_directory_expected_is_integrity_error(tmp_path):
    entry = _entry_with_manifest(tmp_path)
    pkg = entry / "site-packages" / "pkg"
    for child in pkg.iterdir():
        child.unlink()
    pkg.rmdir()
    pkg.write_text("now a file", encoding="utf-8")
    with pytest.raises(IntegrityError):
        verify_cache_entry(str(entry))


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


def _patch_install(monkeypatch, fake_dist, tmp_path: Path, *, package: Path | None = None) -> None:
    """Patch the distribution lookup and the imported package directory."""

    def fake_distribution(name: str):
        assert name == "codecell"
        return fake_dist

    monkeypatch.setattr(importlib.metadata, "distribution", fake_distribution)
    pkg = package if package is not None else tmp_path / "codecell"
    monkeypatch.setattr(integrity, "_package_dir", lambda: os.path.realpath(pkg))


_BASE_FILES = {
    "codecell/__init__.py": b"VERSION = '1'\n",
    "codecell/_inner.py": b"def f():\n    return 1\n",
    "codecell/data/schema.json": b"{}\n",
    "codecell-0.3.1.dist-info/METADATA": b"Name: codecell\n",
}


def test_verify_codecell_files_against_fake_record(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    assert verify_codecell_files() is VERIFIED


def test_verify_codecell_files_checks_non_py_files(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    (tmp_path / "codecell" / "data" / "schema.json").write_bytes(b"{evil}\n")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "mismatch"


def test_verify_codecell_files_checks_listed_bytecode(monkeypatch, tmp_path):
    files = dict(_BASE_FILES)
    files["codecell/__pycache__/_inner.cpython-312.pyc"] = b"bytecode"
    fake = _fake_install(tmp_path, files)
    _patch_install(monkeypatch, fake, tmp_path)
    assert verify_codecell_files() is VERIFIED
    (tmp_path / "codecell" / "__pycache__" / "_inner.cpython-312.pyc").write_bytes(b"evil")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "mismatch"


def test_verify_codecell_files_detects_tampered_module(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    (tmp_path / "codecell" / "_inner.py").write_bytes(b"def f():\n    return 999\n")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "mismatch"


def test_verify_codecell_files_detects_missing_module(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    (tmp_path / "codecell" / "_inner.py").unlink()
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "missing"


def test_verify_codecell_files_detects_extra_file(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    (tmp_path / "codecell" / "evil.py").write_bytes(b"import os\n")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "unlisted"
    (tmp_path / "codecell" / "evil.py").unlink()
    (tmp_path / "codecell" / "evil.pth").write_bytes(b"import os\n")
    with pytest.raises(IntegrityError) as exc_pth:
        verify_codecell_files()
    assert exc_pth.value.reason == "unlisted"


def test_verify_codecell_files_unlisted_bytecode_policy(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    cache = tmp_path / "codecell" / "__pycache__"
    cache.mkdir()
    (cache / "_inner.cpython-312.pyc").write_bytes(b"created by the running python")
    assert verify_codecell_files() is VERIFIED
    assert verify_codecell_files(tolerate_bytecode=True) is VERIFIED
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files(tolerate_bytecode=False)
    assert exc.value.reason == "unlisted_bytecode"
    # A .pyc outside __pycache__ is a sourceless import path and never tolerated.
    (tmp_path / "codecell" / "sourceless.pyc").write_bytes(b"x")
    with pytest.raises(IntegrityError) as exc_loose:
        verify_codecell_files()
    assert exc_loose.value.reason == "unlisted"


@_POSIX_ONLY
def test_verify_codecell_files_rejects_symlink_outside_package(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    outside = tmp_path / "outside.py"
    outside.write_bytes(b"def f():\n    return 1\n")
    inner = tmp_path / "codecell" / "_inner.py"
    inner.unlink()
    inner.symlink_to(outside)
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "symlink"


@_POSIX_ONLY
def test_verify_codecell_files_rejects_unlisted_symlink(monkeypatch, tmp_path):
    fake = _fake_install(tmp_path, _BASE_FILES)
    _patch_install(monkeypatch, fake, tmp_path)
    (tmp_path / "codecell" / "link.py").symlink_to("_inner.py")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "symlink"


def test_verify_codecell_files_wrong_copy_is_unverifiable(monkeypatch, tmp_path):
    """The dist-info describes one copy while another copy is imported."""
    installed = tmp_path / "site"
    imported = tmp_path / "imported"
    installed.mkdir()
    fake = _fake_install(installed, _BASE_FILES)
    _write_files(imported, {"codecell/__init__.py": b"evil\n"})
    _patch_install(monkeypatch, fake, installed, package=imported / "codecell")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "unverifiable"
    assert verify_codecell_files(allow_unverified=True) is UNVERIFIABLE


def test_verify_codecell_files_without_dist_info(monkeypatch):
    def missing_distribution(name: str):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "distribution", missing_distribution)
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "unverifiable"
    assert verify_codecell_files(allow_unverified=True) is UNVERIFIABLE


def test_verify_codecell_files_without_record(monkeypatch, tmp_path):
    _patch_install(monkeypatch, _FakeDist(tmp_path, None), tmp_path)
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "unverifiable"
    assert verify_codecell_files(allow_unverified=True) is UNVERIFIABLE


def test_verify_codecell_files_record_without_package_entries(monkeypatch, tmp_path):
    (tmp_path / "codecell").mkdir()
    record = "codecell-0.3.1.dist-info/METADATA,sha256=abc,1\n"
    _patch_install(monkeypatch, _FakeDist(tmp_path, record), tmp_path)
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "unverifiable"
    assert verify_codecell_files(allow_unverified=True) is UNVERIFIABLE


def test_verify_codecell_files_editable_install_is_unverifiable(monkeypatch, tmp_path):
    """Editable installs list only a .pth or finder file, no codecell/ rows."""
    record = "__editable__.codecell-0.3.1.pth,sha256=abc,1\n"
    _patch_install(monkeypatch, _FakeDist(tmp_path, record), tmp_path, package=tmp_path / "src")
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "unverifiable"


def test_record_rows_are_parsed_as_csv(monkeypatch, tmp_path):
    """Quoted fields with commas and embedded newlines survive csv parsing."""
    data = b"x = 1\n"
    files = {"codecell/__init__.py": data, "codecell/a,b.py": data}
    _write_files(tmp_path, files)
    record = (
        f"codecell/__init__.py,sha256={_b64_sha256(data)},{len(data)}\r\n"
        f'"codecell/a,b.py",sha256={_b64_sha256(data)},{len(data)}\r\n'
        f'"codecell-0.3.1.dist-info/ME\nTA",,\r\n'
    )
    _patch_install(monkeypatch, _FakeDist(tmp_path, record), tmp_path)
    assert verify_codecell_files() is VERIFIED


@pytest.mark.parametrize(
    "row",
    [
        "codecell/_inner.py,md5=abc,1",
        "codecell/_inner.py,sha256=***,1",
        "codecell/_inner.py,sha256=abc",
        "codecell/../escape.py,sha256=" + "A" * 43 + ",1",
        "codecell/_inner.py",
        "codecell/a:b.py,sha256=" + "A" * 43 + ",1",
        "codecell/a\\b.py,sha256=" + "A" * 43 + ",1",
        "codecell/_inner.py,,",
    ],
)
def test_verify_codecell_files_bad_record_manifest(monkeypatch, tmp_path, row):
    _write_files(tmp_path, {"codecell/_inner.py": b"x = 1\n"})
    _patch_install(monkeypatch, _FakeDist(tmp_path, row + "\n"), tmp_path)
    with pytest.raises(IntegrityError) as exc:
        verify_codecell_files()
    assert exc.value.reason == "bad_manifest"
