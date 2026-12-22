"""Manifest parsing and the accept/refuse policy (#44)."""

from __future__ import annotations

import hashlib
import http.client
import inspect
import ipaddress
import json
import os
import platform
import re
import stat
import sys
import sysconfig
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass, replace
from email.parser import BytesParser
from functools import lru_cache
from html.parser import HTMLParser
from typing import Any, Protocol, runtime_checkable

from ._deps_types import (
    BudgetExceeded,
    Budgets,
    ManifestRejected,
    Requirement,
    ResolutionError,
    ResolvedSet,
    ResolvedWheel,
)

# ---------------------------------------------------------------------------
# PEP 440 versions and specifiers (stdlib-only subset used by resolver too)
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(
    r"""
    ^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$
    """,
    re.IGNORECASE | re.VERBOSE,
)

_PRE_NORMAL = {
    "alpha": "a",
    "a": "a",
    "beta": "b",
    "b": "b",
    "c": "rc",
    "rc": "rc",
    "pre": "rc",
    "preview": "rc",
}
_PRE_RANK = {"a": 0, "b": 1, "rc": 2}


@dataclass(frozen=True)
class _Version:
    raw: str
    epoch: int
    release: tuple[int, ...]
    pre: tuple[str, int] | None
    post: int | None
    dev: int | None
    local: tuple[str, ...] | None


@lru_cache(maxsize=4096)
def _parse_version(text: str) -> _Version:
    m = _VERSION_RE.match(text)
    if not m:
        raise ValueError(f"invalid version: {text!r}")
    epoch = int(m.group("epoch")) if m.group("epoch") else 0
    release = tuple(int(part) for part in m.group("release").split("."))
    pre: tuple[str, int] | None = None
    if m.group("pre_l") is not None:
        pre = (_PRE_NORMAL[m.group("pre_l").lower()], int(m.group("pre_n") or 0))
    post: int | None = None
    if m.group("post_l") is not None or m.group("post_n1") is not None:
        post = int(m.group("post_n1") or m.group("post_n2") or 0)
    dev: int | None = None
    if m.group("dev_l") is not None:
        dev = int(m.group("dev_n") or 0)
    local: tuple[str, ...] | None = None
    if m.group("local") is not None:
        local = tuple(re.split(r"[-_.]", m.group("local").lower()))
    return _Version(
        raw=text.strip(),
        epoch=epoch,
        release=release,
        pre=pre,
        post=post,
        dev=dev,
        local=local,
    )


def _release_key(release: tuple[int, ...]) -> tuple[int, ...]:
    parts = list(release)
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _same_base(a: _Version, b: _Version) -> bool:
    return a.epoch == b.epoch and _release_key(a.release) == _release_key(b.release)


def _format_version(v: _Version) -> str:
    parts: list[str] = []
    if v.epoch:
        parts.append(f"{v.epoch}!")
    parts.append(".".join(str(part) for part in v.release))
    if v.pre is not None:
        parts.append(f"{v.pre[0]}{v.pre[1]}")
    if v.post is not None:
        parts.append(f".post{v.post}")
    if v.dev is not None:
        parts.append(f".dev{v.dev}")
    if v.local is not None:
        parts.append("+" + ".".join(v.local))
    return "".join(parts)


def _version_key(v: _Version, *, public: bool) -> tuple[Any, ...]:
    if v.pre is None:
        if v.post is None and v.dev is not None:
            pre_key: tuple[int, ...] = (-1, 0, 0)
        else:
            pre_key = (1, 0, 0)
    else:
        pre_key = (0, _PRE_RANK[v.pre[0]], v.pre[1])
    post_key = (-1, 0) if v.post is None else (0, v.post)
    dev_key = (1, 0) if v.dev is None else (0, v.dev)
    if public or v.local is None:
        local_key: tuple[Any, ...] = (0, ())
    else:
        segments = tuple((1, int(part)) if part.isdigit() else (0, part) for part in v.local)
        local_key = (1, segments)
    return (v.epoch, _release_key(v.release), pre_key, post_key, dev_key, local_key)


def _prefix_release_matches(prefix: tuple[int, ...], release: tuple[int, ...]) -> bool:
    padded = release + (0,) * max(0, len(prefix) - len(release))
    return padded[: len(prefix)] == prefix


_CLAUSE_RE = re.compile(r"^\s*(===|~=|==|!=|<=|>=|<|>)\s*(\S+)\s*$")


@lru_cache(maxsize=1024)
def _parse_specifier(specifier: str) -> tuple[tuple[str, str], ...]:
    if not specifier:
        return ()
    clauses: list[tuple[str, str]] = []
    for part in specifier.split(","):
        m = _CLAUSE_RE.match(part)
        if not m:
            raise ValueError(f"invalid specifier clause {part!r}")
        op, token = m.groups()
        if op == "===":
            pass
        elif token.endswith(".*"):
            if op not in ("==", "!="):
                raise ValueError(f"wildcard not allowed with {op}")
            base_text = token[:-2]
            if not base_text:
                raise ValueError("empty wildcard version")
            base = _parse_version(base_text)
            if (
                base.pre is not None
                or base.post is not None
                or base.dev is not None
                or base.local is not None
            ):
                raise ValueError("wildcard requires a plain release version")
        else:
            version = _parse_version(token)
            if op == "~=":
                if len(version.release) < 2:
                    raise ValueError("~= requires at least two release segments")
                if version.local is not None:
                    raise ValueError("local version not allowed with ~=")
            elif op in ("<", "<=", ">", ">="):
                if version.local is not None:
                    raise ValueError("local version not allowed")
        clauses.append((op, token))
    return tuple(clauses)


def _validate_specifier(text: str) -> str:
    text = text.strip()
    if not text:
        return ""
    clauses = _parse_specifier(text)
    return ",".join(f"{op}{token}" for op, token in clauses)


def _clause_matches(op: str, token: str, version: _Version) -> bool:
    if op == "===":
        return _format_version(version).lower() == token.lower()
    if op in ("==", "!="):
        if token.endswith(".*"):
            base = _parse_version(token[:-2])
            matched = version.epoch == base.epoch and _prefix_release_matches(
                base.release, version.release
            )
        else:
            target = _parse_version(token)
            if target.local is None:
                matched = _version_key(version, public=True) == _version_key(target, public=True)
            else:
                matched = _version_key(version, public=False) == _version_key(target, public=False)
        return matched if op == "==" else not matched
    target = _parse_version(token)
    if op == "~=":
        prefix = target.release[:-1]
        return (
            version.epoch == target.epoch
            and _prefix_release_matches(prefix, version.release)
            and _version_key(version, public=True) >= _version_key(target, public=True)
        )
    if op == ">=":
        return _version_key(version, public=True) >= _version_key(target, public=True)
    if op == "<=":
        return _version_key(version, public=True) <= _version_key(target, public=True)
    if op == ">":
        if target.post is None and version.post is not None and _same_base(version, target):
            return False
        if version.local is not None and _same_base(version, target):
            return False
        return _version_key(version, public=True) > _version_key(target, public=True)
    if op == "<":
        if target.pre is None and version.pre is not None and _same_base(version, target):
            return False
        return _version_key(version, public=True) < _version_key(target, public=True)
    raise ValueError(f"unsupported operator: {op}")


def _specifier_matches(specifier: str, version: _Version) -> bool:
    if not specifier:
        return True
    return all(_clause_matches(op, token, version) for op, token in _parse_specifier(specifier))


# ---------------------------------------------------------------------------
# Marker evaluation (PEP 508 subset, stdlib only)
# ---------------------------------------------------------------------------


class _MarkerError(ValueError):
    """Internal marker syntax or variable error."""


_MARKER_VARS = frozenset(
    {
        "python_version",
        "python_full_version",
        "os_name",
        "sys_platform",
        "platform_release",
        "platform_system",
        "platform_version",
        "platform_machine",
        "platform_python_implementation",
        "implementation_name",
        "implementation_version",
    }
)

_MARKER_TOKEN_RE = re.compile(
    r"(?P<lparen>\()"
    r"|(?P<rparen>\))"
    r"|(?P<op>===|~=|==|!=|<=|>=|<|>)"
    r"|(?P<str>'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
)


def _tokenize_marker(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        m = _MARKER_TOKEN_RE.match(text, pos)
        if not m:
            raise _MarkerError(f"unexpected character {text[pos]!r} at offset {pos}")
        kind = m.lastgroup
        assert kind is not None
        tokens.append((kind, m.group(kind)))
        pos = m.end()
    return tokens


def _unquote_marker_string(raw: str) -> str:
    return re.sub(r"\\(.)", r"\1", raw[1:-1])


_MAX_MARKER_DEPTH = 64


class _MarkerParser:
    def __init__(self, tokens: list[tuple[str, str]], *, allow_extra: bool) -> None:
        self._tokens = tokens
        self._pos = 0
        self._allow_extra = allow_extra
        self._depth = 0

    def parse(self) -> tuple[Any, ...]:
        if not self._tokens:
            raise _MarkerError("empty marker")
        node = self._parse_or()
        if self._pos != len(self._tokens):
            raise _MarkerError(f"unexpected token {self._tokens[self._pos][1]!r}")
        return node

    def _peek(self) -> tuple[str, str] | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _accept_word(self, word: str) -> bool:
        tok = self._peek()
        if tok == ("ident", word):
            self._pos += 1
            return True
        return False

    def _parse_or(self) -> tuple[Any, ...]:
        nodes = [self._parse_and()]
        while self._accept_word("or"):
            nodes.append(self._parse_and())
        if len(nodes) == 1:
            return nodes[0]
        return ("or", tuple(nodes))

    def _parse_and(self) -> tuple[Any, ...]:
        nodes = [self._parse_primary()]
        while self._accept_word("and"):
            nodes.append(self._parse_primary())
        if len(nodes) == 1:
            return nodes[0]
        return ("and", tuple(nodes))

    def _parse_primary(self) -> tuple[Any, ...]:
        tok = self._peek()
        if tok == ("lparen", "("):
            self._pos += 1
            self._depth += 1
            if self._depth > _MAX_MARKER_DEPTH:
                raise _MarkerError("marker is too deeply nested")
            try:
                node = self._parse_or()
            finally:
                self._depth -= 1
            if self._peek() != ("rparen", ")"):
                raise _MarkerError("expected ')'")
            self._pos += 1
            return node
        lhs = self._parse_value()
        op = self._parse_operator()
        rhs = self._parse_value()
        return ("cmp", lhs, op, rhs)

    def _parse_operator(self) -> str:
        tok = self._peek()
        if tok is None:
            raise _MarkerError("expected comparison operator")
        if tok[0] == "op":
            self._pos += 1
            return tok[1]
        if tok == ("ident", "in"):
            self._pos += 1
            return "in"
        if tok == ("ident", "not"):
            nxt = self._tokens[self._pos + 1] if self._pos + 1 < len(self._tokens) else None
            if nxt == ("ident", "in"):
                self._pos += 2
                return "not in"
        raise _MarkerError(f"expected comparison operator, got {tok[1]!r}")

    def _parse_value(self) -> tuple[bool, str]:
        tok = self._peek()
        if tok is None:
            raise _MarkerError("expected marker value")
        self._pos += 1
        kind, value = tok
        if kind == "str":
            return (False, _unquote_marker_string(value))
        if kind == "ident":
            if value in ("and", "or", "not", "in"):
                raise _MarkerError(f"unexpected keyword {value!r}")
            if value == "extra":
                if not self._allow_extra:
                    raise _MarkerError("unknown marker variable: extra")
                return (True, "extra")
            if value not in _MARKER_VARS:
                raise _MarkerError(f"unknown marker variable: {value}")
            return (True, value)
        raise _MarkerError(f"expected marker value, got {value!r}")


def _parse_marker_ast(marker: str, *, allow_extra: bool = False) -> tuple[Any, ...]:
    try:
        return _MarkerParser(_tokenize_marker(marker), allow_extra=allow_extra).parse()
    except RecursionError as exc:
        raise _MarkerError("marker is too deeply nested") from exc


def _eval_marker_ast(node: tuple[Any, ...], env: dict[str, str]) -> bool:
    kind = node[0]
    if kind == "or":
        return any(_eval_marker_ast(child, env) for child in node[1])  # type: ignore[union-attr]
    if kind == "and":
        return all(_eval_marker_ast(child, env) for child in node[1])  # type: ignore[union-attr]
    _, lhs_spec, op, rhs_spec = node
    lhs_var, lhs_val = lhs_spec  # type: ignore[misc]
    rhs_var, rhs_val = rhs_spec  # type: ignore[misc]
    lhs = env[lhs_val] if lhs_var else lhs_val
    rhs = env[rhs_val] if rhs_var else rhs_val
    assert isinstance(op, str)
    if (lhs_var and lhs_val == "extra") or (rhs_var and rhs_val == "extra"):
        lhs = _normalize_extra(lhs)
        rhs = _normalize_extra(rhs)
    return _compare_marker(lhs, op, rhs)


def _compare_marker(lhs: str, op: str, rhs: str) -> bool:
    if op == "in":
        return lhs in rhs
    if op == "not in":
        return lhs not in rhs
    try:
        specifier = _validate_specifier(op + rhs)
        version = _parse_version(lhs)
    except ValueError:
        pass
    else:
        if specifier:
            return _specifier_matches(specifier, version)
    if op in ("==", "==="):
        return lhs == rhs
    if op == "!=":
        return lhs != rhs
    if op == "<=":
        return lhs <= rhs
    if op == ">=":
        return lhs >= rhs
    if op == "<":
        return lhs < rhs
    if op == ">":
        return lhs > rhs
    raise _MarkerError(f"cannot compare {lhs!r} {op} {rhs!r}")


def _implementation_version() -> str:
    impl_version = sys.implementation.version
    text = f"{impl_version.major}.{impl_version.minor}.{impl_version.micro}"
    if impl_version.releaselevel != "final":
        short = {"alpha": "a", "beta": "b", "candidate": "rc"}.get(
            impl_version.releaselevel, impl_version.releaselevel
        )
        text += f"{short}{impl_version.serial}"
    return text


def _environment() -> dict[str, str]:
    info = sys.version_info
    return {
        "os_name": os.name,
        "sys_platform": sys.platform,
        "platform_machine": platform.machine(),
        "platform_python_implementation": platform.python_implementation(),
        "platform_release": platform.release(),
        "platform_system": platform.system(),
        "platform_version": platform.version(),
        "python_version": f"{info.major}.{info.minor}",
        "python_full_version": platform.python_version(),
        "implementation_name": sys.implementation.name,
        "implementation_version": _implementation_version(),
    }


def _marker_applies(
    marker: str,
    *,
    allow_extra: bool = False,
    extra: str = "",
    env: dict[str, str] | None = None,
) -> bool:
    """Evaluate *marker*; raise ``_MarkerError`` on syntax or variable errors."""
    ast = _parse_marker_ast(marker, allow_extra=allow_extra)
    values = dict(_environment() if env is None else env)
    if allow_extra:
        values["extra"] = extra
    try:
        return _eval_marker_ast(ast, values)
    except RecursionError as exc:
        raise _MarkerError("marker is too deeply nested") from exc


# ---------------------------------------------------------------------------
# Requirement parsing (PEP 508 subset, stdlib only)
# ---------------------------------------------------------------------------

_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_REQ_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"\s*(?:\[(?P<extras>[^\]]*)\])?"
    r"\s*(?P<rest>.*)$"
)
_DIRECT_URL_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"\s*(?:\[(?P<extras>[^\]]*)\])?\s*@\s*(?P<url>.+?)\s*$"
)
_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")
_PATH_PREFIX_RE = re.compile(r"^(?:\.\.?[\\/]|/|\\|~[\\/]|[A-Za-z]:[\\/])")
_ARCHIVE_SUFFIX_RE = re.compile(r"\.(?:whl|zip|tgz|tar\.gz|tar\.bz2|tar\.xz)$", re.IGNORECASE)
_EGG_RE = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")
_HASH_RE = re.compile(r"^(sha256|sha384|sha512):([0-9a-fA-F]+)$")
_HASH_HEX_LEN = {"sha256": 64, "sha384": 96, "sha512": 128}


def _normalize_name(name: str) -> str:
    """Normalise a project name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _normalize_extra(extra: str) -> str:
    """Normalise an extra name per PEP 685."""
    return re.sub(r"[-_.]+", "-", extra).lower()


def _leading_name(text: str) -> str | None:
    m = re.match(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", text)
    return _normalize_name(m.group(0)) if m else None


def _egg_name(text: str) -> str | None:
    m = _EGG_RE.search(text)
    return _normalize_name(m.group(1)) if m else None


def _classify_option(token: str) -> str:
    low = token.lower()
    head = re.split(r"[=\s]", low, maxsplit=1)[0]
    if head in ("-e", "--editable"):
        return "editable"
    if head in ("-r", "--requirement", "-c", "--constraint"):
        return "nested_file"
    if head in (
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "--no-index",
        "--trusted-host",
    ):
        return "index_option"
    if low.startswith("--editable") or (low.startswith("-e") and not low.startswith("--")):
        return "editable"
    if low.startswith(("--requirement", "--constraint")) or (
        low.startswith(("-r", "-c")) and not low.startswith("--")
    ):
        return "nested_file"
    if low.startswith(
        ("--index-url", "--extra-index-url", "--find-links", "--no-index", "--trusted-host")
    ) or (low.startswith(("-i", "-f")) and not low.startswith("--")):
        return "index_option"
    return "option"


def _scan_tokens(text: str) -> list[tuple[int, int, str]]:
    """Split *text* on whitespace outside single/double quotes, with spans."""
    spans: list[tuple[int, int, str]] = []
    i = 0
    n = len(text)
    start: int | None = None
    quote: str | None = None
    while i < n:
        c = text[i]
        if quote is not None:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'":
            if start is None:
                start = i
            quote = c
            i += 1
            continue
        if c.isspace():
            if start is not None:
                spans.append((start, i, text[start:i]))
                start = None
            i += 1
            continue
        if start is None:
            start = i
        i += 1
    if start is not None:
        spans.append((start, n, text[start:]))
    return spans


def _validate_hash(digest: str, *, line: str, package: str | None) -> str:
    m = _HASH_RE.match(digest)
    if not m or len(m.group(2)) != _HASH_HEX_LEN[m.group(1)]:
        raise ManifestRejected(
            f"invalid --hash value {digest!r} in {line!r}",
            package=package,
            reason="bad_requirement",
        )
    return digest.lower()


def _strip_hashes(line: str, *, source_package: str | None) -> tuple[str, tuple[str, ...]]:
    spans = _scan_tokens(line)
    collected: list[str] = []
    cut = len(line)
    idx = len(spans) - 1
    while idx >= 0:
        start, _end, tok = spans[idx]
        if tok.startswith("--hash="):
            collected.append(
                _validate_hash(tok[len("--hash=") :], line=line, package=source_package)
            )
            cut = start
            idx -= 1
            continue
        if idx >= 1 and spans[idx - 1][2] == "--hash":
            prev_start = spans[idx - 1][0]
            collected.append(_validate_hash(tok, line=line, package=source_package))
            cut = prev_start
            idx -= 2
            continue
        break
    collected.reverse()
    return line[:cut].rstrip(), tuple(collected)


def _split_marker(text: str) -> tuple[str, str | None]:
    quote: str | None = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote is not None:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'":
            quote = c
            i += 1
            continue
        if c == ";":
            return text[:i], text[i + 1 :]
        i += 1
    return text, None


def _looks_like_path(text: str) -> bool:
    stripped = text.strip()
    if stripped in (".", ".."):
        return True
    if _PATH_PREFIX_RE.match(stripped):
        return True
    if _ARCHIVE_SUFFIX_RE.search(stripped):
        return True
    spans = _scan_tokens(stripped)
    if spans:
        first = spans[0][2]
        if "/" in first or "\\" in first:
            return True
        if _ARCHIVE_SUFFIX_RE.search(first):
            return True
    try:
        if stripped and os.path.lexists(stripped):
            return True
    except (OSError, ValueError):
        pass
    return False


def _parse_extras(raw: str, *, original: str, package: str) -> tuple[str, ...]:
    parts = [part.strip() for part in raw.split(",")]
    if any(not part for part in parts):
        raise ManifestRejected(
            f"invalid extras in {original!r}", package=package, reason="bad_requirement"
        )
    normalized: set[str] = set()
    for part in parts:
        if not _NAME_RE.match(part):
            raise ManifestRejected(
                f"invalid extra {part!r} in {original!r}",
                package=package,
                reason="bad_requirement",
            )
        normalized.add(_normalize_extra(part))
    return tuple(sorted(normalized))


def _parse_requirement_text(
    text: str, *, allow_hashes: bool, source_package: str | None = None
) -> Requirement:
    """Parse one PEP 508 requirement and apply the refusal policy.

    The marker is stored as text and is not evaluated here.
    """
    line = text.strip()
    if not line:
        raise ManifestRejected("empty requirement", reason="bad_requirement")
    if line.startswith("-"):
        token = line.split(None, 1)[0]
        raise ManifestRejected(
            f"manifest option refused: {line}",
            package=source_package,
            reason=_classify_option(token),
        )
    hashes: tuple[str, ...] = ()
    core = line
    if allow_hashes:
        core, hashes = _strip_hashes(line, source_package=_leading_name(line) or source_package)
        core = core.strip()
    left, marker = _split_marker(core)
    left = left.strip()
    if not left:
        raise ManifestRejected(
            f"missing requirement name in {line!r}",
            package=source_package,
            reason="bad_requirement",
        )
    left_tokens = _scan_tokens(left)
    for _start, _end, tok in left_tokens:
        if tok.startswith("-"):
            raise ManifestRejected(
                f"requirement option refused: {line}",
                package=_leading_name(left) or source_package,
                reason=_classify_option(tok),
            )
    if left.startswith(_VCS_PREFIXES):
        raise ManifestRejected(
            f"VCS requirement refused: {left}",
            package=_egg_name(left) or source_package,
            reason="vcs",
        )
    if left.startswith("file:"):
        raise ManifestRejected(
            f"local path requirement refused: {left}",
            package=source_package,
            reason="path",
        )
    if left.startswith(("http://", "https://")):
        raise ManifestRejected(
            f"direct URL requirement refused: {left}",
            package=_egg_name(left) or source_package,
            reason="url",
        )
    if "@" in left:
        m = _DIRECT_URL_RE.match(left)
        if not m:
            raise ManifestRejected(
                f"malformed direct reference: {left}",
                package=_leading_name(left) or source_package,
                reason="bad_requirement",
            )
        name = _normalize_name(m.group("name"))
        url = m.group("url").strip()
        if url.startswith(_VCS_PREFIXES):
            reason = "vcs"
        elif url.startswith("file:"):
            reason = "path"
        elif url.startswith(("http://", "https://")):
            reason = "url"
        elif _looks_like_path(url):
            reason = "path"
        else:
            reason = "url"
        raise ManifestRejected(
            f"direct reference refused ({reason}): {left}", package=name, reason=reason
        )
    if _looks_like_path(left):
        raise ManifestRejected(
            f"local path requirement refused: {left}",
            package=source_package,
            reason="path",
        )
    m = _REQ_RE.match(left)
    if not m:
        raise ManifestRejected(
            f"invalid requirement: {left}",
            package=source_package,
            reason="bad_requirement",
        )
    name = _normalize_name(m.group("name"))
    extras: tuple[str, ...] = ()
    extras_raw = m.group("extras")
    if extras_raw is not None:
        extras = _parse_extras(extras_raw, original=line, package=name)
    rest = m.group("rest").strip()
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    try:
        specifier = _validate_specifier(rest)
    except ValueError as exc:
        raise ManifestRejected(
            f"invalid version specifier in {line!r}: {exc}",
            package=name,
            reason="bad_requirement",
        ) from exc
    marker_text = ""
    if marker is not None:
        marker_text = marker.strip()
        if not marker_text:
            raise ManifestRejected(
                f"empty environment marker in {line!r}",
                package=name,
                reason="bad_marker",
            )
    return Requirement(
        name=name,
        extras=extras,
        specifier=specifier,
        marker=marker_text,
        hashes=hashes,
    )


def _evaluate_requirement_marker(
    requirement: Requirement, *, allow_extra: bool = False, extra: str = ""
) -> bool:
    if not requirement.marker:
        return True
    try:
        return _marker_applies(requirement.marker, allow_extra=allow_extra, extra=extra)
    except _MarkerError as exc:
        raise ManifestRejected(
            f"invalid environment marker {requirement.marker!r}: {exc}",
            package=requirement.name,
            reason="bad_marker",
        ) from exc


# ---------------------------------------------------------------------------
# requirements.txt and pyproject.toml parsing
# ---------------------------------------------------------------------------


def _strip_requirement_comment(line: str) -> str:
    quote: str | None = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote is not None:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'":
            quote = c
            i += 1
            continue
        if c == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
        i += 1
    return line


def _preprocess_requirements(text: str) -> list[str]:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"\\[ \t]*\n", "", text)
    lines: list[str] = []
    for raw in text.split("\n"):
        line = _strip_requirement_comment(raw).strip()
        if line:
            lines.append(line)
    return lines


def _parse_requirements_text(text: str) -> tuple[Requirement, ...]:
    accepted: list[Requirement] = []
    for line in _preprocess_requirements(text):
        req = _parse_requirement_text(line, allow_hashes=True)
        if _evaluate_requirement_marker(req):
            accepted.append(req)
    return tuple(accepted)


def _require_str_list(value: object, label: str) -> list[str]:
    if not isinstance(value, list):
        raise ManifestRejected(f"{label} must be an array of strings", reason="bad_toml")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ManifestRejected(f"{label} must be an array of strings", reason="bad_toml")
        result.append(item)
    return result


def _extract_project_data(
    data: dict[str, Any], *, extra: str | None, all_groups: bool
) -> tuple[list[str], dict[str, list[str]]]:
    project = data.get("project")
    if project is None:
        return [], {}
    if not isinstance(project, dict):
        raise ManifestRejected("[project] must be a table", reason="bad_toml")
    deps = _require_str_list(project.get("dependencies", []), "project.dependencies")
    optional_raw = project.get("optional-dependencies", {})
    groups: dict[str, list[str]] = {}
    if all_groups:
        if not isinstance(optional_raw, dict):
            raise ManifestRejected(
                "[project.optional-dependencies] must be a table", reason="bad_toml"
            )
        for key, value in optional_raw.items():
            groups[key] = _require_str_list(value, f"project.optional-dependencies.{key}")
    elif extra is not None:
        if not isinstance(optional_raw, dict):
            raise ManifestRejected(
                "[project.optional-dependencies] must be a table", reason="bad_toml"
            )
        target = _normalize_extra(extra)
        for key, value in optional_raw.items():
            if _normalize_extra(key) == target:
                groups[key] = _require_str_list(value, f"project.optional-dependencies.{key}")
    return deps, groups


def _pyproject_extract_tomllib(
    text: str, *, extra: str | None = None, all_groups: bool = False
) -> tuple[list[str], dict[str, list[str]]]:
    import tomllib

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestRejected(f"invalid pyproject.toml: {exc}", reason="bad_toml") from exc
    except RecursionError as exc:
        raise ManifestRejected(
            "invalid pyproject.toml: document is too deeply nested", reason="bad_toml"
        ) from exc
    return _extract_project_data(data, extra=extra, all_groups=all_groups)


# Restricted pyproject.toml fallback for Python 3.10 (no tomllib).
# It parses the TOML subset used by pyproject.toml, including dotted keys and
# inline tables, and rejects the same structural errors as tomllib: duplicate
# keys/tables, immutable inline tables, malformed values, and excessive nesting.

_MAX_TOML_DEPTH = 64
_TOML_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")
_TOML_INT_RE = re.compile(r"^[+-]?(?:0|[1-9](?:_?[0-9])*)$")
_TOML_HEX_RE = re.compile(r"^0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*$")
_TOML_OCT_RE = re.compile(r"^0o[0-7](?:_?[0-7])*$")
_TOML_BIN_RE = re.compile(r"^0b[01](?:_?[01])*$")
_TOML_FLOAT_RE = re.compile(
    r"^[+-]?(?:0|[1-9](?:_?[0-9])*)"
    r"(?:\.[0-9](?:_?[0-9])*(?:[eE][+-]?[0-9](?:_?[0-9])*)?|[eE][+-]?[0-9](?:_?[0-9])*)$"
)
_TOML_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TOML_TIME_RE = re.compile(r"^\d{2}:\d{2}:\d{2}(?:\.\d+)?$")
_TOML_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?$"
)
_TOML_ESCAPES = {
    "b": "\b",
    "t": "\t",
    "n": "\n",
    "f": "\f",
    "r": "\r",
    '"': '"',
    "\\": "\\",
}


class _TomlFallbackError(ValueError):
    """Internal restricted-TOML parse error."""


class _TomlParser:
    def __init__(self, text: str) -> None:
        self._text = text
        self._pos = 0
        self._n = len(text)
        self._depth = 0
        self._inline_depth = 0
        self._data: dict[str, Any] = {}
        self._current: dict[str, Any] = self._data
        self._current_path: tuple[str, ...] = ()
        self._declared_tables: set[tuple[str, ...]] = set()
        self._sealed_tables: set[tuple[str, ...]] = set()
        self._inline_result_ids: set[int] = set()

    def parse(self) -> dict[str, Any]:
        self._skip_ws_comments()
        while self._pos < self._n:
            if self._text[self._pos] == "[":
                self._parse_header()
            else:
                self._parse_statement()
            self._skip_ws_comments()
        return self._data

    def _peek(self) -> str:
        return self._text[self._pos] if self._pos < self._n else ""

    def _skip_inline(self) -> None:
        while self._pos < self._n and self._text[self._pos] in " \t":
            self._pos += 1

    def _skip_comment(self) -> None:
        if self._pos < self._n and self._text[self._pos] == "#":
            nl = self._text.find("\n", self._pos)
            self._pos = self._n if nl == -1 else nl

    def _skip_ws_comments(self) -> None:
        if self._inline_depth:
            self._skip_inline()
            return
        while self._pos < self._n:
            c = self._text[self._pos]
            if c in " \t\r\n":
                self._pos += 1
                continue
            if c == "#":
                self._skip_comment()
                continue
            break

    def _enter(self) -> None:
        self._depth += 1
        if self._depth > _MAX_TOML_DEPTH:
            raise _TomlFallbackError("document is too deeply nested")

    def _leave(self) -> None:
        self._depth -= 1

    def _finish_line(self) -> None:
        self._skip_inline()
        self._skip_comment()
        if self._pos < self._n:
            if self._text[self._pos] != "\n":
                raise _TomlFallbackError("trailing text after statement")
            self._pos += 1

    def _parse_header(self) -> None:
        self._pos += 1
        array_table = self._pos < self._n and self._text[self._pos] == "["
        if array_table:
            self._pos += 1
        path = self._parse_key_path()
        self._skip_inline()
        closing = "]]" if array_table else "]"
        if not self._text.startswith(closing, self._pos):
            raise _TomlFallbackError("malformed table header")
        self._pos += len(closing)
        self._finish_line()
        self._open_table(path, array=array_table)

    def _parse_key_path(self) -> tuple[str, ...]:
        parts: list[str] = []
        while True:
            self._skip_inline()
            c = self._peek()
            if c in ('"', "'"):
                part = self._parse_string(multiline=False, key=True)
            else:
                m = _TOML_BARE_KEY_RE.match(self._text, self._pos)
                if not m:
                    raise _TomlFallbackError("expected key")
                part = m.group(0)
                self._pos = m.end()
            parts.append(part)
            self._skip_inline()
            if self._pos < self._n and self._text[self._pos] == ".":
                self._pos += 1
                continue
            break
        return tuple(parts)

    def _descend(self, node: dict[str, Any], path: list[str], *, full_path: tuple[str, ...]):
        prefix: list[str] = []
        current = node
        for part in path:
            prefix.append(part)
            abs_path = full_path + tuple(prefix)
            if abs_path in self._sealed_tables:
                raise _TomlFallbackError("cannot extend inline table")
            existing = current.get(part)
            if existing is None:
                existing = {}
                current[part] = existing
            elif isinstance(existing, list):
                if not existing or not isinstance(existing[-1], dict):
                    raise _TomlFallbackError("cannot use array table as table")
                existing = existing[-1]
            elif not isinstance(existing, dict):
                raise _TomlFallbackError(f"key {part!r} conflicts with a table")
            current = existing
        return current

    def _open_table(self, path: tuple[str, ...], *, array: bool) -> None:
        if not path:
            raise _TomlFallbackError("empty table name")
        parent = self._descend(self._data, list(path[:-1]), full_path=())
        if array:
            existing = parent.get(path[-1])
            if existing is None:
                existing = []
                parent[path[-1]] = existing
            if not isinstance(existing, list):
                raise _TomlFallbackError("cannot redefine key as array of tables")
            element: dict[str, Any] = {}
            existing.append(element)
            self._current = element
            self._current_path = path + (f"\x00{len(existing) - 1}",)
            return
        if path in self._sealed_tables or path in self._declared_tables:
            raise _TomlFallbackError(f"duplicate table {path!r}")
        target = parent.get(path[-1])
        if target is None:
            target = {}
            parent[path[-1]] = target
        elif isinstance(target, list):
            raise _TomlFallbackError(f"cannot redeclare array table {path!r}")
        elif not isinstance(target, dict):
            raise _TomlFallbackError(f"cannot redefine key {path[-1]!r} as a table")
        self._declared_tables.add(path)
        self._current = target
        self._current_path = path

    def _parse_statement(self) -> None:
        key_path = self._parse_key_path()
        self._skip_inline()
        if self._pos >= self._n or self._text[self._pos] != "=":
            raise _TomlFallbackError("expected '=' after key")
        self._pos += 1
        value = self._parse_value()
        self._finish_line()
        self._assign(self._current, self._current_path, key_path, value)

    def _assign(
        self,
        container: dict[str, Any],
        base_path: tuple[str, ...],
        key_path: tuple[str, ...],
        value: Any,
    ) -> None:
        if not key_path:
            raise _TomlFallbackError("empty key")
        current = container
        prefix: list[str] = []
        for part in key_path[:-1]:
            prefix.append(part)
            abs_path = base_path + tuple(prefix)
            if abs_path in self._sealed_tables:
                raise _TomlFallbackError("cannot mutate inline table")
            existing = current.get(part)
            if existing is None:
                existing = {}
                current[part] = existing
            elif isinstance(existing, list):
                raise _TomlFallbackError("cannot use array table as key prefix")
            elif not isinstance(existing, dict):
                raise _TomlFallbackError(f"key {part!r} conflicts with a table")
            self._declared_tables.add(abs_path)
            current = existing
        last = key_path[-1]
        abs_path = base_path + key_path
        if last in current:
            raise _TomlFallbackError(f"duplicate key {last!r}")
        current[last] = value
        if isinstance(value, dict) and id(value) in self._inline_result_ids:
            self._sealed_tables.add(abs_path)

    def _parse_value(self) -> Any:
        self._skip_inline()
        if self._pos >= self._n:
            raise _TomlFallbackError("expected value")
        c = self._text[self._pos]
        if c == '"':
            return self._parse_string(multiline=self._text.startswith('"""', self._pos))
        if c == "'":
            return self._parse_string(multiline=self._text.startswith("'''", self._pos))
        if c == "[":
            return self._parse_array()
        if c == "{":
            return self._parse_inline_table()
        return self._parse_bare_value()

    def _parse_escape(self, *, multiline: bool) -> str | None:
        self._pos += 1
        if self._pos >= self._n:
            raise _TomlFallbackError("unterminated escape")
        esc = self._text[self._pos]
        if esc == "\n" and multiline:
            self._pos += 1
            while self._pos < self._n and self._text[self._pos] in " \t\n":
                self._pos += 1
            return None
        if esc in (" ", "\t") and multiline:
            j = self._pos
            while j < self._n and self._text[j] in " \t":
                j += 1
            if j < self._n and self._text[j] == "\n":
                self._pos = j + 1
                while self._pos < self._n and self._text[self._pos] in " \t\n":
                    self._pos += 1
                return None
            raise _TomlFallbackError("invalid escape")
        if esc in _TOML_ESCAPES:
            self._pos += 1
            return _TOML_ESCAPES[esc]
        if esc in ("u", "U"):
            size = 4 if esc == "u" else 8
            digits = self._text[self._pos + 1 : self._pos + 1 + size]
            if len(digits) != size or not re.fullmatch(r"[0-9A-Fa-f]+", digits):
                raise _TomlFallbackError("invalid unicode escape")
            codepoint = int(digits, 16)
            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                raise _TomlFallbackError("invalid unicode code point")
            self._pos += 1 + size
            return chr(codepoint)
        raise _TomlFallbackError(f"invalid escape \\{esc}")

    def _parse_string(self, *, multiline: bool, key: bool = False) -> str:
        quote = self._text[self._pos]
        if multiline:
            if key:
                raise _TomlFallbackError("multiline strings cannot be keys")
            self._pos += 3
            if self._pos < self._n and self._text[self._pos] == "\n":
                self._pos += 1
            out: list[str] = []
            while self._pos < self._n:
                if self._text.startswith(quote * 3, self._pos):
                    count = 0
                    while self._pos + count < self._n and self._text[self._pos + count] == quote:
                        count += 1
                    extra = min(count - 3, 2)
                    out.append(quote * extra)
                    self._pos += 3 + extra
                    return "".join(out)
                c = self._text[self._pos]
                if quote == '"' and c == "\\":
                    escaped = self._parse_escape(multiline=True)
                    if escaped is not None:
                        out.append(escaped)
                    continue
                if c in ("\n", "\t"):
                    out.append(c)
                    self._pos += 1
                    continue
                if ord(c) < 0x20 or ord(c) == 0x7F:
                    raise _TomlFallbackError("control character in string")
                out.append(c)
                self._pos += 1
            raise _TomlFallbackError("unterminated multiline string")
        self._pos += 1
        out = []
        while self._pos < self._n:
            c = self._text[self._pos]
            if c == quote:
                self._pos += 1
                return "".join(out)
            if c in ("\n", "\r"):
                raise _TomlFallbackError("newline in string")
            if quote == '"' and c == "\\":
                escaped = self._parse_escape(multiline=False)
                if escaped is not None:
                    out.append(escaped)
                continue
            if (ord(c) < 0x20 and c != "\t") or ord(c) == 0x7F:
                raise _TomlFallbackError("control character in string")
            out.append(c)
            self._pos += 1
        raise _TomlFallbackError("unterminated string")

    def _parse_array(self) -> list[Any]:
        self._pos += 1
        self._enter()
        values: list[Any] = []
        try:
            while True:
                self._skip_ws_comments()
                if self._pos >= self._n:
                    raise _TomlFallbackError("unterminated array")
                if self._text[self._pos] == "]":
                    self._pos += 1
                    return values
                values.append(self._parse_value())
                self._skip_ws_comments()
                if self._pos >= self._n:
                    raise _TomlFallbackError("unterminated array")
                if self._text[self._pos] == ",":
                    self._pos += 1
                    continue
                if self._text[self._pos] == "]":
                    self._pos += 1
                    return values
                raise _TomlFallbackError("expected ',' or ']' in array")
        finally:
            self._leave()

    def _parse_inline_table(self) -> dict[str, Any]:
        self._pos += 1
        self._enter()
        self._inline_depth += 1
        result: dict[str, Any] = {}
        self._inline_result_ids.add(id(result))
        try:
            self._skip_inline()
            if self._pos >= self._n:
                raise _TomlFallbackError("unterminated inline table")
            if self._text[self._pos] == "}":
                self._pos += 1
                return result
            while True:
                self._skip_inline()
                if self._pos >= self._n:
                    raise _TomlFallbackError("unterminated inline table")
                if self._text[self._pos] in ("\n", "\r"):
                    raise _TomlFallbackError("newline in inline table")
                if self._text[self._pos] == "}":
                    raise _TomlFallbackError("trailing comma in inline table")
                key_path = self._parse_key_path()
                self._skip_inline()
                if self._pos >= self._n or self._text[self._pos] != "=":
                    raise _TomlFallbackError("expected '=' in inline table")
                self._pos += 1
                value = self._parse_value()
                self._skip_inline()
                if self._pos < self._n and self._text[self._pos] in ("\n", "\r"):
                    raise _TomlFallbackError("newline in inline table")
                self._insert_inline(result, (), key_path, value)
                if self._pos < self._n and self._text[self._pos] == ",":
                    self._pos += 1
                    continue
                if self._pos < self._n and self._text[self._pos] == "}":
                    self._pos += 1
                    return result
                raise _TomlFallbackError("expected ',' or '}' in inline table")
        finally:
            self._inline_depth -= 1
            self._leave()

    def _insert_inline(
        self,
        container: dict[str, Any],
        base_path: tuple[str, ...],
        key_path: tuple[str, ...],
        value: Any,
    ) -> None:
        if not key_path:
            raise _TomlFallbackError("empty key")
        current = container
        prefix: list[str] = []
        for part in key_path[:-1]:
            prefix.append(part)
            existing = current.get(part)
            if existing is None:
                existing = {}
                current[part] = existing
            elif not isinstance(existing, dict):
                raise _TomlFallbackError(f"duplicate or conflicting key {part!r}")
            current = existing
        last = key_path[-1]
        if last in current:
            raise _TomlFallbackError(f"duplicate key {last!r}")
        current[last] = value
        abs_path = base_path + key_path
        if isinstance(value, dict) and id(value) in self._inline_result_ids:
            self._sealed_tables.add(abs_path)

    def _parse_bare_value(self) -> Any:
        start = self._pos
        while self._pos < self._n and self._text[self._pos] not in " \t\r\n,]}#":
            self._pos += 1
        token = self._text[start : self._pos]
        if token == "true":
            return True
        if token == "false":
            return False
        if token in ("inf", "+inf", "-inf", "nan", "+nan", "-nan"):
            return float(token)
        if _TOML_INT_RE.match(token):
            return int(token.replace("_", ""))
        if _TOML_HEX_RE.match(token):
            return int(token.replace("_", ""), 16)
        if _TOML_OCT_RE.match(token):
            return int(token.replace("_", ""), 8)
        if _TOML_BIN_RE.match(token):
            return int(token.replace("_", ""), 2)
        if _TOML_FLOAT_RE.match(token):
            return float(token.replace("_", ""))
        if _TOML_TIME_RE.match(token):
            return token
        if _TOML_DATE_RE.match(token):
            if self._pos < self._n and self._text[self._pos] in " \t":
                j = self._pos + 1
                while j < self._n and self._text[j] not in " \t\r\n,]}#":
                    j += 1
                tail = self._text[self._pos + 1 : j]
                combined = token + " " + tail
                if _TOML_DATETIME_RE.match(combined):
                    self._pos = j
                    return combined
            return token
        if _TOML_DATETIME_RE.match(token):
            return token
        raise _TomlFallbackError(f"invalid value {token!r}")


def _pyproject_extract_fallback(
    text: str, *, extra: str | None = None, all_groups: bool = False
) -> tuple[list[str], dict[str, list[str]]]:
    """Restricted pyproject.toml reader used on Python 3.10 (and for tests)."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        data = _TomlParser(normalized).parse()
    except _TomlFallbackError as exc:
        raise ManifestRejected(f"invalid pyproject.toml: {exc}", reason="bad_toml") from exc
    except RecursionError as exc:
        raise ManifestRejected(
            "invalid pyproject.toml: document is too deeply nested", reason="bad_toml"
        ) from exc
    return _extract_project_data(data, extra=extra, all_groups=all_groups)


def _select_extra_dependencies(groups: dict[str, list[str]], extra: str | None) -> list[str]:
    if extra is None:
        return []
    target = _normalize_extra(extra)
    selected: list[str] = []
    for key, values in groups.items():
        if _normalize_extra(key) == target:
            selected.extend(values)
    return selected


def _extract_pyproject_dependencies(
    text: str, *, extra: str | None = None, force_fallback: bool = False
) -> list[str]:
    if force_fallback or sys.version_info < (3, 11):
        deps, groups = _pyproject_extract_fallback(text, extra=extra)
    else:
        deps, groups = _pyproject_extract_tomllib(text, extra=extra)
    return [*deps, *_select_extra_dependencies(groups, extra)]


def _parse_pyproject_text(text: str, *, extra: str | None = None) -> tuple[Requirement, ...]:
    accepted: list[Requirement] = []
    for raw in _extract_pyproject_dependencies(text, extra=extra):
        req = _parse_requirement_text(raw, allow_hashes=False)
        if _evaluate_requirement_marker(req):
            accepted.append(req)
    return tuple(accepted)


def parse_manifest(
    text: str, *, kind: str = "requirements", extra: str | None = None
) -> tuple[Requirement, ...]:
    """Parse a caller manifest into accepted requirements.

    Args:
        text: ``requirements.txt`` text, or ``pyproject.toml`` text when
            ``kind="pyproject"`` (only ``[project].dependencies`` and the
            named optional-dependencies group are read).
        kind: ``"requirements"`` or ``"pyproject"``.
        extra: Optional-dependencies group to include for pyproject input.

    Returns:
        The accepted requirements, in manifest order.

    Raises:
        ManifestRejected: For a refused entry or option.
        ValueError: For an invalid ``kind`` or ``extra`` with ``requirements``.
    """
    if isinstance(text, str) and len(text) > _MAX_MANIFEST_CHARS:
        raise ManifestRejected(
            f"manifest exceeds the {_MAX_MANIFEST_CHARS} character size cap",
            reason="too_large",
        )
    if kind == "requirements":
        if extra is not None:
            raise ValueError("extra is only valid when kind='pyproject'")
        return _parse_requirements_text(text)
    if kind == "pyproject":
        return _parse_pyproject_text(text, extra=extra)
    raise ValueError(f"unsupported manifest kind: {kind!r}")


# ---------------------------------------------------------------------------
# Wheel compatibility tags (PEP 425 / PEP 427 / PEP 600 / PEP 656)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _InterpreterInfo:
    implementation: str
    python_version: tuple[int, int]
    python_full_version: str
    platform_system: str
    platform_machine: str
    glibc_version: tuple[int, int] | None = None
    musl_version: tuple[int, int] | None = None
    macos_version: tuple[int, int] | None = None
    pypy_abi: str = ""
    free_threaded: bool = False
    platform_tag: str = ""


def _split_major_minor(text: str) -> tuple[int, int] | None:
    m = re.match(r"^(\d+)\.(\d+)", text.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def _detect_glibc() -> tuple[int, int] | None:
    confstr = getattr(os, "confstr", None)
    if confstr is not None:
        try:
            raw = confstr("CS_GNU_LIBC_VERSION")
        except (ValueError, OSError):
            raw = None
        if raw:
            parts = raw.split()
            if len(parts) >= 2 and parts[0].lower() == "glibc":
                parsed = _split_major_minor(parts[1])
                if parsed is not None:
                    return parsed
    name, version = platform.libc_ver()
    if name.lower() == "glibc" and version:
        return _split_major_minor(version)
    return None


def _detect_musl() -> tuple[int, int] | None:
    # Only report musl when the running interpreter itself is linked against
    # musl; a musl loader installed beside a glibc interpreter is irrelevant.
    if _detect_glibc() is not None:
        return None
    try:
        name, version = platform.libc_ver()
    except OSError:
        return None
    if name.lower() == "musl" and version:
        return _split_major_minor(version)
    return None


def _detect_macos() -> tuple[int, int] | None:
    version = platform.mac_ver()[0]
    return _split_major_minor(version) if version else None


def _detect_pypy_abi() -> str:
    try:
        ext_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    except Exception:
        ext_suffix = None
    if isinstance(ext_suffix, str):
        m = re.search(r"pypy(\d+)-pp(\d+)", ext_suffix)
        if m:
            return f"pypy{m.group(1)}_pp{m.group(2)}"
    if sys.implementation.name == "pypy":
        ver = sys.version_info
        impl = sys.implementation.version
        return f"pypy{ver.major}{ver.minor}_pp{impl.major}{impl.minor}"
    return ""


def _detect_free_threaded() -> bool:
    try:
        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            return True
        ext_suffix = sysconfig.get_config_var("EXT_SUFFIX")
    except Exception:
        return False
    return isinstance(ext_suffix, str) and re.search(r"cpython-\d+t-", ext_suffix) is not None


def _current_interpreter_info() -> _InterpreterInfo:
    ver = sys.version_info
    system = platform.system()
    glibc = _detect_glibc() if system == "Linux" else None
    return _InterpreterInfo(
        implementation=sys.implementation.name,
        python_version=(ver.major, ver.minor),
        python_full_version=platform.python_version(),
        platform_system=system,
        platform_machine=platform.machine(),
        glibc_version=glibc,
        musl_version=_detect_musl() if system == "Linux" and glibc is None else None,
        macos_version=_detect_macos() if system == "Darwin" else None,
        pypy_abi=_detect_pypy_abi() if sys.implementation.name == "pypy" else "",
        free_threaded=_detect_free_threaded() if sys.implementation.name == "cpython" else False,
        platform_tag=sysconfig.get_platform().replace("-", "_").lower(),
    )


def _normalize_machine(machine: str, system: str) -> str:
    m = machine.lower()
    if system == "linux":
        return {"amd64": "x86_64", "arm64": "aarch64"}.get(m, m)
    if system == "darwin":
        return {"amd64": "x86_64"}.get(m, m)
    if system == "windows":
        if m in ("amd64", "x86_64"):
            return "amd64"
        if m in ("arm64", "aarch64"):
            return "arm64"
        if m in ("x86", "i386", "i586", "i686"):
            return "x86"
    return m


def _linux_platform_tags(info: _InterpreterInfo) -> list[str]:
    machine = _normalize_machine(info.platform_machine, "linux")
    tags: list[str] = []
    if info.glibc_version is not None:
        major, minor = info.glibc_version
        if major == 2:
            for glibc_minor in range(minor, 4, -1):
                tags.append(f"manylinux_2_{glibc_minor}_{machine}")
        else:
            tags.append(f"manylinux_{major}_{minor}_{machine}")
        if (major, minor) >= (2, 17):
            tags.append(f"manylinux2014_{machine}")
        if (major, minor) >= (2, 12):
            tags.append(f"manylinux2010_{machine}")
        if (major, minor) >= (2, 5):
            tags.append(f"manylinux1_{machine}")
    if info.musl_version is not None:
        musl_major, musl_minor = info.musl_version
        if musl_major == 1:
            for musl_m in range(musl_minor, 0, -1):
                tags.append(f"musllinux_1_{musl_m}_{machine}")
        else:
            tags.append(f"musllinux_{musl_major}_{musl_minor}_{machine}")
    tags.append(f"linux_{machine}")
    return tags


def _macos_platform_tags(version: tuple[int, int], arch: str) -> list[str]:
    major, minor = version
    versions: list[tuple[int, int]] = []
    if major >= 11:
        for mj in range(major, 10, -1):
            if mj == major:
                for mn in range(minor, -1, -1):
                    versions.append((major, mn))
            else:
                versions.append((mj, 0))
    else:
        for mn in range(minor, 3, -1):
            versions.append((10, mn))
    if arch == "arm64":
        versions = [item for item in versions if item >= (11, 0)]
        binary_formats = ("arm64", "universal2")
    elif arch == "x86_64":
        binary_formats = ("x86_64", "intel", "universal2", "fat64", "fat32")
        if major >= 11:
            versions.extend((10, mn) for mn in range(16, 3, -1))
    elif arch == "i386":
        binary_formats = ("i386", "intel", "fat32", "universal2")
        if major >= 11:
            versions.extend((10, mn) for mn in range(16, 3, -1))
    else:
        binary_formats = (arch,)
    return [
        f"macosx_{ver_major}_{ver_minor}_{fmt}"
        for ver_major, ver_minor in versions
        for fmt in binary_formats
    ]


def _windows_platform_tag(machine: str) -> str:
    normalized = _normalize_machine(machine, "windows")
    return {"amd64": "win_amd64", "arm64": "win_arm64", "x86": "win32"}.get(
        normalized, f"win_{normalized}"
    )


def _platform_tags(info: _InterpreterInfo) -> tuple[str, ...]:
    system = info.platform_system.lower()
    if system == "linux":
        return tuple(_linux_platform_tags(info))
    if system == "darwin":
        arch = _normalize_machine(info.platform_machine, "darwin")
        return tuple(_macos_platform_tags(info.macos_version or (11, 0), arch))
    if system == "windows":
        return (_windows_platform_tag(info.platform_machine),)
    return ()


def _supported_tags(
    info: _InterpreterInfo,
) -> tuple[tuple[str, str, str], ...]:
    """Return supported ``(python, abi, platform)`` tags in preference order."""
    major, minor = info.python_version
    impl = info.implementation.lower()
    plat_tags = _platform_tags(info)
    tags: list[tuple[str, str, str]] = []
    if impl == "cpython":
        interp = f"cp{major}{minor}"
        if info.free_threaded:
            abi = f"cp{major}{minor}t"
            for plat in plat_tags:
                tags.append((interp, abi, plat))
            for plat in plat_tags:
                tags.append((interp, "none", plat))
        else:
            for plat in plat_tags:
                tags.append((interp, interp, plat))
            for abi_minor in range(minor, 1, -1):
                py = f"cp{major}{abi_minor}"
                for plat in plat_tags:
                    tags.append((py, "abi3", plat))
            for plat in plat_tags:
                tags.append((interp, "none", plat))
    elif impl == "pypy":
        interp = f"pp{major}{minor}"
        abi_tags: list[str] = []
        if info.pypy_abi:
            abi_tags.append(info.pypy_abi.lower().replace("-", "_").replace(".", "_"))
        if interp not in abi_tags:
            abi_tags.append(interp)
        for abi in abi_tags:
            for plat in plat_tags:
                tags.append((interp, abi, plat))
        for plat in plat_tags:
            tags.append((interp, "none", plat))
    for plat in plat_tags:
        tags.append((f"py{major}{minor}", "none", plat))
        tags.append((f"py{major}", "none", plat))
    if impl == "cpython":
        tags.append((f"cp{major}{minor}", "none", "any"))
    tags.append((f"py{major}{minor}", "none", "any"))
    tags.append((f"py{major}", "none", "any"))
    return tuple(dict.fromkeys(tags))


@dataclass(frozen=True)
class _WheelFile:
    name: str
    version: _Version
    version_text: str
    build: str
    tags: tuple[tuple[str, str, str], ...]
    filename: str


def _parse_wheel_filename(filename: str) -> _WheelFile | None:
    if not filename.endswith(".whl"):
        return None
    parts = filename[:-4].split("-")
    if len(parts) == 6:
        dist, version_text, build, py_tag, abi_tag, plat_tag = parts
    elif len(parts) == 5:
        dist, version_text, py_tag, abi_tag, plat_tag = parts
        build = ""
    else:
        return None
    if not _NAME_RE.match(dist):
        return None
    try:
        version = _parse_version(version_text)
    except ValueError:
        return None
    py_tags = [part for part in py_tag.split(".") if part]
    abi_tags = [part for part in abi_tag.split(".") if part]
    plat_tags = [part for part in plat_tag.split(".") if part]
    if not (py_tags and abi_tags and plat_tags):
        return None
    tags = tuple((py, abi, plat) for py in py_tags for abi in abi_tags for plat in plat_tags)
    return _WheelFile(
        name=_normalize_name(dist),
        version=version,
        version_text=version_text,
        build=build,
        tags=tags,
        filename=filename,
    )


def _wheel_rank(wheel: _WheelFile, ranks: dict[tuple[str, str, str], int]) -> int | None:
    best: int | None = None
    for tag in wheel.tags:
        rank = ranks.get(tag)
        if rank is not None and (best is None or rank < best):
            best = rank
    return best


def _build_key(build: str) -> tuple[int, str]:
    """Return a sort key for a PEP 427 build tag (higher tag first)."""
    m = re.match(r"^(\d+)(.*)$", build)
    if not m:
        return (-1, build)
    return (int(m.group(1)), m.group(2))


# ---------------------------------------------------------------------------
# Index access (injectable Index protocol, urllib default, local wheelhouse)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class IndexFile:
    """One distribution file listed by an index."""

    filename: str
    url: str = ""
    sha256: str = ""
    size: int = 0
    requires_python: str = ""
    yanked: bool = False
    has_metadata: bool = False
    name: str = ""
    version: str = ""
    metadata_hashes: tuple[tuple[str, str], ...] = ()
    hashes: tuple[tuple[str, str], ...] = ()


@runtime_checkable
class Index(Protocol):
    """Distribution index consumed by :func:`resolve`.

    ``fetch_metadata`` returns PEP 658 metadata bytes, or ``None`` when the
    index does not expose it; then the resolver downloads the wheel.
    ``fetch_wheel`` must reject payloads larger than ``max_bytes`` when given.
    """

    def list_files(self, name: str) -> tuple[IndexFile, ...]: ...

    def fetch_metadata(self, file: IndexFile) -> bytes | None: ...

    def fetch_wheel(self, file: IndexFile, *, max_bytes: int | None = None) -> bytes: ...


_MAX_INDEX_BYTES = 32 * 1024 * 1024
_MAX_METADATA_BYTES = 2 * 1024 * 1024
_MAX_MANIFEST_CHARS = 4 * 1024 * 1024
_MAX_WHEEL_BYTES = 1024 * 1024 * 1024
_HTTP_TIMEOUT = 30.0
_DEFAULT_INDEX_URL = "https://pypi.org/simple/"
_USER_AGENT = "codecell-deps/0.1"
_MAX_RESOLUTION_ROUNDS = 64
_MAX_BACKTRACKS = 256
_MAX_HTML_ANCHORS = 65536
_MAX_HTML_ATTRS = 64
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_clock = time.monotonic


def _deadline_passed(deadline: float | None) -> bool:
    return deadline is not None and _clock() > deadline


def _check_deadline(deadline: float | None, *, package: str | None = None) -> None:
    if deadline is not None and _clock() > deadline:
        raise BudgetExceeded(
            "resolution exceeded install_timeout", package=package, reason="timeout"
        )


def _is_public_hostname(hostname: str) -> bool:
    if not hostname or hostname in _LOOPBACK_HOSTS:
        return False
    if hostname.endswith(".localhost") or hostname.endswith(".local"):
        return False
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return "." in hostname
    return address.is_global


def _validate_fetch_url(url: str) -> str:
    """Validate a URL that an index supplied for metadata or wheel download."""
    if any(ord(ch) < 0x20 or ch in " \t\r\n\\" for ch in url):
        raise ResolutionError(f"unsafe URL refused: {url!r}", reason="insecure_url")
    try:
        parts = urllib.parse.urlsplit(url)
        hostname = (parts.hostname or "").lower()
    except ValueError as exc:
        raise ResolutionError(f"unsafe URL refused: {url!r}", reason="insecure_url") from exc
    if parts.username is not None or parts.password is not None:
        raise ResolutionError(f"URL userinfo refused: {url!r}", reason="insecure_url")
    if parts.scheme not in ("https", "http") or not hostname:
        raise ResolutionError(f"unsupported URL scheme: {url!r}", reason="insecure_url")
    if parts.scheme == "http":
        if hostname not in _LOOPBACK_HOSTS:
            raise ResolutionError(
                f"plain HTTP is only allowed for localhost: {url!r}", reason="insecure_url"
            )
    elif hostname not in _LOOPBACK_HOSTS and not _is_public_hostname(hostname):
        raise ResolutionError(f"private or loopback host refused: {url!r}", reason="insecure_url")
    return url


def _validate_index_url(index_url: str | None) -> str:
    raw = index_url or _DEFAULT_INDEX_URL
    if not isinstance(raw, str):
        raise ResolutionError(f"unsupported index URL: {raw!r}", reason="insecure_index")
    if any(ord(ch) < 0x20 or ord(ch) > 127 or ch in " \t\r\n\\" for ch in raw):
        raise ResolutionError(f"unsupported index URL: {raw!r}", reason="insecure_index")
    try:
        parts = urllib.parse.urlsplit(raw)
        hostname = (parts.hostname or "").lower()
    except ValueError as exc:
        raise ResolutionError(f"unsupported index URL: {raw!r}", reason="insecure_index") from exc
    if parts.scheme not in ("https", "http") or not hostname:
        raise ResolutionError(f"unsupported index URL: {raw!r}", reason="insecure_index")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ResolutionError(
            f"index URL must not contain userinfo, query, or fragment: {raw!r}",
            reason="insecure_index",
        )
    if parts.scheme == "http":
        if hostname not in _LOOPBACK_HOSTS:
            raise ResolutionError(
                f"plain HTTP index URL is only allowed for localhost: {raw!r}",
                reason="insecure_index",
            )
    elif hostname not in _LOOPBACK_HOSTS and not _is_public_hostname(hostname):
        raise ResolutionError(
            f"private or loopback index host refused: {raw!r}", reason="insecure_index"
        )
    return raw if raw.endswith("/") else raw + "/"


class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler applying the shared fetch-URL policy (not host pinning)."""

    def __init__(self, host: str) -> None:
        self._host = host.lower()

    def redirect_request(
        self,
        req: Any,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Any:
        target = urllib.parse.urljoin(req.full_url, newurl)
        try:
            _validate_fetch_url(target)
        except ResolutionError as exc:
            raise ResolutionError(
                f"redirect refused: {target} ({exc})", reason="redirect"
            ) from exc
        return super().redirect_request(req, fp, code, msg, headers, target)


def _parse_hashes_field(raw: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(raw, dict):
        return ()
    pairs: list[tuple[str, str]] = []
    for alg in _HASH_ALGORITHMS:
        value = raw.get(alg)
        if not isinstance(value, str):
            continue
        digest = value.lower()
        if len(digest) == _HASH_HEX_LEN[alg] and re.fullmatch(r"[0-9a-f]+", digest):
            pairs.append((alg, digest))
    return tuple(pairs)


def _parse_metadata_attr(value: str | None) -> tuple[bool, tuple[tuple[str, str], ...]]:
    if value is None:
        return True, ()
    text = value.strip()
    if not text or text.lower() == "true":
        return True, ()
    pairs: list[tuple[str, str]] = []
    for m in re.finditer(r"(sha256|sha384|sha512)\s*=\s*([0-9A-Fa-f]+)", text):
        alg = m.group(1).lower()
        digest = m.group(2).lower()
        if len(digest) == _HASH_HEX_LEN[alg]:
            pairs.append((alg, digest))
    return True, tuple(sorted(set(pairs)))


def _parse_simple_json(
    body: bytes,
    *,
    base_url: str,
    package: str,
    deadline: float | None = None,
) -> tuple[IndexFile, ...]:
    _check_deadline(deadline, package=package)
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, OverflowError) as exc:
        raise ResolutionError(
            f"malformed index JSON for {package}",
            package=package,
            reason="index_error",
        ) from exc
    files_raw = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files_raw, list):
        raise ResolutionError(
            f"malformed index JSON for {package}",
            package=package,
            reason="index_error",
        )
    files: list[IndexFile] = []
    for entry in files_raw:
        _check_deadline(deadline, package=package)
        if not isinstance(entry, dict):
            continue
        filename = entry.get("filename")
        raw_url = entry.get("url")
        if not isinstance(filename, str) or not isinstance(raw_url, str):
            continue
        url = urllib.parse.urljoin(base_url, raw_url)
        try:
            _validate_fetch_url(url)
        except ResolutionError as exc:
            raise ResolutionError(
                f"index URL refused for {filename}: {exc}", package=package, reason=exc.reason
            ) from exc
        file_hashes = _parse_hashes_field(entry.get("hashes"))
        sha256 = dict(file_hashes).get("sha256", "")
        size_raw = entry.get("size")
        size = size_raw if type(size_raw) is int and size_raw >= 0 else 0
        req_py = entry.get("requires-python", entry.get("requires_python", ""))
        requires_python = req_py if isinstance(req_py, str) else ""
        yanked = bool(entry.get("yanked", False))
        core = entry.get("core-metadata", entry.get("dist-info-metadata"))
        has_metadata = isinstance(core, dict) or core is True
        metadata_hashes = _parse_hashes_field(core) if isinstance(core, dict) else ()
        files.append(
            IndexFile(
                filename=filename,
                url=url,
                sha256=sha256,
                size=size,
                requires_python=requires_python,
                yanked=yanked,
                has_metadata=has_metadata,
                name=package,
                metadata_hashes=metadata_hashes,
                hashes=file_hashes,
            )
        )
    return tuple(files)


class _SimpleHTMLParser(HTMLParser):
    def __init__(
        self,
        *,
        base_url: str,
        package: str,
        deadline: float | None = None,
    ) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._package = package
        self._deadline = deadline
        self._anchors = 0
        self.files: list[IndexFile] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        _check_deadline(self._deadline, package=self._package)
        if tag.lower() != "a":
            return
        self._anchors += 1
        if self._anchors > _MAX_HTML_ANCHORS:
            raise ResolutionError(
                f"index page for {self._package} has too many anchors",
                package=self._package,
                reason="index_error",
            )
        if len(attrs) > _MAX_HTML_ATTRS:
            raise ResolutionError(
                f"index anchor for {self._package} has too many attributes",
                package=self._package,
                reason="index_error",
            )
        attr_map: dict[str, str | None] = {}
        for name, value in attrs:
            attr_map[name.lower()] = value
        href = attr_map.get("href")
        if not href:
            return
        href_no_fragment, _sep, fragment = href.partition("#")
        try:
            path = urllib.parse.urlsplit(href_no_fragment).path
        except ValueError as exc:
            raise ResolutionError(
                f"index link refused: {href!r}", package=self._package, reason="insecure_url"
            ) from exc
        filename = urllib.parse.unquote(path.rsplit("/", 1)[-1])
        if not filename:
            return
        url = urllib.parse.urljoin(self._base_url, href_no_fragment)
        try:
            _validate_fetch_url(url)
        except ResolutionError as exc:
            raise ResolutionError(
                f"index link refused: {exc}", package=self._package, reason=exc.reason
            ) from exc
        sha256 = ""
        if fragment.startswith("sha256="):
            candidate = fragment[len("sha256=") :].lower()
            if len(candidate) == 64 and re.fullmatch(r"[0-9a-f]+", candidate):
                sha256 = candidate
        has_metadata = False
        metadata_hashes: tuple[tuple[str, str], ...] = ()
        for key in ("data-core-metadata", "data-dist-info-metadata"):
            if key in attr_map:
                has_metadata, metadata_hashes = _parse_metadata_attr(attr_map[key])
                break
        self.files.append(
            IndexFile(
                filename=filename,
                url=url,
                sha256=sha256,
                size=0,
                requires_python=attr_map.get("data-requires-python") or "",
                yanked="data-yanked" in attr_map,
                has_metadata=has_metadata,
                name=self._package,
                metadata_hashes=metadata_hashes,
            )
        )


def _parse_simple_html(
    body: bytes,
    *,
    base_url: str,
    package: str,
    deadline: float | None = None,
) -> tuple[IndexFile, ...]:
    _check_deadline(deadline, package=package)
    text = body.decode("utf-8", errors="replace")
    parser = _SimpleHTMLParser(base_url=base_url, package=package, deadline=deadline)
    try:
        for start in range(0, len(text), 65536):
            _check_deadline(deadline, package=package)
            parser.feed(text[start : start + 65536])
        parser.close()
    except (BudgetExceeded, ResolutionError):
        raise
    except (ValueError, RecursionError) as exc:
        raise ResolutionError(
            f"malformed index HTML for {package}", package=package, reason="index_error"
        ) from exc
    _check_deadline(deadline, package=package)
    return tuple(parser.files)


class HttpIndex:
    """Read one HTTPS package index with urllib (simple JSON or HTML API)."""

    def __init__(self, index_url: str | None, *, timeout: float = _HTTP_TIMEOUT) -> None:
        self._base = _validate_index_url(index_url)
        parts = urllib.parse.urlsplit(self._base)
        assert parts.hostname is not None
        self._host = parts.hostname.lower()
        self._timeout = timeout
        self._opener = urllib.request.build_opener(_SameHostRedirectHandler(self._host))

    def _get(
        self,
        url: str,
        *,
        accept: str,
        max_bytes: int,
        package: str | None = None,
        too_large_reason: str = "index_too_large",
        deadline: float | None = None,
    ) -> bytes | None:
        validated = _validate_fetch_url(url)
        _check_deadline(deadline, package=package)
        timeout = self._timeout
        if deadline is not None:
            remaining = deadline - _clock()
            if remaining <= 0:
                raise BudgetExceeded(
                    "resolution exceeded install_timeout", package=package, reason="timeout"
                )
            timeout = min(timeout, remaining)
        deadline_exceeded_on_error = False
        try:
            request = urllib.request.Request(
                validated, headers={"Accept": accept, "User-Agent": _USER_AGENT}
            )
            with self._opener.open(request, timeout=timeout) as response:
                chunks: list[bytes] = []
                total = 0
                while True:
                    _check_deadline(deadline, package=package)
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        if too_large_reason == "max_download_bytes":
                            raise BudgetExceeded(
                                f"response from {url} exceeds remaining download"
                                f" budget of {max_bytes} bytes",
                                package=package,
                                reason=too_large_reason,
                            )
                        raise ResolutionError(
                            f"response from {url} exceeds {max_bytes} bytes",
                            package=package,
                            reason=too_large_reason,
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        except (BudgetExceeded, ResolutionError):
            raise
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if _deadline_passed(deadline):
                deadline_exceeded_on_error = True
            else:
                raise ResolutionError(
                    f"index request failed ({exc.code}): {url}",
                    package=package,
                    reason="index_error",
                ) from exc
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            ValueError,
            http.client.HTTPException,
        ) as exc:
            if _deadline_passed(deadline):
                deadline_exceeded_on_error = True
            else:
                reason = getattr(exc, "reason", exc)
                raise ResolutionError(
                    f"index request failed: {url}: {reason}",
                    package=package,
                    reason="index_error",
                ) from exc
        if deadline_exceeded_on_error:
            raise BudgetExceeded(
                "resolution exceeded install_timeout", package=package, reason="timeout"
            )
        return None

    def list_files(self, name: str, *, deadline: float | None = None) -> tuple[IndexFile, ...]:
        normalized = _normalize_name(name)
        url = urllib.parse.urljoin(self._base, urllib.parse.quote(normalized) + "/")
        body = self._get(
            url,
            accept=(
                "application/vnd.pypi.simple.v1+json, "
                "application/vnd.pypi.simple.v1+html;q=0.9, text/html;q=0.8"
            ),
            max_bytes=_MAX_INDEX_BYTES,
            package=normalized,
            deadline=deadline,
        )
        if body is None:
            return ()
        if body.lstrip().startswith(b"{"):
            return _parse_simple_json(body, base_url=url, package=normalized, deadline=deadline)
        return _parse_simple_html(body, base_url=url, package=normalized, deadline=deadline)

    def fetch_metadata(self, file: IndexFile, *, deadline: float | None = None) -> bytes | None:
        if not file.has_metadata or not file.url:
            return None
        parts = urllib.parse.urlsplit(file.url)
        meta_url = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path + ".metadata", "", "")
        )
        return self._get(
            meta_url,
            accept="text/plain, */*;q=0.1",
            max_bytes=_MAX_METADATA_BYTES,
            package=file.name or None,
            too_large_reason="metadata_too_large",
            deadline=deadline,
        )

    def fetch_wheel(
        self, file: IndexFile, *, max_bytes: int | None = None, deadline: float | None = None
    ) -> bytes:
        if not file.url:
            raise ResolutionError(
                f"index file has no URL: {file.filename}",
                package=file.name or None,
                reason="index_error",
            )
        limit = _MAX_WHEEL_BYTES if max_bytes is None else min(max_bytes, _MAX_WHEEL_BYTES)
        body = self._get(
            file.url,
            accept="application/octet-stream, */*;q=0.1",
            max_bytes=limit,
            package=file.name or None,
            too_large_reason="max_download_bytes",
            deadline=deadline,
        )
        if body is None:
            raise ResolutionError(
                f"wheel download failed (404): {file.filename}",
                package=file.name or None,
                reason="index_error",
            )
        return body


def _make_index(index_url: str | None) -> Index:
    """Create the default index reader (monkeypatched in unit tests)."""
    return HttpIndex(index_url)


def _open_regular_fd(path: str, *, package: str | None) -> tuple[int, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ResolutionError(
            f"cannot open wheel {path}: {exc}",
            package=package,
            reason="bad_wheel",
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ResolutionError(
                f"wheel path is not a regular file: {path}",
                package=package,
                reason="bad_wheel",
            )
        return fd, info
    except Exception:
        os.close(fd)
        raise


def _fingerprint(info: os.stat_result) -> tuple[int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _same_file_state(after: os.stat_result, before: tuple[int, int, int, int], size: int) -> bool:
    return _fingerprint(after) == before and after.st_size == size


def _read_fd(
    fd: int,
    *,
    max_bytes: int,
    package: str | None,
    label: str,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise BudgetExceeded(
                f"{label} exceeds download budget of {max_bytes} bytes",
                package=package,
                reason="max_download_bytes",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _hash_regular_file(
    path: str,
    *,
    max_bytes: int,
    package: str | None,
) -> tuple[str, int, tuple[int, int, int, int]]:
    fd, before = _open_regular_fd(path, package=package)
    fingerprint = _fingerprint(before)
    try:
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ResolutionError(
                    f"wheel {path} exceeds maximum wheel size {max_bytes}",
                    package=package,
                    reason="bad_wheel",
                )
            digest.update(chunk)
        after = os.fstat(fd)
        if not _same_file_state(after, fingerprint, total):
            raise ResolutionError(
                f"wheel changed while reading: {path}", package=package, reason="bad_wheel"
            )
        return digest.hexdigest(), total, fingerprint
    except (BudgetExceeded, ResolutionError):
        raise
    except OSError as exc:
        raise ResolutionError(
            f"cannot read wheel {path}: {exc}", package=package, reason="bad_wheel"
        ) from exc
    finally:
        os.close(fd)


def _dist_info_matches(dirname: str, *, package: str | None, version: str | None) -> bool:
    stem = dirname[: -len(".dist-info")]
    if package is not None:
        dist, sep, _ver = stem.rpartition("-")
        if not sep:
            dist = stem
        if _normalize_name(dist) != _normalize_name(package):
            return False
    if version is not None:
        dist, sep, ver = stem.rpartition("-")
        if not sep:
            return False
        if ver != version:
            try:
                if _version_key(_parse_version(ver), public=False) != _version_key(
                    _parse_version(version), public=False
                ):
                    return False
            except ValueError:
                return False
    return True


def _find_metadata_member(
    names: list[str], *, package: str | None = None, version: str | None = None
) -> str | None:
    candidates = sorted(
        name for name in names if name.endswith(".dist-info/METADATA") and name.count("/") == 1
    )
    if not candidates:
        return None
    if len(candidates) > 1:
        raise ResolutionError("wheel has multiple dist-info METADATA members", reason="bad_wheel")
    candidate = candidates[0]
    dirname = candidate.split("/", 1)[0]
    if (package is not None or version is not None) and not _dist_info_matches(
        dirname, package=package, version=version
    ):
        raise ResolutionError(
            f"wheel METADATA {candidate!r} does not match expected name/version",
            reason="bad_wheel",
        )
    return candidate


def _metadata_from_wheel_file(
    handle: Any, *, package: str | None = None, version: str | None = None
) -> bytes | None:
    try:
        with zipfile.ZipFile(handle) as archive:
            member = _find_metadata_member(archive.namelist(), package=package, version=version)
            if member is None:
                return None
            chunks: list[bytes] = []
            total = 0
            with archive.open(member) as entry:
                while True:
                    chunk = entry.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_METADATA_BYTES:
                        raise ResolutionError(
                            f"METADATA exceeds {_MAX_METADATA_BYTES} bytes",
                            package=package,
                            reason="metadata_too_large",
                        )
                    chunks.append(chunk)
            return b"".join(chunks)
    except ResolutionError as exc:
        if exc.package is None and package is not None:
            raise ResolutionError(str(exc), package=package, reason=exc.reason) from exc
        raise
    except (
        OSError,
        EOFError,
        ValueError,
        RuntimeError,
        NotImplementedError,
        zipfile.BadZipFile,
        zlib.error,
    ) as exc:
        raise ResolutionError(
            f"cannot read wheel METADATA: {exc}",
            package=package,
            reason="bad_wheel",
        ) from exc


def _metadata_from_wheel_path(
    path: str, *, package: str | None = None, version: str | None = None
) -> bytes | None:
    fd, before = _open_regular_fd(path, package=package)
    fingerprint = _fingerprint(before)
    try:
        with os.fdopen(fd, "rb") as handle:
            try:
                data = _metadata_from_wheel_file(handle, package=package, version=version)
            except ResolutionError:
                raise
            except OSError as exc:
                raise ResolutionError(
                    f"cannot read wheel {path}: {exc}",
                    package=package,
                    reason="bad_wheel",
                ) from exc
            after = os.fstat(handle.fileno())
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            if not _same_file_state(after, fingerprint, size):
                raise ResolutionError(
                    f"wheel changed while reading: {path}",
                    package=package,
                    reason="bad_wheel",
                )
            return data
    except (BudgetExceeded, ResolutionError):
        raise
    except OSError as exc:
        raise ResolutionError(
            f"cannot read wheel {path}: {exc}", package=package, reason="bad_wheel"
        ) from exc


def _metadata_from_downloaded_wheel(
    data: bytes, *, package: str | None, version: str | None = None
) -> bytes | None:
    try:
        with tempfile.TemporaryDirectory(prefix="codecell-deps-") as tmp:
            path = os.path.join(tmp, "download.whl")
            with open(path, "wb") as handle:
                handle.write(data)
            return _metadata_from_wheel_path(path, package=package, version=version)
    except ResolutionError:
        raise
    except OSError as exc:
        raise ResolutionError(
            f"cannot read downloaded wheel: {exc}",
            package=package,
            reason="bad_wheel",
        ) from exc


@dataclass(frozen=True)
class _WheelhouseEntry:
    name: str
    info: IndexFile
    fingerprint: tuple[int, int, int, int]


class WheelhouseIndex:
    """Offline index backed by ``*.whl`` files in one local directory."""

    def __init__(self, directory: str) -> None:
        path = os.path.abspath(directory)
        if not os.path.isdir(path):
            raise ResolutionError(
                f"wheelhouse directory not found: {directory}",
                reason="wheelhouse",
            )
        self._entries: list[_WheelhouseEntry] = []
        try:
            names = sorted(os.listdir(path))
        except OSError as exc:
            raise ResolutionError(
                f"cannot list wheelhouse {directory}: {exc}",
                reason="wheelhouse",
            ) from exc
        for filename in names:
            if not filename.endswith(".whl"):
                continue
            wheel = _parse_wheel_filename(filename)
            if wheel is None:
                continue
            full = os.path.join(path, filename)
            try:
                stat_result = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(stat_result.st_mode):
                raise ResolutionError(
                    f"wheelhouse entry is not a regular file: {filename}",
                    reason="bad_wheel",
                )
            info = IndexFile(
                filename=filename,
                url=full,
                size=stat_result.st_size,
                name=wheel.name,
                version=wheel.version_text,
            )
            self._entries.append(_WheelhouseEntry(wheel.name, info, _fingerprint(stat_result)))

    def list_files(self, name: str, *, deadline: float | None = None) -> tuple[IndexFile, ...]:
        normalized = _normalize_name(name)
        result: list[IndexFile] = []
        for entry in self._entries:
            _check_deadline(deadline, package=normalized)
            if entry.name != normalized:
                continue
            sha256, size, fingerprint = _hash_regular_file(
                entry.info.url, max_bytes=_MAX_WHEEL_BYTES, package=normalized
            )
            if fingerprint != entry.fingerprint:
                raise ResolutionError(
                    f"wheel changed since wheelhouse scan: {entry.info.filename}",
                    package=normalized,
                    reason="bad_wheel",
                )
            result.append(replace(entry.info, sha256=sha256, size=size))
        return tuple(result)

    def fetch_metadata(self, file: IndexFile, *, deadline: float | None = None) -> bytes | None:
        _check_deadline(deadline, package=file.name or None)
        path = file.url
        if not path:
            return None
        fd, before = _open_regular_fd(path, package=file.name or None)
        fingerprint = _fingerprint(before)
        try:
            with os.fdopen(fd, "rb") as handle:
                data = _metadata_from_wheel_file(
                    handle, package=file.name or None, version=file.version or None
                )
                after = os.fstat(handle.fileno())
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                if not _same_file_state(after, fingerprint, size):
                    raise ResolutionError(
                        f"wheel changed while reading: {path}",
                        package=file.name or None,
                        reason="bad_wheel",
                    )
                return data
        except (BudgetExceeded, ResolutionError):
            raise
        except OSError as exc:
            raise ResolutionError(
                f"cannot read wheel {path}: {exc}",
                package=file.name or None,
                reason="bad_wheel",
            ) from exc

    def fetch_wheel(
        self, file: IndexFile, *, max_bytes: int | None = None, deadline: float | None = None
    ) -> bytes:
        _check_deadline(deadline, package=file.name or None)
        path = file.url
        limit = _MAX_WHEEL_BYTES if max_bytes is None else min(max_bytes, _MAX_WHEEL_BYTES)
        fd, before = _open_regular_fd(path, package=file.name or None)
        fingerprint = _fingerprint(before)
        try:
            data = _read_fd(fd, max_bytes=limit, package=file.name or None, label=path)
            after = os.fstat(fd)
            if not _same_file_state(after, fingerprint, len(data)):
                raise ResolutionError(
                    f"wheel changed while reading: {path}",
                    package=file.name or None,
                    reason="bad_wheel",
                )
        except (BudgetExceeded, ResolutionError):
            raise
        except OSError as exc:
            raise ResolutionError(
                f"cannot read wheel {path}: {exc}",
                package=file.name or None,
                reason="bad_wheel",
            ) from exc
        finally:
            os.close(fd)
        actual_sha = hashlib.sha256(data).hexdigest()
        if file.sha256 and actual_sha != file.sha256.lower():
            raise ResolutionError(
                f"wheel changed since listing: {file.filename}",
                package=file.name or None,
                reason="bad_wheel",
            )
        if file.size > 0 and len(data) != file.size:
            raise ResolutionError(
                f"wheel size changed since listing: {file.filename}",
                package=file.name or None,
                reason="bad_wheel",
            )
        return data


# ---------------------------------------------------------------------------
# Resolver
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _CoreMetadata:
    name: str
    version: str
    requires_python: str
    requires_dist: tuple[str, ...]


def _parse_core_metadata(raw: bytes, *, package: str) -> _CoreMetadata:
    if len(raw) > _MAX_METADATA_BYTES:
        raise ResolutionError(
            f"metadata for {package} exceeds {_MAX_METADATA_BYTES} bytes",
            package=package,
            reason="metadata_too_large",
        )
    try:
        message = BytesParser().parsebytes(raw)
    except Exception as exc:  # pragma: no cover - defensive
        raise ResolutionError(
            f"malformed metadata for {package}: {exc}",
            package=package,
            reason="bad_metadata",
        ) from exc
    name_raw = message.get("Name")
    version_raw = message.get("Version")
    if not isinstance(name_raw, str) or not name_raw.strip():
        raise ResolutionError(
            f"metadata for {package} has no Name",
            package=package,
            reason="bad_metadata",
        )
    if not isinstance(version_raw, str) or not version_raw.strip():
        raise ResolutionError(
            f"metadata for {package} has no Version",
            package=package,
            reason="bad_metadata",
        )
    version_text = version_raw.strip()
    try:
        _parse_version(version_text)
    except ValueError as exc:
        raise ResolutionError(
            f"metadata for {package} has invalid Version {version_text!r}",
            package=package,
            reason="bad_metadata",
        ) from exc
    requires_python_raw = message.get("Requires-Python")
    requires_python = requires_python_raw.strip() if isinstance(requires_python_raw, str) else ""
    requires_dist_raw = message.get_all("Requires-Dist") or []
    requires_dist = tuple(str(item).strip() for item in requires_dist_raw if str(item).strip())
    return _CoreMetadata(
        name=_normalize_name(name_raw.strip()),
        version=version_text,
        requires_python=requires_python,
        requires_dist=requires_dist,
    )


def _parse_requires_dist(
    raw: str, *, parent_name: str, parent_extras: set[str]
) -> Requirement | None:
    try:
        requirement = _parse_requirement_text(raw, allow_hashes=False, source_package=parent_name)
    except ManifestRejected as exc:
        raise ResolutionError(
            f"Requires-Dist of {parent_name} refused ({exc.reason}): {exc}",
            package=exc.package or parent_name,
            reason=exc.reason or "bad_metadata",
        ) from exc
    if requirement.marker:
        try:
            applies = any(
                _marker_applies(requirement.marker, allow_extra=True, extra=extra)
                for extra in ("", *sorted(parent_extras))
            )
        except _MarkerError as exc:
            raise ResolutionError(
                f"invalid marker in Requires-Dist of {parent_name}: {exc}",
                package=parent_name,
                reason="bad_marker",
            ) from exc
        if not applies:
            return None
    return requirement


@dataclass(frozen=True)
class _Constraint:
    specifier: str
    hashes: tuple[str, ...]
    origin: tuple[object, ...]


@dataclass(frozen=True)
class _Selection:
    name: str
    wheel: _WheelFile
    file: IndexFile
    metadata: _CoreMetadata
    sha256: str
    size: int

    @property
    def filename(self) -> str:
        return self.file.filename


_HASH_ALGORITHMS = ("sha256", "sha384", "sha512")


def _pins_by_algorithm(hashes: tuple[str, ...]) -> dict[str, frozenset[str]]:
    result: dict[str, set[str]] = {}
    for item in hashes:
        alg, sep, digest = item.partition(":")
        if sep and alg in _HASH_ALGORITHMS:
            result.setdefault(alg, set()).add(digest.lower())
    return {alg: frozenset(values) for alg, values in result.items()}


def _compute_digests(data: bytes) -> dict[str, str]:
    return {alg: hashlib.new(alg, data).hexdigest() for alg in _HASH_ALGORITHMS}


def _add_constraint(
    constraints: dict[str, list[_Constraint]],
    extras_by_name: dict[str, set[str]],
    name: str,
    specifier: str,
    hashes: tuple[str, ...],
    extras: tuple[str, ...],
    origin: tuple[object, ...],
) -> None:
    constraints.setdefault(name, []).append(
        _Constraint(specifier=specifier, hashes=hashes, origin=origin)
    )
    if extras:
        extras_by_name.setdefault(name, set()).update(extras)


def _safe_size(value: Any) -> int:
    return value if type(value) is int and value >= 0 else 0


def _file_hashes(file: IndexFile) -> dict[str, str]:
    result = {alg: digest.lower() for alg, digest in file.hashes}
    if file.sha256:
        result.setdefault("sha256", file.sha256.lower())
    return result


def _is_prerelease(version: _Version) -> bool:
    return version.pre is not None or version.dev is not None


def _specifier_allows_prereleases(specifier: str) -> bool:
    if not specifier:
        return False
    for _op, token in _parse_specifier(specifier):
        base = token[:-2] if token.endswith(".*") else token
        try:
            version = _parse_version(base)
        except ValueError:
            continue
        if _is_prerelease(version):
            return True
    return False


def _exact_pinned(wheel: _WheelFile, constraints: list[_Constraint]) -> bool:
    for constraint in constraints:
        if not constraint.specifier:
            continue
        for op, token in _parse_specifier(constraint.specifier):
            if op == "===" and _format_version(wheel.version).lower() == token.lower():
                return True
            if (
                op == "=="
                and not token.endswith(".*")
                and _clause_matches("==", token, wheel.version)
            ):
                return True
    return False


class _CandidateSkipped(Exception):
    """Internal: a candidate is unusable for this interpreter (ignored)."""


class _Resolver:
    def __init__(self, index: Index, info: _InterpreterInfo, budgets: Budgets) -> None:
        self._index = index
        self._info = info
        self._budgets = budgets
        self._ranks = {tag: rank for rank, tag in enumerate(_supported_tags(info))}
        self._python_version = _parse_version(info.python_full_version)
        self._start = _clock()
        self._deadline = self._start + budgets.install_timeout
        self._files_cache: dict[str, tuple[IndexFile, ...]] = {}
        self._meta_cache: dict[str, _CoreMetadata] = {}
        self._downloaded: dict[str, tuple[str, int]] = {}
        self._downloaded_digests: dict[str, dict[str, str]] = {}
        self._meta_bytes: dict[str, int] = {}
        self._unpacked_bytes = 0
        self._accepts_deadline: dict[str, bool] = {}
        for method_name in ("list_files", "fetch_metadata", "fetch_wheel"):
            method = getattr(index, method_name, None)
            accepts = False
            if callable(method):
                try:
                    params = inspect.signature(method).parameters
                    accepts = "deadline" in params or any(
                        param.kind is inspect.Parameter.VAR_KEYWORD for param in params.values()
                    )
                except (TypeError, ValueError):
                    accepts = False
            self._accepts_deadline[method_name] = accepts

    def _call_index(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        method = getattr(self._index, method_name)
        if self._accepts_deadline.get(method_name):
            kwargs["deadline"] = self._deadline
        return method(*args, **kwargs)

    def run(self, requirements: tuple[Requirement, ...]) -> ResolvedSet:
        selections: dict[str, _Selection] = {}
        frames: list[list[Any]] = []
        backtracks = 0
        steps = 0
        extra_limit = max(_MAX_RESOLUTION_ROUNDS, self._budgets.max_packages * 2 + 4)
        step_limit = (
            max(_MAX_RESOLUTION_ROUNDS, self._budgets.max_packages + 2) * 8 + _MAX_BACKTRACKS * 4
        )

        def retry_name(
            name: str, tried: set[str], error: ResolutionError | None
        ) -> tuple[bool, ResolutionError | None]:
            try:
                constraints, _extras = self._derive_constraints(
                    requirements, selections, limit=extra_limit
                )
            except ResolutionError as exc:
                return False, exc
            if name not in constraints:
                return False, error
            try:
                options = self._candidate_options(name, constraints[name])
            except ResolutionError as exc:
                return False, exc
            for idx, (wheel, file, _rank) in enumerate(options):
                if file.filename in tried:
                    continue
                tried.add(file.filename)
                try:
                    selection = self._try_candidate(
                        name, wheel, file, constraints[name], selections
                    )
                except _CandidateSkipped:
                    continue
                except BudgetExceeded:
                    raise
                except ResolutionError as exc:
                    error = exc
                    continue
                frames.append([name, options, idx, tried])
                selections[name] = selection
                return True, error
            return False, error

        def backtrack(error: ResolutionError | None) -> bool:
            nonlocal backtracks
            while frames:
                if backtracks >= _MAX_BACKTRACKS:
                    raise ResolutionError(
                        f"resolution exceeded bounded backtrack limit of {_MAX_BACKTRACKS}",
                        reason="conflict",
                    ) from error
                backtracks += 1
                frame = frames.pop()
                name = frame[0]
                tried = frame[3]
                selections.pop(name, None)
                ok, error = retry_name(name, tried, error)
                if ok:
                    return True
            return False

        while True:
            steps += 1
            if steps > step_limit:
                raise ResolutionError(
                    "dependency resolution did not converge within its step limit",
                    reason="conflict",
                )
            self._check_deadline()
            constraints, _extras = self._derive_constraints(
                requirements, selections, limit=extra_limit
            )
            active = set(constraints)
            stale = [name for name in selections if name not in active]
            if stale:
                for name in stale:
                    selections.pop(name, None)
                frames = [frame for frame in frames if frame[0] in selections]
                continue
            invalid: str | None = None
            for name in sorted(selections):
                if not self._selection_satisfies(selections[name], constraints[name]):
                    invalid = name
                    break
            if invalid is not None:
                invalid_error = ResolutionError(
                    f"no wheel of {invalid} satisfies the combined constraints",
                    package=invalid,
                    reason="conflict" if len(constraints[invalid]) > 1 else "no_matching_version",
                )
                if not backtrack(invalid_error):
                    raise invalid_error
                continue
            unresolved = [name for name in sorted(constraints) if name not in selections]
            if not unresolved:
                break
            name = unresolved[0]
            try:
                options = self._candidate_options(name, constraints[name])
            except BudgetExceeded:
                raise
            except ResolutionError as exc:
                if not backtrack(exc):
                    raise
                continue
            tried: set[str] = set()
            last_error: ResolutionError | None = None
            chosen = False
            for idx, (wheel, file, _rank) in enumerate(options):
                tried.add(file.filename)
                try:
                    selection = self._try_candidate(
                        name, wheel, file, constraints[name], selections
                    )
                except BudgetExceeded:
                    raise
                except _CandidateSkipped:
                    continue
                except ResolutionError as exc:
                    last_error = exc
                    continue
                frames.append([name, options, idx, tried])
                selections[name] = selection
                chosen = True
                break
            if chosen:
                continue
            error = last_error or ResolutionError(
                f"no wheel of {name} is compatible with Python {self._info.python_full_version}",
                package=name,
                reason="no_wheel",
            )
            if not backtrack(error):
                raise error
        platform_tags = _platform_tags(self._info)
        wheels = tuple(
            ResolvedWheel(
                name=selection.name,
                version=selection.wheel.version_text,
                filename=selection.filename,
                sha256=selection.sha256,
                size=selection.size,
                url=selection.file.url,
            )
            for selection in sorted(selections.values(), key=lambda item: item.name)
        )
        return ResolvedSet(
            python=self._info.python_full_version,
            implementation=self._info.implementation,
            platform=(self._info.platform_tag or (platform_tags[0] if platform_tags else "any")),
            requirements=tuple(requirements),
            wheels=wheels,
        )

    def _check_deadline(self) -> None:
        elapsed = _clock() - self._start
        if elapsed > self._budgets.install_timeout:
            raise BudgetExceeded(
                f"resolution exceeded install_timeout of {self._budgets.install_timeout:g}s",
                reason="timeout",
            )

    def _list_files(self, name: str) -> tuple[IndexFile, ...]:
        cached = self._files_cache.get(name)
        if cached is not None:
            return cached
        self._check_deadline()
        files = tuple(self._call_index("list_files", name))
        self._check_deadline()
        self._files_cache[name] = files
        return files

    def _committed_bytes(self, selections: dict[str, _Selection]) -> int:
        selected_names = {selection.filename for selection in selections.values()}
        total = sum(_safe_size(selection.size) for selection in selections.values())
        total += sum(
            _safe_size(size)
            for filename, (_sha, size) in self._downloaded.items()
            if filename not in selected_names
        )
        total += sum(self._meta_bytes.values())
        return total

    def _derive_constraints(
        self,
        requirements: tuple[Requirement, ...],
        selections: dict[str, _Selection],
        *,
        limit: int,
    ) -> tuple[dict[str, list[_Constraint]], dict[str, set[str]]]:
        root_constraints: dict[str, list[_Constraint]] = {}
        root_extras: dict[str, set[str]] = {}
        for idx, requirement in enumerate(requirements):
            _add_constraint(
                root_constraints,
                root_extras,
                requirement.name,
                requirement.specifier,
                requirement.hashes,
                requirement.extras,
                ("root", idx),
            )
        constraints = root_constraints
        extras = root_extras
        previous_signature = self._constraint_signature(constraints, extras)
        for _iteration in range(limit):
            new_constraints: dict[str, list[_Constraint]] = {}
            new_extras: dict[str, set[str]] = {}
            for idx, requirement in enumerate(requirements):
                _add_constraint(
                    new_constraints,
                    new_extras,
                    requirement.name,
                    requirement.specifier,
                    requirement.hashes,
                    requirement.extras,
                    ("root", idx),
                )
            for owner_name in sorted(selections):
                selection = selections[owner_name]
                owner_extras = extras.get(owner_name, set())
                for dep_idx, raw in enumerate(selection.metadata.requires_dist):
                    dependency = _parse_requires_dist(
                        raw, parent_name=owner_name, parent_extras=owner_extras
                    )
                    if dependency is None:
                        continue
                    _add_constraint(
                        new_constraints,
                        new_extras,
                        dependency.name,
                        dependency.specifier,
                        dependency.hashes,
                        dependency.extras,
                        ("wheel", owner_name, selection.filename, dep_idx),
                    )
            signature = self._constraint_signature(new_constraints, new_extras)
            if signature == previous_signature:
                return new_constraints, new_extras
            constraints, extras = new_constraints, new_extras
            previous_signature = signature
        raise ResolutionError(
            "dependency constraints did not converge within the configured limit",
            reason="conflict",
        )

    @staticmethod
    def _constraint_signature(
        constraints: dict[str, list[_Constraint]], extras: dict[str, set[str]]
    ) -> tuple[Any, ...]:
        return (
            tuple(
                (
                    name,
                    tuple((item.specifier, item.hashes, item.origin) for item in items),
                )
                for name, items in sorted(constraints.items())
            ),
            tuple(
                (name, tuple(sorted(values))) for name, values in sorted(extras.items()) if values
            ),
        )

    def _entry_satisfies_constraints(
        self,
        wheel: _WheelFile,
        file: IndexFile,
        constraints: list[_Constraint],
    ) -> bool:
        advertised = _file_hashes(file)
        for constraint in constraints:
            if constraint.specifier and not _specifier_matches(
                constraint.specifier, wheel.version
            ):
                return False
            for alg, pins in _pins_by_algorithm(constraint.hashes).items():
                digest = advertised.get(alg)
                if digest is not None and digest not in pins:
                    return False
        return True

    def _selection_satisfies(self, selection: _Selection, constraints: list[_Constraint]) -> bool:
        if not self._entry_satisfies_constraints(selection.wheel, selection.file, constraints):
            return False
        advertised = _file_hashes(selection.file)
        actual = self._downloaded_digests.get(selection.filename)
        for constraint in constraints:
            for alg, pins in _pins_by_algorithm(constraint.hashes).items():
                if actual is not None:
                    if actual.get(alg) not in pins:
                        return False
                else:
                    digest = advertised.get(alg)
                    if digest is None or digest not in pins:
                        return False
        return True

    def _pins_need_download(self, file: IndexFile, constraints: list[_Constraint]) -> bool:
        advertised = _file_hashes(file)
        for constraint in constraints:
            for alg in _pins_by_algorithm(constraint.hashes):
                if alg not in advertised:
                    return True
        return False

    def _apply_prerelease_policy(
        self,
        pool: list[tuple[_WheelFile, IndexFile, int]],
        constraints: list[_Constraint],
    ) -> list[tuple[_WheelFile, IndexFile, int]]:
        if any(_specifier_allows_prereleases(item.specifier) for item in constraints):
            return pool
        stable = [item for item in pool if not _is_prerelease(item[0].version)]
        prereleases = [item for item in pool if _is_prerelease(item[0].version)]
        if stable and prereleases:
            return stable + prereleases
        return pool

    def _candidate_options(
        self,
        name: str,
        constraints: list[_Constraint],
    ) -> list[tuple[_WheelFile, IndexFile, int]]:
        files = self._list_files(name)
        compatible: list[tuple[_WheelFile, IndexFile, int]] = []
        saw_wheel = False
        for file in files:
            wheel = _parse_wheel_filename(file.filename)
            if wheel is None or wheel.name != name:
                continue
            saw_wheel = True
            rank = _wheel_rank(wheel, self._ranks)
            if rank is None:
                continue
            compatible.append((wheel, file, rank))
        if not compatible:
            detail = (
                " (sdist-only or not found)"
                if not saw_wheel
                else " (no wheel matches this interpreter/platform)"
            )
            raise ResolutionError(
                f"no compatible wheel for {name}{detail}",
                package=name,
                reason="no_wheel",
            )

        def sort_pool(
            items: list[tuple[_WheelFile, IndexFile, int]],
        ) -> list[tuple[_WheelFile, IndexFile, int]]:
            ordered = sorted(items, key=lambda item: item[1].filename)
            ordered.sort(key=lambda item: _build_key(item[0].build), reverse=True)
            ordered.sort(key=lambda item: item[2])
            ordered.sort(
                key=lambda item: _version_key(item[0].version, public=True),
                reverse=True,
            )
            return ordered

        non_yanked = [item for item in compatible if not item[1].yanked]
        pool = sort_pool(
            [
                item
                for item in non_yanked
                if self._entry_satisfies_constraints(item[0], item[1], constraints)
            ]
        )
        pool = self._apply_prerelease_policy(pool, constraints)
        if not pool:
            yanked = sort_pool(
                [
                    item
                    for item in compatible
                    if item[1].yanked
                    and _exact_pinned(item[0], constraints)
                    and self._entry_satisfies_constraints(item[0], item[1], constraints)
                ]
            )
            yanked = self._apply_prerelease_policy(yanked, constraints)
            if yanked:
                pool = yanked
        if not pool:
            if not non_yanked:
                detail = (
                    " (sdist-only or not found)"
                    if not saw_wheel
                    else " (no wheel matches this interpreter/platform)"
                )
                raise ResolutionError(
                    f"no compatible wheel for {name}{detail}",
                    package=name,
                    reason="no_wheel",
                )
            per_constraint = [
                any(
                    self._entry_satisfies_constraints(wheel, file, [constraint])
                    for wheel, file, _rank in non_yanked
                )
                for constraint in constraints
            ]
            conflict = len(constraints) > 1 and all(per_constraint)
            raise ResolutionError(
                f"no wheel of {name} satisfies all constraints ({len(constraints)} source(s))",
                package=name,
                reason="conflict" if conflict else "no_matching_version",
            )
        return pool

    def _try_candidate(
        self,
        name: str,
        wheel: _WheelFile,
        file: IndexFile,
        constraints: list[_Constraint],
        selected: dict[str, _Selection],
    ) -> _Selection:
        if file.requires_python:
            try:
                index_python = _validate_specifier(file.requires_python)
            except ValueError as exc:
                raise _CandidateSkipped from exc
            if not _specifier_matches(index_python, self._python_version):
                raise _CandidateSkipped
        need_download = self._pins_need_download(file, constraints)
        meta = self._metadata_for(file, name, selected, version=wheel.version_text)
        if meta.requires_python:
            try:
                requires_python = _validate_specifier(meta.requires_python)
            except ValueError as exc:
                raise _CandidateSkipped from exc
            if not _specifier_matches(requires_python, self._python_version):
                raise _CandidateSkipped
        self._verify_metadata(name, wheel, meta)
        if need_download:
            self._ensure_downloaded(file, name, selected)
        self._verify_pins(name, file, constraints)
        sha256, size = self._integrity(file)
        selection = _Selection(
            name=name,
            wheel=wheel,
            file=file,
            metadata=meta,
            sha256=sha256,
            size=size,
        )
        projected = dict(selected)
        projected[name] = selection
        if len(projected) > self._budgets.max_packages:
            raise BudgetExceeded(
                f"package count exceeds max_packages={self._budgets.max_packages} at {name}",
                package=name,
                reason="max_packages",
            )
        committed = self._committed_bytes(projected)
        if committed > self._budgets.max_download_bytes:
            raise BudgetExceeded(
                f"download size {committed} exceeds "
                f"max_download_bytes={self._budgets.max_download_bytes} at {name}",
                package=name,
                reason="max_download_bytes",
            )
        return selection

    def _verify_pins(self, name: str, file: IndexFile, constraints: list[_Constraint]) -> None:
        advertised = _file_hashes(file)
        actual = self._downloaded_digests.get(file.filename)
        for constraint in constraints:
            for alg, pins in _pins_by_algorithm(constraint.hashes).items():
                digest = actual.get(alg) if actual is not None else advertised.get(alg)
                if digest is None or digest not in pins:
                    raise ResolutionError(
                        f"wheel {file.filename} does not match pinned {alg} hash",
                        package=name,
                        reason="hash_mismatch",
                    )

    def _metadata_hashes_match(self, raw: bytes, hashes: tuple[tuple[str, str], ...]) -> bool:
        if not hashes:
            return False
        for alg, expected in hashes:
            if alg not in _HASH_ALGORITHMS:
                return False
            if hashlib.new(alg, raw).hexdigest() != expected.lower():
                return False
        return True

    def _check_transfer_budget(self, selected: dict[str, _Selection], name: str) -> None:
        committed = self._committed_bytes(selected)
        if committed > self._budgets.max_download_bytes:
            raise BudgetExceeded(
                f"download size {committed} exceeds "
                f"max_download_bytes={self._budgets.max_download_bytes} at {name}",
                package=name,
                reason="max_download_bytes",
            )

    def _download_file(
        self,
        file: IndexFile,
        name: str,
        selected: dict[str, _Selection],
    ) -> bytes:
        self._check_deadline()
        committed = self._committed_bytes(selected)
        remaining = self._budgets.max_download_bytes - committed
        if remaining <= 0:
            raise BudgetExceeded(
                f"no download budget left for {file.filename}",
                package=name,
                reason="max_download_bytes",
            )
        declared_size = _safe_size(file.size)
        if declared_size > remaining:
            raise BudgetExceeded(
                f"wheel {file.filename} size {declared_size} exceeds "
                f"remaining download budget {remaining}",
                package=name,
                reason="max_download_bytes",
            )
        limit = min(remaining, _MAX_WHEEL_BYTES)
        self._check_deadline()
        data = self._call_index("fetch_wheel", file, max_bytes=limit)
        self._check_deadline()
        if len(data) > limit:
            raise BudgetExceeded(
                f"wheel {file.filename} download exceeds remaining download budget {remaining}",
                package=name,
                reason="max_download_bytes",
            )
        digests = {alg: hashlib.new(alg, data).hexdigest() for alg in _HASH_ALGORITHMS}
        for alg, expected in _file_hashes(file).items():
            if digests[alg] != expected:
                raise ResolutionError(
                    f"{alg} mismatch for {file.filename}",
                    package=name,
                    reason="hash_mismatch",
                )
        self._downloaded[file.filename] = (digests["sha256"], len(data))
        self._downloaded_digests[file.filename] = digests
        return data

    def _ensure_downloaded(
        self,
        file: IndexFile,
        name: str,
        selected: dict[str, _Selection],
    ) -> None:
        if file.filename in self._downloaded_digests:
            return
        self._download_file(file, name, selected)

    def _note_unpacked(self, size: int, name: str) -> None:
        self._unpacked_bytes += size
        if self._unpacked_bytes > self._budgets.max_unpacked_bytes:
            raise BudgetExceeded(
                f"unpacked metadata size {self._unpacked_bytes} exceeds "
                f"max_unpacked_bytes={self._budgets.max_unpacked_bytes}",
                package=name,
                reason="max_unpacked_bytes",
            )

    def _metadata_for(
        self,
        file: IndexFile,
        name: str,
        selected: dict[str, _Selection],
        *,
        version: str | None = None,
    ) -> _CoreMetadata:
        cached = self._meta_cache.get(file.filename)
        if cached is not None:
            return cached
        self._check_deadline()
        raw = self._call_index("fetch_metadata", file)
        self._check_deadline()
        if raw is not None:
            if len(raw) > _MAX_METADATA_BYTES:
                raise ResolutionError(
                    f"metadata for {file.filename} exceeds {_MAX_METADATA_BYTES} bytes",
                    package=name,
                    reason="metadata_too_large",
                )
            self._meta_bytes[file.filename] = len(raw)
            self._check_transfer_budget(selected, name)
            if self._metadata_hashes_match(raw, file.metadata_hashes):
                meta = _parse_core_metadata(raw, package=name)
                self._meta_cache[file.filename] = meta
                return meta
        data = self._download_file(file, name, selected)
        raw = _metadata_from_downloaded_wheel(data, package=name, version=version)
        if raw is None:
            raise ResolutionError(
                f"wheel {file.filename} has no METADATA",
                package=name,
                reason="bad_metadata",
            )
        self._note_unpacked(len(raw), name)
        meta = _parse_core_metadata(raw, package=name)
        self._meta_cache[file.filename] = meta
        return meta

    def _integrity(self, file: IndexFile) -> tuple[str, int]:
        downloaded = self._downloaded.get(file.filename)
        if downloaded is not None:
            return downloaded
        hashes = _file_hashes(file)
        return hashes.get("sha256", ""), _safe_size(file.size)

    @staticmethod
    def _verify_metadata(name: str, wheel: _WheelFile, meta: _CoreMetadata) -> None:
        if meta.name != name:
            raise ResolutionError(
                f"wheel metadata Name {meta.name!r} does not match {name!r}",
                package=name,
                reason="bad_metadata",
            )
        meta_version = _parse_version(meta.version)
        if _version_key(meta_version, public=False) != _version_key(wheel.version, public=False):
            raise ResolutionError(
                f"wheel metadata Version {meta.version!r} does not match "
                f"filename version {wheel.version_text!r}",
                package=name,
                reason="bad_metadata",
            )


def resolve(
    requirements: tuple[Requirement, ...],
    *,
    index_url: str | None,
    budgets: Budgets,
    offline_wheelhouse: str | None = None,
) -> ResolvedSet:
    """Resolve requirements to concrete wheels for the current interpreter.

    Wheel-only; runs no package code and installs nothing.

    By default the index reader is :class:`HttpIndex` (one HTTPS simple
    index).  When ``offline_wheelhouse`` is given, only ``*.whl`` files in
    that directory are used and no network call is made.

    Raises:
        ResolutionError: When no acceptable wheel set exists.
        BudgetExceeded: When a budget is exceeded.
    """
    info = _current_interpreter_info()
    if offline_wheelhouse is not None:
        index: Index = WheelhouseIndex(offline_wheelhouse)
    else:
        index = _make_index(index_url)
    return _Resolver(index, info, budgets).run(requirements)
