"""Manifest parsing and the accept/refuse policy (#44)."""

from __future__ import annotations

import glob
import hashlib
import html
import json
import os
import platform
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, replace
from email.parser import BytesParser
from functools import lru_cache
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


class _MarkerParser:
    def __init__(self, tokens: list[tuple[str, str]], *, allow_extra: bool) -> None:
        self._tokens = tokens
        self._pos = 0
        self._allow_extra = allow_extra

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
            node = self._parse_or()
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
    return _MarkerParser(_tokenize_marker(marker), allow_extra=allow_extra).parse()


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
    return _eval_marker_ast(ast, values)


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
        if tok == "--hash":
            if idx == 0:
                raise ManifestRejected(
                    f"malformed --hash option in {line!r}",
                    package=source_package,
                    reason="bad_requirement",
                )
            prev_start, _prev_end, digest = spans[idx - 1]
            collected.append(_validate_hash(digest, line=line, package=source_package))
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
    if text.strip() in (".", ".."):
        return True
    if _PATH_PREFIX_RE.match(text):
        return True
    spans = _scan_tokens(text)
    if spans:
        first = spans[0][2]
        return "/" in first or "\\" in first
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
        core, hashes = _strip_hashes(line, source_package=source_package)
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
    if _looks_like_path(left):
        raise ManifestRejected(
            f"local path requirement refused: {left}",
            package=source_package,
            reason="path",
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


class _TomlFallbackError(ValueError):
    """Internal restricted-TOML parse error."""


def _require_str_list(value: object, label: str) -> list[str]:
    if not isinstance(value, list):
        raise ManifestRejected(f"{label} must be an array of strings", reason="bad_toml")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ManifestRejected(f"{label} must be an array of strings", reason="bad_toml")
        result.append(item)
    return result


def _pyproject_extract_tomllib(text: str) -> tuple[list[str], dict[str, list[str]]]:
    import tomllib

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestRejected(f"invalid pyproject.toml: {exc}", reason="bad_toml") from exc
    project = data.get("project")
    if project is None:
        return [], {}
    if not isinstance(project, dict):
        raise ManifestRejected("[project] must be a table", reason="bad_toml")
    deps = _require_str_list(project.get("dependencies", []), "project.dependencies")
    optional_raw = project.get("optional-dependencies", {})
    if not isinstance(optional_raw, dict):
        raise ManifestRejected(
            "[project.optional-dependencies] must be a table", reason="bad_toml"
        )
    groups: dict[str, list[str]] = {}
    for key, value in optional_raw.items():
        groups[key] = _require_str_list(value, f"project.optional-dependencies.{key}")
    return deps, groups


# Restricted pyproject.toml fallback for Python 3.10 (no tomllib).
# It supports only what #44 reads: [project].dependencies and
# [project.optional-dependencies].<extra> as arrays of single-line strings.


def _strip_toml_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            quote = c
            triple = text.startswith(quote * 3, i)
            if triple:
                j = i + 3
                while j < n and not text.startswith(quote * 3, j):
                    if quote == '"' and text[j] == "\\":
                        j += 1
                    j += 1
                j = min(j + 3, n)
                out.append(text[i:j])
                i = j
                continue
            j = i + 1
            while j < n:
                if quote == '"' and text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote:
                    j += 1
                    break
                if text[j] == "\n":
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue
        if c == "#":
            j = text.find("\n", i)
            if j == -1:
                break
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _skip_inline_spaces(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    return pos


def _skip_all_spaces(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t\n":
        pos += 1
    return pos


def _parse_toml_string(text: str, pos: int) -> tuple[str, int]:
    if pos >= len(text) or text[pos] not in "\"'":
        raise _TomlFallbackError("expected a string")
    quote = text[pos]
    if text.startswith(quote * 3, pos):
        raise _TomlFallbackError("multiline strings are not supported")
    if quote == "'":
        end = text.find("'", pos + 1)
        if end == -1 or "\n" in text[pos + 1 : end]:
            raise _TomlFallbackError("unterminated literal string")
        return text[pos + 1 : end], end + 1
    out: list[str] = []
    i = pos + 1
    escapes = {
        "b": "\b",
        "t": "\t",
        "n": "\n",
        "f": "\f",
        "r": "\r",
        '"': '"',
        "\\": "\\",
    }
    while i < len(text):
        c = text[i]
        if c == '"':
            return "".join(out), i + 1
        if c == "\n":
            raise _TomlFallbackError("newline in basic string")
        if c == "\\":
            if i + 1 >= len(text):
                raise _TomlFallbackError("unterminated escape")
            esc = text[i + 1]
            if esc in escapes:
                out.append(escapes[esc])
                i += 2
                continue
            if esc in ("u", "U"):
                size = 4 if esc == "u" else 8
                digits = text[i + 2 : i + 2 + size]
                if len(digits) != size or not re.fullmatch(r"[0-9A-Fa-f]+", digits):
                    raise _TomlFallbackError("invalid unicode escape")
                try:
                    out.append(chr(int(digits, 16)))
                except ValueError as exc:
                    raise _TomlFallbackError("invalid unicode code point") from exc
                i += 2 + size
                continue
            raise _TomlFallbackError(f"invalid escape \\{esc}")
        out.append(c)
        i += 1
    raise _TomlFallbackError("unterminated basic string")


def _parse_toml_key_path(text: str, pos: int) -> tuple[tuple[str, ...], int]:
    segments: list[str] = []
    while True:
        pos = _skip_inline_spaces(text, pos)
        if pos >= len(text):
            raise _TomlFallbackError("expected key")
        if text[pos] in "\"'":
            segment, pos = _parse_toml_string(text, pos)
        else:
            m = re.match(r"[A-Za-z0-9_-]+", text[pos:])
            if not m:
                raise _TomlFallbackError("expected key")
            segment = m.group(0)
            pos += len(segment)
        segments.append(segment)
        pos = _skip_inline_spaces(text, pos)
        if pos < len(text) and text[pos] == ".":
            pos += 1
            continue
        break
    return tuple(segments), pos


def _parse_toml_string_array(text: str, pos: int) -> tuple[list[str], int]:
    if pos >= len(text) or text[pos] != "[":
        raise _TomlFallbackError("expected an array")
    pos += 1
    values: list[str] = []
    while True:
        pos = _skip_all_spaces(text, pos)
        if pos >= len(text):
            raise _TomlFallbackError("unterminated array")
        if text[pos] == "]":
            return values, pos + 1
        if text[pos] not in "\"'":
            raise _TomlFallbackError("dependencies must be strings")
        value, pos = _parse_toml_string(text, pos)
        values.append(value)
        pos = _skip_all_spaces(text, pos)
        if pos >= len(text):
            raise _TomlFallbackError("unterminated array")
        if text[pos] == ",":
            pos += 1
            continue
        if text[pos] == "]":
            return values, pos + 1
        raise _TomlFallbackError("expected ',' or ']' in array")


def _skip_toml_value(text: str, pos: int) -> int:
    depth = 0
    i = pos
    while i < len(text):
        c = text[i]
        if c in "\"'":
            quote = c
            triple = text.startswith(quote * 3, i)
            if triple:
                j = i + 3
                while j < len(text) and not text.startswith(quote * 3, j):
                    if quote == '"' and text[j] == "\\":
                        j += 1
                    j += 1
                if j >= len(text):
                    raise _TomlFallbackError("unterminated multiline string")
                i = j + 3
                continue
            j = i + 1
            closed = False
            while j < len(text):
                if quote == '"' and text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "\n":
                    raise _TomlFallbackError("newline in string")
                if text[j] == quote:
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                raise _TomlFallbackError("unterminated string")
            i = j
            continue
        if c in "[{":
            depth += 1
            i += 1
            continue
        if c in "]}":
            if depth == 0:
                break
            depth -= 1
            i += 1
            continue
        if c == "\n" and depth == 0:
            break
        i += 1
    if depth != 0:
        raise _TomlFallbackError("unterminated array or inline table")
    return i


def _pyproject_extract_fallback(text: str) -> tuple[list[str], dict[str, list[str]]]:
    """Restricted pyproject.toml reader used on Python 3.10 (and for tests)."""
    body = _strip_toml_comments(text.replace("\r\n", "\n").replace("\r", "\n"))
    dependencies: list[str] = []
    groups: dict[str, list[str]] = {}
    current: tuple[tuple[str, ...], str] = ((), "other")
    pos = 0
    n = len(body)
    try:
        while True:
            pos = _skip_all_spaces(body, pos)
            if pos >= n:
                break
            if body[pos] == "[":
                array_table = body.startswith("[[", pos)
                pos += 2 if array_table else 1
                path, pos = _parse_toml_key_path(body, pos)
                pos = _skip_inline_spaces(body, pos)
                closing = "]]" if array_table else "]"
                if not body.startswith(closing, pos):
                    raise _TomlFallbackError("malformed table header")
                pos += len(closing)
                pos = _skip_inline_spaces(body, pos)
                if pos < n and body[pos] != "\n":
                    raise _TomlFallbackError("trailing text after table header")
                if array_table:
                    current = (path, "other")
                elif path == ("project",):
                    current = (path, "project")
                elif path == ("project", "optional-dependencies"):
                    current = (path, "optional")
                else:
                    current = (path, "other")
                continue
            key_path, pos = _parse_toml_key_path(body, pos)
            pos = _skip_inline_spaces(body, pos)
            if pos >= n or body[pos] != "=":
                raise _TomlFallbackError("expected '=' after key")
            pos += 1
            pos = _skip_inline_spaces(body, pos)
            kind = current[1]
            if kind == "project" and key_path == ("dependencies",):
                values, pos = _parse_toml_string_array(body, pos)
                dependencies.extend(values)
            elif kind == "optional" and len(key_path) == 1:
                values, pos = _parse_toml_string_array(body, pos)
                groups[key_path[0]] = values
            else:
                pos = _skip_toml_value(body, pos)
            pos = _skip_inline_spaces(body, pos)
            if pos < n and body[pos] != "\n":
                raise _TomlFallbackError("trailing text after value")
    except _TomlFallbackError as exc:
        raise ManifestRejected(f"invalid pyproject.toml: {exc}", reason="bad_toml") from exc
    return dependencies, groups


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
        deps, groups = _pyproject_extract_fallback(text)
    else:
        deps, groups = _pyproject_extract_tomllib(text)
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

_MAX_INDEX_BYTES = 32 * 1024 * 1024
_MAX_METADATA_BYTES = 2 * 1024 * 1024
_MAX_WHEEL_BYTES = 1024 * 1024 * 1024
_HTTP_TIMEOUT = 30.0
_DEFAULT_INDEX_URL = "https://pypi.org/simple/"
_USER_AGENT = "codecell-deps/0.1"
_MAX_RESOLUTION_ROUNDS = 64

_clock = time.monotonic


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
    name, version = platform.libc_ver()
    if name.lower() == "musl" and version:
        parsed = _split_major_minor(version)
        if parsed is not None:
            return parsed
    if glob.glob("/lib/ld-musl-*.so.1"):
        return (1, 2)
    return None


def _detect_macos() -> tuple[int, int] | None:
    version = platform.mac_ver()[0]
    return _split_major_minor(version) if version else None


def _current_interpreter_info() -> _InterpreterInfo:
    ver = sys.version_info
    system = platform.system()
    return _InterpreterInfo(
        implementation=sys.implementation.name,
        python_version=(ver.major, ver.minor),
        python_full_version=platform.python_version(),
        platform_system=system,
        platform_machine=platform.machine(),
        glibc_version=_detect_glibc() if system == "Linux" else None,
        musl_version=_detect_musl() if system == "Linux" else None,
        macos_version=_detect_macos() if system == "Darwin" else None,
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
            for glibc_minor in range(minor, 16, -1):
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
        for mn in range(minor, -1, -1):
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
        for plat in plat_tags:
            tags.append((interp, interp, plat))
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


def _validate_index_url(index_url: str | None) -> str:
    raw = index_url or _DEFAULT_INDEX_URL
    parts = urllib.parse.urlsplit(raw)
    hostname = (parts.hostname or "").lower()
    if parts.scheme not in ("https", "http") or not hostname:
        raise ResolutionError(f"unsupported index URL: {raw!r}", reason="insecure_index")
    if parts.scheme == "http" and hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ResolutionError(
            f"plain HTTP index URL is only allowed for localhost: {raw!r}",
            reason="insecure_index",
        )
    return raw if raw.endswith("/") else raw + "/"


class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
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
        parts = urllib.parse.urlsplit(target)
        hostname = (parts.hostname or "").lower()
        local_http = parts.scheme == "http" and hostname in (
            "localhost",
            "127.0.0.1",
            "::1",
        )
        if parts.scheme != "https" and not local_http:
            raise ResolutionError(f"insecure redirect refused: {target}", reason="redirect")
        if hostname != self._host:
            raise ResolutionError(f"redirect off index host refused: {target}", reason="redirect")
        return super().redirect_request(req, fp, code, msg, headers, target)


def _parse_simple_json(body: bytes, *, base_url: str, package: str) -> tuple[IndexFile, ...]:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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
        if not isinstance(entry, dict):
            continue
        filename = entry.get("filename")
        raw_url = entry.get("url")
        if not isinstance(filename, str) or not isinstance(raw_url, str):
            continue
        hashes = entry.get("hashes")
        sha256 = ""
        if isinstance(hashes, dict):
            candidate_sha = hashes.get("sha256")
            if isinstance(candidate_sha, str):
                sha256 = candidate_sha.lower()
        size_raw = entry.get("size")
        size = size_raw if isinstance(size_raw, int) else 0
        req_py = entry.get("requires-python", entry.get("requires_python", ""))
        requires_python = req_py if isinstance(req_py, str) else ""
        yanked = bool(entry.get("yanked", False))
        core = entry.get("core-metadata", entry.get("dist-info-metadata"))
        has_metadata = isinstance(core, dict) or core is True
        files.append(
            IndexFile(
                filename=filename,
                url=urllib.parse.urljoin(base_url, raw_url),
                sha256=sha256,
                size=size,
                requires_python=requires_python,
                yanked=yanked,
                has_metadata=has_metadata,
                name=package,
            )
        )
    return tuple(files)


_HTML_ANCHOR_RE = re.compile(r"<a\b(?P<attrs>[^>]*)>(?P<text>.*?)</a>", re.IGNORECASE | re.DOTALL)
_HTML_ATTR_RE = re.compile(
    r"(?P<name>[A-Za-z_:][-A-Za-z0-9_:.]*)"
    r"(?:\s*=\s*(?:\"(?P<dq>[^\"]*)\"|'(?P<sq>[^']*)'|(?P<bare>[^\s>]+)))?"
)


def _parse_simple_html(body: bytes, *, base_url: str, package: str) -> tuple[IndexFile, ...]:
    text = body.decode("utf-8", errors="replace")
    files: list[IndexFile] = []
    for match in _HTML_ANCHOR_RE.finditer(text):
        attrs: dict[str, str | None] = {}
        for attr in _HTML_ATTR_RE.finditer(match.group("attrs")):
            attr_name = attr.group("name").lower()
            value = attr.group("dq")
            if value is None:
                value = attr.group("sq")
            if value is None:
                value = attr.group("bare")
            attrs[attr_name] = None if value is None else html.unescape(value)
        href = attrs.get("href")
        if not href:
            continue
        href_no_fragment, _sep, fragment = href.partition("#")
        path = urllib.parse.urlsplit(href_no_fragment).path
        filename = urllib.parse.unquote(path.rsplit("/", 1)[-1])
        if not filename:
            continue
        sha256 = ""
        if fragment.startswith("sha256="):
            sha256 = fragment[len("sha256=") :].lower()
        files.append(
            IndexFile(
                filename=filename,
                url=urllib.parse.urljoin(base_url, href_no_fragment),
                sha256=sha256,
                requires_python=attrs.get("data-requires-python") or "",
                yanked="data-yanked" in attrs,
                has_metadata=("data-core-metadata" in attrs or "data-dist-info-metadata" in attrs),
                name=package,
            )
        )
    return tuple(files)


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
    ) -> bytes | None:
        request = urllib.request.Request(
            url, headers={"Accept": accept, "User-Agent": _USER_AGENT}
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                chunks: list[bytes] = []
                total = 0
                while True:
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
            raise ResolutionError(
                f"index request failed ({exc.code}): {url}",
                package=package,
                reason="index_error",
            ) from exc
        except urllib.error.URLError as exc:
            raise ResolutionError(
                f"index request failed: {url}: {exc.reason}",
                package=package,
                reason="index_error",
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise ResolutionError(
                f"index request failed: {url}: {exc}",
                package=package,
                reason="index_error",
            ) from exc

    def list_files(self, name: str) -> tuple[IndexFile, ...]:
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
        )
        if body is None:
            return ()
        if body.lstrip().startswith(b"{"):
            return _parse_simple_json(body, base_url=url, package=normalized)
        return _parse_simple_html(body, base_url=url, package=normalized)

    def fetch_metadata(self, file: IndexFile) -> bytes | None:
        if not file.has_metadata or not file.url:
            return None
        return self._get(
            file.url + ".metadata",
            accept="text/plain, */*;q=0.1",
            max_bytes=_MAX_METADATA_BYTES,
            package=file.name or None,
            too_large_reason="metadata_too_large",
        )

    def fetch_wheel(self, file: IndexFile, *, max_bytes: int | None = None) -> bytes:
        if not file.url:
            raise ResolutionError(
                f"index file has no URL: {file.filename}",
                package=file.name or None,
                reason="index_error",
            )
        limit = _MAX_WHEEL_BYTES if max_bytes is None else max_bytes
        body = self._get(
            file.url,
            accept="application/octet-stream, */*;q=0.1",
            max_bytes=limit,
            package=file.name or None,
            too_large_reason="max_download_bytes",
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


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _find_metadata_member(names: list[str]) -> str | None:
    matches = sorted(
        name for name in names if name.endswith(".dist-info/METADATA") and name.count("/") == 1
    )
    return matches[0] if matches else None


def _metadata_from_wheel_path(path: str, *, package: str | None = None) -> bytes | None:
    try:
        with zipfile.ZipFile(path) as archive:
            member = _find_metadata_member(archive.namelist())
            if member is None:
                return None
            info = archive.getinfo(member)
            if info.file_size > _MAX_METADATA_BYTES:
                raise ResolutionError(
                    f"METADATA in wheel is too large: {path}",
                    package=package,
                    reason="metadata_too_large",
                )
            return archive.read(member)
    except ResolutionError:
        raise
    except (OSError, zipfile.BadZipFile) as exc:
        raise ResolutionError(
            f"cannot read wheel {path}: {exc}",
            package=package,
            reason="bad_wheel",
        ) from exc


def _metadata_from_downloaded_wheel(data: bytes, *, package: str) -> bytes | None:
    try:
        with tempfile.TemporaryDirectory(prefix="codecell-deps-") as tmp:
            path = os.path.join(tmp, "download.whl")
            with open(path, "wb") as handle:
                handle.write(data)
            return _metadata_from_wheel_path(path, package=package)
    except OSError as exc:
        raise ResolutionError(
            f"cannot read downloaded wheel: {exc}",
            package=package,
            reason="bad_wheel",
        ) from exc


class WheelhouseIndex:
    """Offline index backed by ``*.whl`` files in one local directory."""

    def __init__(self, directory: str) -> None:
        path = os.path.abspath(directory)
        if not os.path.isdir(path):
            raise ResolutionError(
                f"wheelhouse directory not found: {directory}",
                reason="wheelhouse",
            )
        self._entries: list[tuple[str, IndexFile]] = []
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
            if not os.path.isfile(full):
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            info = IndexFile(
                filename=filename,
                url=full,
                size=size,
                name=wheel.name,
                version=wheel.version_text,
            )
            self._entries.append((wheel.name, info))

    def list_files(self, name: str) -> tuple[IndexFile, ...]:
        normalized = _normalize_name(name)
        result: list[IndexFile] = []
        for entry_name, info in self._entries:
            if entry_name != normalized:
                continue
            sha256 = info.sha256
            if not sha256:
                try:
                    sha256 = _sha256_file(info.url)
                except OSError as exc:
                    raise ResolutionError(
                        f"cannot hash wheel {info.url}: {exc}",
                        package=normalized,
                        reason="bad_wheel",
                    ) from exc
            result.append(replace(info, sha256=sha256))
        return tuple(result)

    def fetch_metadata(self, file: IndexFile) -> bytes | None:
        path = file.url
        if not path or not os.path.isfile(path):
            return None
        return _metadata_from_wheel_path(path, package=file.name or None)

    def fetch_wheel(self, file: IndexFile, *, max_bytes: int | None = None) -> bytes:
        path = file.url
        try:
            size = os.path.getsize(path)
            if max_bytes is not None and size > max_bytes:
                raise BudgetExceeded(
                    f"wheel {file.filename} size {size} exceeds download budget {max_bytes}",
                    package=file.name or None,
                    reason="max_download_bytes",
                )
            with open(path, "rb") as handle:
                return handle.read()
        except BudgetExceeded:
            raise
        except OSError as exc:
            raise ResolutionError(
                f"cannot read wheel {path}: {exc}",
                package=file.name or None,
                reason="index_error",
            ) from exc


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


def _sha256_pins(hashes: tuple[str, ...]) -> frozenset[str]:
    return frozenset(
        item.split(":", 1)[1].lower() for item in hashes if item.startswith("sha256:")
    )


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


class _Resolver:
    def __init__(self, index: Index, info: _InterpreterInfo, budgets: Budgets) -> None:
        self._index = index
        self._info = info
        self._budgets = budgets
        self._ranks = {tag: rank for rank, tag in enumerate(_supported_tags(info))}
        self._python_version = _parse_version(info.python_full_version)
        self._start = _clock()
        self._files_cache: dict[str, tuple[IndexFile, ...]] = {}
        self._meta_cache: dict[str, _CoreMetadata] = {}
        self._downloaded: dict[str, tuple[str, int]] = {}

    def run(self, requirements: tuple[Requirement, ...]) -> ResolvedSet:
        selections: dict[str, _Selection] = {}
        prev_extras: dict[str, set[str]] = {}
        for _round in range(_MAX_RESOLUTION_ROUNDS):
            self._check_deadline()
            constraints: dict[str, list[_Constraint]] = {}
            new_extras: dict[str, set[str]] = {}

            for idx, requirement in enumerate(requirements):
                _add_constraint(
                    constraints,
                    new_extras,
                    requirement.name,
                    requirement.specifier,
                    requirement.hashes,
                    requirement.extras,
                    ("root", idx),
                )
            for owner_name in sorted(selections):
                selection = selections[owner_name]
                owner_extras = prev_extras.get(owner_name, set())
                for dep_idx, raw in enumerate(selection.metadata.requires_dist):
                    dependency = _parse_requires_dist(
                        raw, parent_name=owner_name, parent_extras=owner_extras
                    )
                    if dependency is None:
                        continue
                    _add_constraint(
                        constraints,
                        new_extras,
                        dependency.name,
                        dependency.specifier,
                        dependency.hashes,
                        dependency.extras,
                        ("wheel", owner_name, selection.filename, dep_idx),
                    )
            new_selections: dict[str, _Selection] = {}
            for name in sorted(constraints):
                self._check_deadline()
                selection = self._select(name, constraints[name], new_selections)
                new_selections[name] = selection
            if (
                self._selection_signature(new_selections) == self._selection_signature(selections)
                and new_extras == prev_extras
            ):
                selections = new_selections
                break
            selections = new_selections
            prev_extras = new_extras
        else:
            raise ResolutionError(
                f"dependency resolution did not converge after {_MAX_RESOLUTION_ROUNDS} rounds",
                reason="conflict",
            )
        platform_tags = _platform_tags(self._info)
        wheels = tuple(
            ResolvedWheel(
                name=selection.name,
                version=selection.wheel.version_text,
                filename=selection.filename,
                sha256=selection.sha256,
                size=selection.size,
            )
            for selection in sorted(selections.values(), key=lambda item: item.name)
        )
        return ResolvedSet(
            python=self._info.python_full_version,
            implementation=self._info.implementation,
            platform=platform_tags[0] if platform_tags else "any",
            requirements=tuple(requirements),
            wheels=wheels,
        )

    @staticmethod
    def _selection_signature(
        selections: dict[str, _Selection],
    ) -> tuple[tuple[str, str], ...]:
        return tuple(sorted((name, selection.filename) for name, selection in selections.items()))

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
        files = tuple(self._index.list_files(name))
        self._files_cache[name] = files
        return files

    def _committed_bytes(self, selections: dict[str, _Selection]) -> int:
        selected_names = {selection.filename for selection in selections.values()}
        total = sum(selection.size for selection in selections.values())
        total += sum(
            size
            for filename, (_sha, size) in self._downloaded.items()
            if filename not in selected_names
        )
        return total

    def _entry_satisfies_constraints(
        self,
        wheel: _WheelFile,
        file: IndexFile,
        constraints: list[_Constraint],
    ) -> bool:
        for constraint in constraints:
            if constraint.specifier and not _specifier_matches(
                constraint.specifier, wheel.version
            ):
                return False
            pins = _sha256_pins(constraint.hashes)
            if pins:
                sha = (file.sha256 or "").lower()
                if not sha or sha not in pins:
                    return False
        return True

    def _select(
        self,
        name: str,
        constraints: list[_Constraint],
        selected: dict[str, _Selection],
    ) -> _Selection:
        files = self._list_files(name)
        candidates: list[tuple[_WheelFile, IndexFile, int]] = []
        saw_wheel = False
        for file in files:
            wheel = _parse_wheel_filename(file.filename)
            if wheel is None or wheel.name != name:
                continue
            saw_wheel = True
            if file.yanked:
                continue
            rank = _wheel_rank(wheel, self._ranks)
            if rank is None:
                continue
            candidates.append((wheel, file, rank))
        if not candidates:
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
        filtered = [
            item
            for item in candidates
            if self._entry_satisfies_constraints(item[0], item[1], constraints)
        ]
        if not filtered:
            per_constraint = [
                any(
                    self._entry_satisfies_constraints(wheel, file, [constraint])
                    for wheel, file, _rank in candidates
                )
                for constraint in constraints
            ]
            conflict = len(constraints) > 1 and all(per_constraint)
            raise ResolutionError(
                f"no wheel of {name} satisfies all constraints ({len(constraints)} source(s))",
                package=name,
                reason="conflict" if conflict else "no_matching_version",
            )
        filtered.sort(key=lambda item: (item[2], item[1].filename))
        filtered.sort(
            key=lambda item: _version_key(item[0].version, public=True),
            reverse=True,
        )
        for wheel, file, _rank in filtered:
            self._check_deadline()
            if file.requires_python:
                try:
                    index_python = _validate_specifier(file.requires_python)
                except ValueError as exc:
                    raise ResolutionError(
                        f"invalid requires-python {file.requires_python!r} for {file.filename}",
                        package=name,
                        reason="bad_metadata",
                    ) from exc
                if not _specifier_matches(index_python, self._python_version):
                    continue
            meta = self._metadata_for(file, name, selected)
            if meta.requires_python:
                try:
                    requires_python = _validate_specifier(meta.requires_python)
                except ValueError as exc:
                    raise ResolutionError(
                        f"invalid Requires-Python {meta.requires_python!r} in {file.filename}",
                        package=name,
                        reason="bad_metadata",
                    ) from exc
                if not _specifier_matches(requires_python, self._python_version):
                    continue
            self._verify_metadata(name, wheel, meta)
            sha256, size = self._integrity(file)
            for constraint in constraints:
                pins = _sha256_pins(constraint.hashes)
                if pins and sha256 not in pins:
                    raise ResolutionError(
                        f"wheel {file.filename} does not match pinned sha256 hash",
                        package=name,
                        reason="hash_mismatch",
                    )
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
        raise ResolutionError(
            f"no wheel of {name} is compatible with Python {self._info.python_full_version}",
            package=name,
            reason="no_wheel",
        )

    def _metadata_for(
        self, file: IndexFile, name: str, selected: dict[str, _Selection]
    ) -> _CoreMetadata:
        cached = self._meta_cache.get(file.filename)
        if cached is not None:
            return cached
        self._check_deadline()
        raw = self._index.fetch_metadata(file)
        if raw is not None:
            if len(raw) > _MAX_METADATA_BYTES:
                raise ResolutionError(
                    f"metadata for {file.filename} exceeds {_MAX_METADATA_BYTES} bytes",
                    package=name,
                    reason="metadata_too_large",
                )
            meta = _parse_core_metadata(raw, package=name)
            self._meta_cache[file.filename] = meta
            return meta
        committed = self._committed_bytes(selected)
        remaining = self._budgets.max_download_bytes - committed
        if remaining <= 0:
            raise BudgetExceeded(
                f"no download budget left for {file.filename}",
                package=name,
                reason="max_download_bytes",
            )
        if file.size > remaining:
            raise BudgetExceeded(
                f"wheel {file.filename} size {file.size} exceeds "
                f"remaining download budget {remaining}",
                package=name,
                reason="max_download_bytes",
            )
        self._check_deadline()
        data = self._index.fetch_wheel(file, max_bytes=remaining)
        if len(data) > remaining:
            raise BudgetExceeded(
                f"wheel {file.filename} download exceeds remaining download budget {remaining}",
                package=name,
                reason="max_download_bytes",
            )
        actual_sha = hashlib.sha256(data).hexdigest()
        if file.sha256 and actual_sha != file.sha256.lower():
            raise ResolutionError(
                f"sha256 mismatch for {file.filename}",
                package=name,
                reason="hash_mismatch",
            )
        self._downloaded[file.filename] = (actual_sha, len(data))
        raw = _metadata_from_downloaded_wheel(data, package=name)
        if raw is None:
            raise ResolutionError(
                f"wheel {file.filename} has no METADATA",
                package=name,
                reason="bad_metadata",
            )
        meta = _parse_core_metadata(raw, package=name)
        self._meta_cache[file.filename] = meta
        return meta

    def _integrity(self, file: IndexFile) -> tuple[str, int]:
        downloaded = self._downloaded.get(file.filename)
        if downloaded is not None:
            return downloaded
        return (file.sha256 or "").lower(), file.size

    @staticmethod
    def _verify_metadata(name: str, wheel: _WheelFile, meta: _CoreMetadata) -> None:
        if meta.name != name:
            raise ResolutionError(
                f"wheel metadata Name {meta.name!r} does not match {name!r}",
                package=name,
                reason="bad_metadata",
            )
        meta_version = _parse_version(meta.version)
        if _version_key(meta_version, public=True) != _version_key(wheel.version, public=True):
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
