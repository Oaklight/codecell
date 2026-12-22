"""Manifest parsing and the accept/refuse policy (#44)."""

from __future__ import annotations

import os
import platform
import re
import sys
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from ._deps_types import (
    Budgets,
    ManifestRejected,
    Requirement,
    ResolvedSet,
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


def resolve(
    requirements: tuple[Requirement, ...],
    *,
    index_url: str | None,
    budgets: Budgets,
    offline_wheelhouse: str | None = None,
) -> ResolvedSet:
    """Resolve requirements to concrete wheels for the current interpreter.

    Wheel-only; runs no package code and installs nothing.

    Raises:
        ResolutionError: When no acceptable wheel set exists.
        BudgetExceeded: When a budget is exceeded.
    """
    raise NotImplementedError
