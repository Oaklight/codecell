"""Shared wire protocol constants and the tool-value codec.

Both sides of the IPC channel import this module, so a value encoded on
one side decodes to the same type on the other.  Only JSON-native values
are passed through untouched; a small set of common Python types gets a
tagged representation.  Anything else raises :class:`CodecError` instead
of being reported as a tool failure.
"""

from __future__ import annotations

import base64
import json
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

PROTOCOL_VERSION = 1

#: Largest encoded tool argument or result the wire accepts.
MAX_TOOL_VALUE_BYTES = 1_048_576

_TAG = "$codecell"
_ENCODABLE = "datetime, date, time, timedelta, Decimal, UUID, Path, set, frozenset, bytes"


class CodecError(TypeError):
    """A value cannot be represented on the wire."""


def _escape(value: Any) -> Any:
    """Rebuild *value* so a user dict cannot be mistaken for a codec tag.

    A dict that carries the reserved key is wrapped as a ``dict`` tag whose
    value is a list of key/value pairs.  The pair list holds no tag-shaped
    object, so the decoder rebuilds the dict instead of interpreting it.
    Tuples are walked as lists, which is how JSON encodes them anyway.
    """
    if isinstance(value, dict):
        if _TAG in value:
            return {_TAG: "dict", "value": [[k, _escape(v)] for k, v in value.items()]}
        return {k: _escape(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_escape(v) for v in value]
    return value


def _default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return {_TAG: "datetime", "value": obj.isoformat()}
    if isinstance(obj, date):
        return {_TAG: "date", "value": obj.isoformat()}
    if isinstance(obj, time):
        return {_TAG: "time", "value": obj.isoformat()}
    if isinstance(obj, timedelta):
        return {_TAG: "timedelta", "value": [obj.days, obj.seconds, obj.microseconds]}
    if isinstance(obj, Decimal):
        return {_TAG: "decimal", "value": str(obj)}
    if isinstance(obj, UUID):
        return {_TAG: "uuid", "value": str(obj)}
    if isinstance(obj, Path):
        return {_TAG: "path", "value": str(obj)}
    if isinstance(obj, frozenset):
        return {_TAG: "frozenset", "value": sorted(obj, key=repr)}
    if isinstance(obj, set):
        return {_TAG: "set", "value": sorted(obj, key=repr)}
    if isinstance(obj, bytearray):
        return {
            _TAG: "bytearray",
            "value": base64.b64encode(bytes(obj)).decode("ascii"),
        }
    if isinstance(obj, bytes):
        return {_TAG: "bytes", "value": base64.b64encode(obj).decode("ascii")}
    raise CodecError(
        f"cannot encode {type(obj).__name__} on the wire; "
        f"return a JSON-native value or one of: {_ENCODABLE}"
    )


def _hook(obj: dict[str, Any]) -> Any:
    tag = obj.get(_TAG)
    if not isinstance(tag, str) or set(obj) != {_TAG, "value"}:
        return obj
    value = obj["value"]
    try:
        if tag == "datetime":
            return datetime.fromisoformat(value)
        if tag == "date":
            return date.fromisoformat(value)
        if tag == "time":
            return time.fromisoformat(value)
        if tag == "timedelta":
            days, seconds, microseconds = value
            return timedelta(days=days, seconds=seconds, microseconds=microseconds)
        if tag == "decimal":
            return Decimal(value)
        if tag == "uuid":
            return UUID(value)
        if tag == "path":
            return Path(value)
        if tag == "frozenset":
            return frozenset(value)
        if tag == "set":
            return set(value)
        if tag == "bytearray":
            return bytearray(base64.b64decode(value))
        if tag == "bytes":
            return base64.b64decode(value)
        if tag == "dict":
            return {k: v for k, v in value}
    except (TypeError, ValueError, OverflowError, ArithmeticError) as exc:
        raise CodecError(f"invalid {tag} value on the wire: {exc}") from exc
    return obj


def clip_utf8(text: str, max_bytes: int) -> str:
    """Return *text* cut to at most *max_bytes* UTF-8 bytes.

    A character cut in the middle becomes U+FFFD, which is three bytes, so
    the result can exceed *max_bytes* by up to two bytes.  Callers that need
    "one byte past the cap" to detect truncation rely on that overshoot.
    """
    text = text[:max_bytes]  # every character takes at least one byte
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="replace")


def dumps(value: Any, *, max_bytes: int | None = None) -> str:
    """Serialize *value* as one JSON line, enforcing an optional byte limit.

    The limit applies to tool arguments and results, not to protocol
    frames such as ``done`` that legitimately carry large captured output.
    """
    try:
        text = json.dumps(_escape(value), default=_default)
    except CodecError:
        raise
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        # Unencodable keys, circular references, huge ints and over-deep
        # nesting are value problems, not tool failures.
        raise CodecError(f"cannot encode value on the wire: {type(exc).__name__}: {exc}") from exc
    if max_bytes is not None:
        size = len(text.encode("utf-8"))
        if size > max_bytes:
            raise CodecError(f"encoded payload is {size} bytes, limit is {max_bytes} bytes")
    return text


def loads(text: str) -> Any:
    """Parse one JSON line, restoring codec-tagged values."""
    return json.loads(text, object_hook=_hook)
