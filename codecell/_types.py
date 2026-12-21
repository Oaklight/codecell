"""Shared result types for code execution."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CodeResult:
    """Structured result from code execution.

    Attributes:
        stdout: Captured standard output from the executed code.
        stderr: Content the code wrote to standard error during execution.
        return_code: Process exit code.  ``0`` for success, non-zero for
            failure, ``-1`` for timeout.
        timed_out: Whether the process was killed due to timeout.
        timeout_tool: Name of the tool call that was in flight when the
            overall timeout fired, or ``None`` when no call was in flight
            (or the runtime does not run tool calls).  Only
            :class:`IpcSubprocessRuntime` sets it.  That tool may still be
            running in the caller's process; see ``RUNTIME_CONTRACT.md``.
    """

    stdout: str = ""
    stderr: str = ""
    return_code: int = 0
    timed_out: bool = False
    timeout_tool: str | None = None
