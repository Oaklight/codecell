"""Exception types shared by the runtime and the child bootstrap."""

from __future__ import annotations


class ToolError(RuntimeError):
    """A tool call failed on the caller's side.

    Subclasses :class:`RuntimeError`, so ``except RuntimeError`` keeps
    working.  ``str()`` is ``"Tool <name> failed: <ErrType>: <message>"``
    (without the ``<ErrType>: `` part when the type is unknown).

    Attributes:
        tool: Name of the tool that failed.
        error_type: Class name of the exception the tool raised, or a
            runtime marker (``"ToolTimeout"``, ``"ToolCallLimit"``,
            ``"MalformedCall"``).  ``None`` when the peer did not send a
            typed error (older frames, or ``Unknown tool``).
        message: The exception message, or the whole error string when
            ``error_type`` is ``None``.
    """

    def __init__(self, tool: str, message: str, error_type: str | None = None) -> None:
        if error_type:
            text = f"Tool {tool} failed: {error_type}: {message}"
        else:
            text = f"Tool {tool} failed: {message}"
        super().__init__(text)
        self.tool = tool
        self.error_type = error_type
        self.message = message

    def __reduce__(self) -> tuple[type[ToolError], tuple[str, str, str | None]]:
        return (type(self), (self.tool, self.message, self.error_type))
