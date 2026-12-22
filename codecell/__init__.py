"""codecell — stateless code execution for LLM agents, one fresh subprocess per call.

Unlike a Jupyter cell, there's no shared kernel — each call runs in a
fresh subprocess with only the tools you inject. The subprocess gives
crash isolation, not a security boundary; see THREAT_MODEL.md.

Quick start::

    from codecell import SubprocessRuntime
    from codecell.python import PythonValidator

    runtime = SubprocessRuntime(PythonValidator())
    result = runtime.execute("print(1 + 2)", timeout=10)
    print(result.stdout)  # "3\\n"
"""

from ._errors import ToolError
from ._runtime import (
    MAX_INPUT_BYTES,
    MAX_OUTPUT_BYTES,
    BaseRuntime,
    IpcSubprocessRuntime,
    NullValidator,
    SubprocessRuntime,
    Validator,
    truncate,
)
from ._types import CodeResult
from ._wire import MAX_TOOL_VALUE_BYTES, PROTOCOL_VERSION, CodecError

__version__ = "0.3.1"

__all__ = [
    "BaseRuntime",
    "CodeResult",
    "CodecError",
    "IpcSubprocessRuntime",
    "MAX_INPUT_BYTES",
    "MAX_OUTPUT_BYTES",
    "MAX_TOOL_VALUE_BYTES",
    "NullValidator",
    "PROTOCOL_VERSION",
    "SubprocessRuntime",
    "ToolError",
    "Validator",
    "__version__",
    "truncate",
]
