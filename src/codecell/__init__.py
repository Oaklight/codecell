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
from ._types import CodeResult
from .deps._deps_runtime import (
    ConfigurationSealedError,
    configure_dependencies,
    describe_environment,
    describe_for_tool_description,
    get_dependency_config,
)
from .deps._deps_types import (
    BudgetExceeded,
    DependencyError,
    DepsConfig,
    IntegrityError,
    ManifestRejected,
    OfflineMiss,
    ResolutionError,
)
from .ipc._wire import MAX_TOOL_VALUE_BYTES, PROTOCOL_VERSION, CodecError
from .runtime._admission import (
    AdmissionConfig,
    AdmissionRejected,
    configure_admission,
    get_admission_config,
)
from .runtime._runtime import (
    MAX_INPUT_BYTES,
    MAX_OUTPUT_BYTES,
    BaseRuntime,
    IpcSubprocessRuntime,
    NullValidator,
    SubprocessRuntime,
    Validator,
    truncate,
)

__version__ = "0.4.0"

__all__ = [
    "AdmissionConfig",
    "AdmissionRejected",
    "BaseRuntime",
    "BudgetExceeded",
    "CodeResult",
    "CodecError",
    "ConfigurationSealedError",
    "DependencyError",
    "DepsConfig",
    "IntegrityError",
    "IpcSubprocessRuntime",
    "MAX_INPUT_BYTES",
    "MAX_OUTPUT_BYTES",
    "MAX_TOOL_VALUE_BYTES",
    "ManifestRejected",
    "NullValidator",
    "OfflineMiss",
    "PROTOCOL_VERSION",
    "ResolutionError",
    "SubprocessRuntime",
    "ToolError",
    "Validator",
    "__version__",
    "configure_admission",
    "configure_dependencies",
    "describe_environment",
    "describe_for_tool_description",
    "get_admission_config",
    "get_dependency_config",
    "truncate",
]
