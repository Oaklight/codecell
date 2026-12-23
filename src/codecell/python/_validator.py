"""AST-based Python code validator.

Walks the AST to flag risky constructs before execution, so accidental
misuse fails early with a readable error. This is an advisory lint pass,
not a security boundary: it checks names in the source text, not what code
can reach at runtime (see THREAT_MODEL.md, section 7.1). It does not
contain a determined author.
"""

from __future__ import annotations

import ast
import sys

from ..runtime._runtime import Validator

# Import allow-list: modules suited to computation (advisory, not a capability restriction).
ALLOWED_IMPORTS: frozenset[str] = frozenset(
    {
        "math",
        "cmath",
        "decimal",
        "fractions",
        "statistics",
        "random",
        "string",
        "re",
        "json",
        "csv",
        "datetime",
        "time",
        "calendar",
        "collections",
        "itertools",
        "functools",
        "operator",
        "copy",
        "pprint",
        "textwrap",
        "unicodedata",
        "enum",
        "dataclasses",
        "typing",
        "types",
        "abc",
        "io",
        "base64",
        "hashlib",
        "hmac",
        "struct",
        "array",
        "bisect",
        "heapq",
        "numbers",
    }
)

# Built-in function names that are blocked.
_BLOCKED_BUILTINS: frozenset[str] = frozenset(
    {
        "open",
        "exec",
        "eval",
        "compile",
        "__import__",
        "breakpoint",
        "exit",
        "quit",
    }
)

# Attribute access patterns that are blocked.
_BLOCKED_ATTRIBUTES: dict[str, frozenset[str]] = {
    "os": frozenset(
        {
            "system",
            "popen",
            "exec",
            "execl",
            "execle",
            "execlp",
            "execlpe",
            "execv",
            "execve",
            "execvp",
            "execvpe",
            "spawn",
            "spawnl",
            "spawnle",
            "spawnlp",
            "spawnlpe",
            "spawnv",
            "spawnve",
            "spawnvp",
            "spawnvpe",
            "kill",
            "killpg",
            "environ",
            "getenv",
            "putenv",
            "unsetenv",
        }
    ),
}


class _ASTChecker(ast.NodeVisitor):
    """AST visitor that collects constructs the advisory check rejects."""

    def __init__(self) -> None:
        self.errors: list[str] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            module = alias.name.split(".")[0]
            if module not in ALLOWED_IMPORTS:
                self.errors.append(f"Import not allowed: {module!r} (line {node.lineno})")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            module = node.module.split(".")[0]
            if module not in ALLOWED_IMPORTS:
                self.errors.append(f"Import not allowed: {module!r} (line {node.lineno})")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in _BLOCKED_BUILTINS:
            self.errors.append(f"Blocked built-in call: {node.func.id}() (line {node.lineno})")
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            obj = node.func.value.id
            attr = node.func.attr
            blocked = _BLOCKED_ATTRIBUTES.get(obj, frozenset())
            if attr in blocked:
                self.errors.append(f"Blocked call: {obj}.{attr}() (line {node.lineno})")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.value, ast.Name):
            obj = node.value.id
            attr = node.attr
            blocked = _BLOCKED_ATTRIBUTES.get(obj, frozenset())
            if attr in blocked:
                self.errors.append(f"Blocked attribute access: {obj}.{attr} (line {node.lineno})")
        self.generic_visit(node)


class PythonValidator(Validator):
    """AST-based Python code validator.

    Advisory only: flags disallowed imports, blocked built-in calls, and
    blocked attribute access by name. It catches accidents and gives the
    model a clear error; it is bypassable (for example via ``io.open`` or
    ``__builtins__``) and is not a sandbox.
    """

    @property
    def lang(self) -> str:
        return "python"

    @property
    def interpreter(self) -> list[str]:
        return [sys.executable, "-c"]

    def validate(self, code: str) -> None:
        """Validate Python code via AST analysis.

        Raises:
            ValueError: If the code uses constructs the check rejects.
            SyntaxError: If the code cannot be parsed.
        """
        tree = ast.parse(code)
        checker = _ASTChecker()
        checker.visit(tree)
        if checker.errors:
            raise ValueError(
                "Dangerous code blocked:\n" + "\n".join(f"  - {e}" for e in checker.errors)
            )
