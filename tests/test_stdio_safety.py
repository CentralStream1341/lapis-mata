import ast
from pathlib import Path

import pytest

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "lapis_mata"

SENSITIVE_MODULES = frozenset({"sys", "os", "subprocess", "asyncio", "builtins"})
FORBIDDEN_SYS_ATTRS = frozenset({"stdout", "__stdout__"})
FORBIDDEN_OS_FUNCS = frozenset(
    {
        "system",
        "popen",
        "write",
        "fdopen",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
    }
)
FORBIDDEN_SUBPROCESS_FUNCS = frozenset({"Popen", "call", "check_call", "check_output"})
FORBIDDEN_ASYNCIO_FUNCS = frozenset({"create_subprocess_exec", "create_subprocess_shell"})
FORBIDDEN_DYNAMIC_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
SAFE_STDOUT_CONSTANTS = frozenset({"PIPE", "DEVNULL"})


class _ImportCollector(ast.NodeVisitor):
    """Pass 1: Collect all module aliases and imported symbols across the entire AST."""

    def __init__(self) -> None:
        self.module_aliases: dict[str, str] = {}
        self.imported_symbols: dict[str, tuple[str, str]] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self.module_aliases[bound] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            self.imported_symbols[bound] = (module, alias.name)
        self.generic_visit(node)


class _StdioSafetyVisitor(ast.NodeVisitor):
    """Pass 2: Inspect the AST using the full module-wide import table."""

    def __init__(
        self,
        filename: str,
        module_aliases: dict[str, str],
        imported_symbols: dict[str, tuple[str, str]],
    ) -> None:
        self.filename = filename
        self.module_aliases = module_aliases
        self.imported_symbols = imported_symbols
        self.violations: list[str] = []
        self._direct_run_func_ids: set[int] = set()

    def _add(self, node: ast.AST, message: str) -> None:
        lineno = getattr(node, "lineno", 0)
        self.violations.append(f"{self.filename}:{lineno}: {message}")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*" and module in SENSITIVE_MODULES:
                self._add(node, f"Forbidden wildcard import from {module}")
                continue
            if module == "sys" and alias.name in FORBIDDEN_SYS_ATTRS:
                self._add(node, f"Forbidden import from sys: {alias.name}")
            if module == "builtins" and alias.name == "print":
                self._add(node, "Forbidden import of builtins.print")
            if module == "builtins" and alias.name in FORBIDDEN_DYNAMIC_BUILTINS:
                self._add(node, f"Forbidden import of dynamic builtin: builtins.{alias.name}")
            if module == "os" and alias.name in FORBIDDEN_OS_FUNCS:
                self._add(node, f"Forbidden import from os: {alias.name}")
            if module == "subprocess" and alias.name in FORBIDDEN_SUBPROCESS_FUNCS:
                self._add(node, f"Forbidden import from subprocess: {alias.name}")
            if module == "asyncio" and alias.name in FORBIDDEN_ASYNCIO_FUNCS:
                self._add(node, f"Forbidden import from asyncio: {alias.name}")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.value, ast.Name):
            mod = self.module_aliases.get(node.value.id)
            if mod == "sys" and node.attr in FORBIDDEN_SYS_ATTRS:
                self._add(node, f"Forbidden stdout reference: sys.{node.attr}")
            elif mod == "os" and node.attr in FORBIDDEN_OS_FUNCS:
                self._add(node, f"Forbidden os API: os.{node.attr}")
            elif mod == "subprocess" and node.attr in FORBIDDEN_SUBPROCESS_FUNCS:
                self._add(node, f"Forbidden subprocess API: subprocess.{node.attr}")
            elif mod == "subprocess" and node.attr == "run":
                if id(node) not in self._direct_run_func_ids:
                    self._add(
                        node,
                        "subprocess.run must be called directly, not aliased or passed as a value",
                    )
            elif mod == "asyncio" and node.attr in FORBIDDEN_ASYNCIO_FUNCS:
                self._add(node, f"Forbidden asyncio subprocess API: asyncio.{node.attr}")
            elif mod == "builtins" and node.attr == "print":
                self._add(node, "Forbidden call target: builtins.print")
            elif mod == "builtins" and node.attr in FORBIDDEN_DYNAMIC_BUILTINS:
                self._add(node, f"Forbidden dynamic builtin: builtins.{node.attr}")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if (
            self.imported_symbols.get(node.id) == ("subprocess", "run")
            and id(node) not in self._direct_run_func_ids
        ):
            self._add(
                node,
                "subprocess.run must be called directly, not aliased or passed as a value",
            )
        if isinstance(node.ctx, ast.Load) and node.id in FORBIDDEN_DYNAMIC_BUILTINS:
            self._add(node, f"Forbidden dynamic execution builtin: {node.id}")
        self.generic_visit(node)

    def _is_subprocess_run(self, func: ast.expr) -> bool:
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and self.module_aliases.get(func.value.id) == "subprocess"
            and func.attr == "run"
        ):
            return True
        if isinstance(func, ast.Name):
            return self.imported_symbols.get(func.id) == ("subprocess", "run")
        return False

    def _is_open_call(self, func: ast.expr) -> bool:
        if isinstance(func, ast.Name):
            if func.id == "open":
                return True
            sym = self.imported_symbols.get(func.id)
            return sym in {("io", "open"), ("builtins", "open")}
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            mod = self.module_aliases.get(func.value.id)
            return mod in {"io", "builtins"} and func.attr == "open"
        return False

    def _is_getattr_call(self, func: ast.expr) -> bool:
        if isinstance(func, ast.Name):
            if func.id == "getattr":
                return True
            return self.imported_symbols.get(func.id) == ("builtins", "getattr")
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            return self.module_aliases.get(func.value.id) == "builtins" and func.attr == "getattr"
        return False

    def _is_stdout_fd_literal(self, expr: ast.expr) -> bool:
        return (
            isinstance(expr, ast.Constant)
            and isinstance(expr.value, int)
            and not isinstance(expr.value, bool)
            and expr.value == 1
        )

    def _is_safe_stdout_redirect(self, expr: ast.expr) -> bool:
        if (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and self.module_aliases.get(expr.value.id) == "subprocess"
            and expr.attr in SAFE_STDOUT_CONSTANTS
        ):
            return True
        if isinstance(expr, ast.Name):
            sym = self.imported_symbols.get(expr.id)
            return sym is not None and sym[0] == "subprocess" and sym[1] in SAFE_STDOUT_CONSTANTS
        return False

    def _check_subprocess_run(self, node: ast.Call) -> None:
        if any(arg.arg is None for arg in node.keywords):
            self._add(node, "subprocess.run must not use **kwargs unpacking")

        kw = {arg.arg: arg.value for arg in node.keywords if arg.arg is not None}

        if "shell" in kw:
            shell_val = kw["shell"]
            if not (isinstance(shell_val, ast.Constant) and shell_val.value is False):
                self._add(node, "subprocess.run must not enable shell=True (or dynamic shell)")

        if "cwd" not in kw or (isinstance(kw["cwd"], ast.Constant) and kw["cwd"].value is None):
            self._add(node, "subprocess.run must specify a non-None cwd keyword argument")

        if "timeout" not in kw or (
            isinstance(kw["timeout"], ast.Constant) and kw["timeout"].value is None
        ):
            self._add(node, "subprocess.run must specify a non-None timeout keyword argument")

        capture_ok = (
            "capture_output" in kw
            and isinstance(kw["capture_output"], ast.Constant)
            and kw["capture_output"].value is True
        )
        stdout_ok = "stdout" in kw and self._is_safe_stdout_redirect(kw["stdout"])
        if not (capture_ok or stdout_ok):
            self._add(
                node,
                "subprocess.run must pass capture_output=True or stdout=subprocess.PIPE/DEVNULL",
            )

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id == "print":
            self._add(node, "Forbidden print() call")

        if self._is_open_call(node.func):
            file_arg = node.args[0] if node.args else None
            for kwarg in node.keywords:
                if kwarg.arg == "file":
                    file_arg = kwarg.value
            if file_arg is not None and self._is_stdout_fd_literal(file_arg):
                self._add(node, "Forbidden open(1, ...) targeting stdout file descriptor")

        if self._is_getattr_call(node.func) and node.args:
            target = node.args[0]
            if isinstance(target, ast.Name) and self.module_aliases.get(target.id) in (
                SENSITIVE_MODULES
            ):
                mod = self.module_aliases[target.id]
                self._add(node, f"Forbidden dynamic getattr() on sensitive module: {mod}")

        if self._is_subprocess_run(node.func):
            self._direct_run_func_ids.add(id(node.func))
            self._check_subprocess_run(node)

        self.generic_visit(node)


def find_stdio_safety_violations(source: str, filename: str = "<snippet>") -> list[str]:
    tree = ast.parse(source, filename=filename)
    collector = _ImportCollector()
    collector.visit(tree)
    visitor = _StdioSafetyVisitor(
        filename=filename,
        module_aliases=collector.module_aliases,
        imported_symbols=collector.imported_symbols,
    )
    visitor.visit(tree)
    return visitor.violations


def test_source_package_has_no_stdio_safety_violations() -> None:
    py_files = sorted(SRC_ROOT.rglob("*.py"))
    assert py_files, f"No Python files found under {SRC_ROOT}"

    all_violations: list[str] = []
    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        all_violations.extend(find_stdio_safety_violations(source, str(py_file)))

    assert all_violations == []


def test_ast_guard_allows_compliant_subprocess_run() -> None:
    compliant_snippets = [
        (
            "import subprocess\n"
            "subprocess.run(['git', 'status'], cwd='.', timeout=5.0, capture_output=True)\n"
        ),
        (
            "import subprocess\n"
            "subprocess.run(['git', 'status'], cwd='.', timeout=5.0, stdout=subprocess.PIPE)\n"
        ),
        (
            "from subprocess import DEVNULL, run\n"
            "run(['git', 'status'], cwd='.', timeout=5.0, stdout=DEVNULL, shell=False)\n"
        ),
        (
            "def f() -> None:\n"
            "    subprocess.run(['git', 'status'], cwd='.', timeout=5.0, capture_output=True)\n"
            "import subprocess\n"
        ),
    ]
    for snippet in compliant_snippets:
        assert find_stdio_safety_violations(snippet) == []


@pytest.mark.parametrize(
    ("bad_snippet", "expected_rule"),
    [
        ("import sys\nsys.stdout.write('x')\n", "Forbidden stdout reference: sys.stdout"),
        ("import sys as s\ns.stdout.write('x')\n", "Forbidden stdout reference: sys.stdout"),
        ("import sys\nsys.__stdout__.write('x')\n", "Forbidden stdout reference: sys.__stdout__"),
        ("from sys import stdout\nstdout.write('x')\n", "Forbidden import from sys: stdout"),
        (
            "from sys import __stdout__ as out\nout.write('x')\n",
            "Forbidden import from sys: __stdout__",
        ),
        ("print('hello')\n", "Forbidden print() call"),
        ("import builtins\nbuiltins.print('hello')\n", "Forbidden call target: builtins.print"),
        ("from builtins import print as p\np('hello')\n", "Forbidden import of builtins.print"),
        ("open(1, 'w')\n", "Forbidden open(1, ...) targeting stdout file descriptor"),
        (
            "import io\nio.open(file=1, mode='w')\n",
            "Forbidden open(1, ...) targeting stdout file descriptor",
        ),
        (
            "import sys\ngetattr(sys, 'stdout')\n",
            "Forbidden dynamic getattr() on sensitive module: sys",
        ),
        (
            "import subprocess\nname = 'Popen'\ngetattr(subprocess, name)\n",
            "Forbidden dynamic getattr() on sensitive module: subprocess",
        ),
        ("import os\nos.write(1, b'hello')\n", "Forbidden os API: os.write"),
        ("import os\nos.fdopen(1, 'w')\n", "Forbidden os API: os.fdopen"),
        ("from os import write\nwrite(1, b'hello')\n", "Forbidden import from os: write"),
        ("import os\nos.system('echo hi')\n", "Forbidden os API: os.system"),
        ("import os\nos.popen('echo hi')\n", "Forbidden os API: os.popen"),
        (
            "import os\nos.spawnv(os.P_NOWAIT, '/bin/echo', ['echo'])\n",
            "Forbidden os API: os.spawnv",
        ),
        ("import os\nos.execvp('echo', ['echo'])\n", "Forbidden os API: os.execvp"),
        (
            "import subprocess\nsubprocess.Popen(['echo'])\n",
            "Forbidden subprocess API: subprocess.Popen",
        ),
        (
            "import subprocess\nsubprocess.call(['echo'])\n",
            "Forbidden subprocess API: subprocess.call",
        ),
        (
            "import subprocess\nsubprocess.check_call(['echo'])\n",
            "Forbidden subprocess API: subprocess.check_call",
        ),
        (
            "import subprocess\nsubprocess.check_output(['echo'])\n",
            "Forbidden subprocess API: subprocess.check_output",
        ),
        (
            "from subprocess import Popen\nPopen(['echo'])\n",
            "Forbidden import from subprocess: Popen",
        ),
        ("from subprocess import *\n", "Forbidden wildcard import from subprocess"),
        (
            "import subprocess\nrunner = subprocess.run\nrunner(['echo'])\n",
            "subprocess.run must be called directly, not aliased or passed as a value",
        ),
        (
            "from subprocess import run\nfn = run\nfn(['echo'])\n",
            "subprocess.run must be called directly, not aliased or passed as a value",
        ),
        (
            "import asyncio\nasync def f():\n    await asyncio.create_subprocess_exec('echo')\n",
            "Forbidden asyncio subprocess API: asyncio.create_subprocess_exec",
        ),
        (
            "import asyncio\nasync def f():\n    await asyncio.create_subprocess_shell('echo')\n",
            "Forbidden asyncio subprocess API: asyncio.create_subprocess_shell",
        ),
        (
            "from asyncio import create_subprocess_exec\n"
            "async def f():\n    await create_subprocess_exec('echo')\n",
            "Forbidden import from asyncio: create_subprocess_exec",
        ),
        (
            "import subprocess\n"
            "subprocess.run(['echo'], cwd='.', timeout=5, capture_output=False)\n",
            "subprocess.run must pass capture_output=True or stdout=subprocess.PIPE/DEVNULL",
        ),
        (
            "import subprocess\n"
            "flag = True\n"
            "subprocess.run(['echo'], cwd='.', timeout=5, capture_output=flag)\n",
            "subprocess.run must pass capture_output=True or stdout=subprocess.PIPE/DEVNULL",
        ),
        (
            "import subprocess\nsubprocess.run(['echo'], cwd='.', timeout=5, stdout=None)\n",
            "subprocess.run must pass capture_output=True or stdout=subprocess.PIPE/DEVNULL",
        ),
        (
            "import subprocess\nsubprocess.run(['echo'], cwd='.', timeout=5)\n",
            "subprocess.run must pass capture_output=True or stdout=subprocess.PIPE/DEVNULL",
        ),
        (
            "import subprocess\nsubprocess.run(['echo'], timeout=5, capture_output=True)\n",
            "subprocess.run must specify a non-None cwd keyword argument",
        ),
        (
            "import subprocess\n"
            "subprocess.run(['echo'], cwd=None, timeout=5, capture_output=True)\n",
            "subprocess.run must specify a non-None cwd keyword argument",
        ),
        (
            "import subprocess\nsubprocess.run(['echo'], cwd='.', capture_output=True)\n",
            "subprocess.run must specify a non-None timeout keyword argument",
        ),
        (
            "import subprocess\n"
            "subprocess.run(['echo'], cwd='.', timeout=None, capture_output=True)\n",
            "subprocess.run must specify a non-None timeout keyword argument",
        ),
        (
            "import subprocess\n"
            "subprocess.run('echo', shell=True, cwd='.', timeout=5, capture_output=True)\n",
            "subprocess.run must not enable shell=True (or dynamic shell)",
        ),
        (
            "import subprocess\n"
            "use_shell = False\n"
            "subprocess.run(['echo'], shell=use_shell, cwd='.', timeout=5, capture_output=True)\n",
            "subprocess.run must not enable shell=True (or dynamic shell)",
        ),
        (
            "import subprocess\n"
            "subprocess.run(\n"
            "    ['echo'], cwd='.', timeout=5, capture_output=True, **{'shell': True}\n"
            ")\n",
            "subprocess.run must not use **kwargs unpacking",
        ),
        (
            "def late_call():\n    subprocess.run(['echo'])\nimport subprocess\n",
            "subprocess.run must specify a non-None cwd keyword argument",
        ),
        ("eval('1 + 1')\n", "Forbidden dynamic execution builtin: eval"),
        ("exec('x = 1')\n", "Forbidden dynamic execution builtin: exec"),
        ("compile('1', '<x>', 'eval')\n", "Forbidden dynamic execution builtin: compile"),
        ("__import__('os')\n", "Forbidden dynamic execution builtin: __import__"),
        ("fn = eval\nfn('1 + 1')\n", "Forbidden dynamic execution builtin: eval"),
        ("import builtins\nbuiltins.eval('1')\n", "Forbidden dynamic builtin: builtins.eval"),
        ("import builtins\nbuiltins.exec('x=1')\n", "Forbidden dynamic builtin: builtins.exec"),
        (
            "from builtins import compile as c\nc('1', '<x>', 'eval')\n",
            "Forbidden import of dynamic builtin: builtins.compile",
        ),
        (
            "from builtins import __import__ as imp\nimp('os')\n",
            "Forbidden import of dynamic builtin: builtins.__import__",
        ),
        (
            "import builtins\ngetattr(builtins, 'eval')\n",
            "Forbidden dynamic getattr() on sensitive module: builtins",
        ),
        (
            "import builtins as b\nb.eval('1')\n",
            "Forbidden dynamic builtin: builtins.eval",
        ),
        (
            "from builtins import *\n",
            "Forbidden wildcard import from builtins",
        ),
        (
            "import builtins\nfrom builtins import getattr as g\ng(builtins, 'eval')\n",
            "Forbidden dynamic getattr() on sensitive module: builtins",
        ),
    ],
)
def test_ast_guard_detects_all_bypass_patterns(bad_snippet: str, expected_rule: str) -> None:
    violations = find_stdio_safety_violations(bad_snippet)
    assert violations, f"Expected AST guard violation for snippet:\n{bad_snippet}"
    assert any(expected_rule in v for v in violations), (
        f"Expected rule {expected_rule!r} in violations {violations!r}"
    )


def test_ast_guard_allows_re_compile_method_call() -> None:
    snippet = "import re\nPATTERN = re.compile(r'^[a-z]+$')\n"
    assert find_stdio_safety_violations(snippet) == []
