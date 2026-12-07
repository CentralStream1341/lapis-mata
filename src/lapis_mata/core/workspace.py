import re
import subprocess
import tomllib
from pathlib import Path
from typing import Literal

from lapis_mata.core.redaction import (
    MAX_OUTPUT_CHARS,
    TRUNCATION_MARKER,
    format_error,
    truncate_output,
)

GIT_TIMEOUT_SECONDS: float = 10.0
_MAKEFILE_CHECK_TARGET_RE = re.compile(r"^check\s*:(?!=)")
CheckInterfaceChoice = Literal["auto", "poe", "make"]


def _run_readonly_git(args: list[str], cwd: Path) -> tuple[bool, str]:
    try:
        completed = subprocess.run(
            ["git", "--no-optional-locks", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        return False, "git executable was not found in PATH."
    except subprocess.TimeoutExpired:
        return False, f"git {' '.join(args)} timed out after {GIT_TIMEOUT_SECONDS:.0f}s."
    except OSError as exc:
        return False, f"Failed to execute git: {exc}"

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        return False, detail or f"git exited with code {completed.returncode}"
    return True, completed.stdout


def _detect_branch(repo_dir: Path) -> str:
    ok_sym, sym_out = _run_readonly_git(["symbolic-ref", "--short", "HEAD"], repo_dir)
    if ok_sym and sym_out.strip():
        return sym_out.strip()

    ok_rev, rev_out = _run_readonly_git(["rev-parse", "--short", "HEAD"], repo_dir)
    if ok_rev and rev_out.strip():
        return f"HEAD (detached at {rev_out.strip()})"

    return "HEAD (unborn)"


def _has_poe_check_task(repo_dir: Path) -> tuple[bool, str | None]:
    pyproject_path = repo_dir / "pyproject.toml"
    if not pyproject_path.is_file():
        return False, None
    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except OSError, UnicodeDecodeError:
        return False, "pyproject.toml (unreadable or invalid UTF-8)"
    except tomllib.TOMLDecodeError:
        return False, "pyproject.toml (unparseable TOML)"

    tool = data.get("tool")
    poe = tool.get("poe") if isinstance(tool, dict) else None
    tasks = poe.get("tasks") if isinstance(poe, dict) else None
    if isinstance(tasks, dict) and "check" in tasks:
        return True, "pyproject.toml ([tool.poe.tasks].check)"
    return False, "pyproject.toml (no poe check task)"


def _has_makefile_check_target(repo_dir: Path) -> tuple[bool, str | None]:
    makefile_path = repo_dir / "Makefile"
    if not makefile_path.is_file():
        return False, None
    try:
        makefile_lines = makefile_path.read_text(encoding="utf-8").splitlines()
    except OSError, UnicodeDecodeError:
        return False, "Makefile (unreadable or invalid UTF-8)"

    if any(_MAKEFILE_CHECK_TARGET_RE.match(line) for line in makefile_lines):
        return True, "Makefile (check target)"
    return False, "Makefile (no check target)"


def _detect_check_interfaces(repo_dir: Path) -> list[str]:
    interfaces: list[str] = []
    _, poe_desc = _has_poe_check_task(repo_dir)
    if poe_desc is not None:
        interfaces.append(poe_desc)
    _, make_desc = _has_makefile_check_target(repo_dir)
    if make_desc is not None:
        interfaces.append(make_desc)
    return interfaces


def resolve_check_command(
    repo_dir: Path,
    check_interface: CheckInterfaceChoice = "auto",
) -> tuple[str, list[str]] | None:
    """Resolve the fixed verification command argv for ``repo_dir`` (no arbitrary commands)."""
    has_poe, _ = _has_poe_check_task(repo_dir)
    has_make, _ = _has_makefile_check_target(repo_dir)

    if check_interface == "poe":
        return ("poe", ["uv", "run", "poe", "check"]) if has_poe else None
    if check_interface == "make":
        return ("make", ["make", "check"]) if has_make else None

    if has_poe:
        return ("poe", ["uv", "run", "poe", "check"])
    if has_make:
        return ("make", ["make", "check"])
    return None


def inspect_workspace(cwd: str) -> str:
    """Inspect a target Git workspace in read-only mode without modifying files.

    Check interfaces (pyproject.toml / Makefile) are inspected strictly under ``cwd``
    so the result matches what can be executed directly from that directory.
    """
    if not cwd.strip():
        return format_error(
            "cwd must be a non-empty directory path.",
            "Pass an existing Git repository directory path.",
        )

    try:
        target = Path(cwd).expanduser()
        exists = target.exists()
        is_dir = target.is_dir() if exists else False
        resolved = target.resolve() if is_dir else None
    except (ValueError, OSError) as exc:
        return format_error(
            f"Invalid or inaccessible path: {cwd}",
            "Verify the path syntax and filesystem permissions, then retry.",
            detail=str(exc),
        )

    if not exists:
        return format_error(
            f"Directory does not exist: {target}",
            "Verify the path and pass an existing directory.",
        )
    if not is_dir or resolved is None:
        return format_error(
            f"Path is not a directory: {target}",
            "Pass a directory path instead of a file path.",
        )

    ok_tree, tree_out = _run_readonly_git(["rev-parse", "--is-inside-work-tree"], resolved)
    if not ok_tree or tree_out.strip() != "true":
        return format_error(
            f"Target directory is not a Git working tree: {resolved}",
            "Initialize a Git repository or pass a valid Git workspace path.",
            detail=tree_out.strip() or "not inside a git work tree",
        )

    branch = _detect_branch(resolved)
    ok_status, status_out = _run_readonly_git(["status", "--porcelain"], resolved)
    if not ok_status:
        return format_error(
            f"Failed to read Git status for {resolved}",
            "Check Git repository health and permissions, then retry.",
            detail=status_out.strip(),
        )

    changed_lines = [line for line in status_out.splitlines() if line.strip()]
    interfaces = _detect_check_interfaces(resolved)
    interfaces_label = ", ".join(interfaces) if interfaces else "none detected"

    lines = [
        f"Workspace: {resolved}",
        f"Git branch: {branch}",
        (
            "Working tree: clean (0 changes)"
            if not changed_lines
            else f"Working tree: dirty ({len(changed_lines)} changed paths)"
        ),
        f"Check interfaces: {interfaces_label}",
    ]
    if changed_lines:
        lines.append("Changes:")
        lines.extend(f"  {line}" for line in changed_lines)

    return truncate_output("\n".join(lines), MAX_OUTPUT_CHARS)


__all__ = [
    "CheckInterfaceChoice",
    "GIT_TIMEOUT_SECONDS",
    "MAX_OUTPUT_CHARS",
    "TRUNCATION_MARKER",
    "format_error",
    "inspect_workspace",
    "resolve_check_command",
]
