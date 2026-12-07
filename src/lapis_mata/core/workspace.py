import re
import subprocess
import tomllib
from pathlib import Path

GIT_TIMEOUT_SECONDS: float = 10.0
MAX_OUTPUT_CHARS: int = 8_000
TRUNCATION_MARKER: str = "\n... [truncated]"
_MAKEFILE_CHECK_TARGET_RE = re.compile(r"^check\s*:(?!=)")


def _truncate_output(text: str, max_chars: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    if max_chars <= len(TRUNCATION_MARKER):
        return text[: max(0, max_chars)]
    cutoff = max_chars - len(TRUNCATION_MARKER)
    return f"{text[:cutoff]}{TRUNCATION_MARKER}"


def format_error(
    message: str,
    next_step: str,
    *,
    detail: str | None = None,
    max_chars: int = MAX_OUTPUT_CHARS,
) -> str:
    """Format an actionable ERROR response while preserving the Next step line under max_chars."""
    prefix = "ERROR: "
    suffix = f"\nNext step: {next_step}"
    cleaned_detail = detail.strip() if detail else ""

    if cleaned_detail:
        detail_label = "\nDetail: "
        fixed_len = len(prefix) + len(detail_label) + len(suffix)
        remaining = max(0, max_chars - fixed_len)
        if len(message) + len(cleaned_detail) > remaining:
            msg_budget = min(len(message), max(0, remaining // 2))
            truncated_msg = _truncate_output(message, msg_budget)
            detail_budget = max(0, remaining - len(truncated_msg))
            truncated_detail = _truncate_output(cleaned_detail, detail_budget)
            return f"{prefix}{truncated_msg}{detail_label}{truncated_detail}{suffix}"
        return f"{prefix}{message}{detail_label}{cleaned_detail}{suffix}"

    fixed_len = len(prefix) + len(suffix)
    remaining = max(0, max_chars - fixed_len)
    truncated_msg = _truncate_output(message, remaining)
    return f"{prefix}{truncated_msg}{suffix}"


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


def _detect_check_interfaces(repo_dir: Path) -> list[str]:
    interfaces: list[str] = []

    pyproject_path = repo_dir / "pyproject.toml"
    if pyproject_path.is_file():
        try:
            data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        except OSError, UnicodeDecodeError:
            interfaces.append("pyproject.toml (unreadable or invalid UTF-8)")
        except tomllib.TOMLDecodeError:
            interfaces.append("pyproject.toml (unparseable TOML)")
        else:
            tool = data.get("tool")
            poe = tool.get("poe") if isinstance(tool, dict) else None
            tasks = poe.get("tasks") if isinstance(poe, dict) else None
            if isinstance(tasks, dict) and "check" in tasks:
                interfaces.append("pyproject.toml ([tool.poe.tasks].check)")
            else:
                interfaces.append("pyproject.toml (no poe check task)")

    makefile_path = repo_dir / "Makefile"
    if makefile_path.is_file():
        try:
            makefile_lines = makefile_path.read_text(encoding="utf-8").splitlines()
        except OSError, UnicodeDecodeError:
            interfaces.append("Makefile (unreadable or invalid UTF-8)")
        else:
            has_check = any(_MAKEFILE_CHECK_TARGET_RE.match(line) for line in makefile_lines)
            if has_check:
                interfaces.append("Makefile (check target)")
            else:
                interfaces.append("Makefile (no check target)")

    return interfaces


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

    return _truncate_output("\n".join(lines))
