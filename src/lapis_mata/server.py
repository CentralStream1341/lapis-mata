import logging
import sys
from typing import Literal

from mcp.server.mcpserver import MCPServer

from lapis_mata import __version__
from lapis_mata.core import format_error, redact_secrets
from lapis_mata.core import inspect_workspace as inspect_workspace_core
from lapis_mata.core import submit_for_review as submit_for_review_core
from lapis_mata.core import validate_decision_table as validate_decision_table_core
from lapis_mata.core.decision_table_schema import (
    DEFAULT_MAX_CASES_PER_RULE,
    DEFAULT_MAX_TOTAL_CASES,
    DEFAULT_SOLVER_TIMEOUT_MS,
)

logger = logging.getLogger("lapis_mata.server")

mcp = MCPServer("lapis-mata", version=__version__)


def _is_stderr_handler(handler: logging.Handler) -> bool:
    console = getattr(handler, "console", None)
    if console is not None:
        return getattr(console, "stderr", False) is True
    if isinstance(handler, logging.StreamHandler):
        return handler.stream is sys.stderr
    return False


def ensure_stderr_logging() -> None:
    """Keep only stderr-bound root handlers so stdout remains pure for MCP stdio."""
    root_logger = logging.getLogger()
    for handler in list(root_logger.handlers):
        if not _is_stderr_handler(handler):
            root_logger.removeHandler(handler)
    if not root_logger.handlers:
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root_logger.addHandler(stderr_handler)
    if root_logger.level == logging.NOTSET or root_logger.level > logging.INFO:
        root_logger.setLevel(logging.INFO)


@mcp.tool()
def ping() -> str:
    """Return a healthcheck pong with the current server version."""
    return f"pong (lapis-mata {__version__})"


@mcp.tool()
def inspect_workspace(cwd: str) -> str:
    """Inspect a target Git workspace in read-only mode (branch, status, check interfaces)."""
    try:
        return inspect_workspace_core(cwd)
    except Exception as exc:
        logger.error("Unexpected error in inspect_workspace: %s", redact_secrets(str(exc)))
        return format_error(
            "Unexpected failure while inspecting workspace.",
            "Inspect server stderr logs and verify the target path.",
            detail=str(exc),
        )


@mcp.tool()
def submit_for_review(
    cwd: str,
    paths: list[str],
    commit_message: str,
    pr_title: str,
    pr_body: str = "",
    base_branch: str = "develop",
    check_interface: Literal["auto", "poe", "make"] = "auto",
    draft: bool = False,
) -> str:
    """Run repository checks and, on exit 0, commit, push, and create/update a GitHub PR."""
    try:
        return submit_for_review_core(
            cwd=cwd,
            paths=paths,
            commit_message=commit_message,
            pr_title=pr_title,
            pr_body=pr_body,
            base_branch=base_branch,
            check_interface=check_interface,
            draft=draft,
        )
    except Exception as exc:
        logger.error("Unexpected error in submit_for_review: %s", redact_secrets(str(exc)))
        return format_error(
            "Unexpected failure while submitting changes for review.",
            "Inspect server stderr logs and workspace state, then retry.",
            detail=str(exc),
        )


@mcp.tool()
def validate_decision_table(
    table_json: str = "",
    table_path: str = "",
    cwd: str = "",
    include_test_cases: bool = True,
    max_cases_per_rule: int = DEFAULT_MAX_CASES_PER_RULE,
    max_total_cases: int = DEFAULT_MAX_TOTAL_CASES,
    solver_timeout_ms: int = DEFAULT_SOLVER_TIMEOUT_MS,
) -> str:
    """Validate a declarative decision table JSON for gaps, overlaps, and contradictions."""
    # Keep string annotations strictly `str` (not `str | None`) so mcp v2's
    # FuncMetadata.pre_parse_json does not run stdlib json.loads before our strict parser.
    try:
        return validate_decision_table_core(
            table_json=table_json if table_json != "" else None,
            table_path=table_path if table_path != "" else None,
            cwd=cwd if cwd != "" else None,
            include_test_cases=include_test_cases,
            max_cases_per_rule=max_cases_per_rule,
            max_total_cases=max_total_cases,
            solver_timeout_ms=solver_timeout_ms,
        )
    except Exception as exc:
        logger.error(
            "Unexpected error in validate_decision_table: %s",
            redact_secrets(str(exc)),
        )
        return format_error(
            "Unexpected failure while validating decision table.",
            "Inspect server stderr logs and verify the decision table input.",
            detail=str(exc),
        )


def main() -> None:
    """Start the LapisMata MCP server over stdio."""
    ensure_stderr_logging()
    logger.info("Starting lapis-mata MCP server v%s", __version__)
    mcp.run()


if __name__ == "__main__":
    main()
