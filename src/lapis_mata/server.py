import logging
import os
import sys
from typing import Literal

from mcp.server.mcpserver import MCPServer

from lapis_mata import __version__
from lapis_mata.core import (
    DEFAULT_PULL_REVIEWER_MODEL_LABEL,
    DEFAULT_REVIEW_FETCH_DIFF_CHARS,
    DEFAULT_TIMELINE_PER_PAGE,
    ReviewFindingInput,
    ReviewVerdict,
    format_error,
    redact_secrets,
)
from lapis_mata.core import fetch_pending_review as fetch_pending_review_core
from lapis_mata.core import fetch_pr_review_feedback as fetch_pr_review_feedback_core
from lapis_mata.core import fetch_pr_timeline_entry as fetch_pr_timeline_entry_core
from lapis_mata.core import inspect_workspace as inspect_workspace_core
from lapis_mata.core import list_pr_timeline as list_pr_timeline_core
from lapis_mata.core import post_dev_response as post_dev_response_core
from lapis_mata.core import post_review_result as post_review_result_core
from lapis_mata.core import submit_for_review as submit_for_review_core
from lapis_mata.core import validate_decision_table as validate_decision_table_core
from lapis_mata.core.decision_table_schema import (
    DEFAULT_MAX_CASES_PER_RULE,
    DEFAULT_MAX_TOTAL_CASES,
    DEFAULT_SOLVER_TIMEOUT_MS,
)

logger = logging.getLogger("lapis_mata.server")

ROLE_ENV_VAR: str = "LAPIS_MATA_ROLE"
ServerRole = Literal["all", "dev", "reviewer"]
_ALLOWED_ROLES: dict[str, ServerRole] = {
    "all": "all",
    "dev": "dev",
    "reviewer": "reviewer",
}


def resolve_server_role(raw: str | None = None) -> ServerRole:
    """Resolve and strictly validate the MCP server tool-exposure role."""
    value = os.environ.get(ROLE_ENV_VAR, "") if raw is None else raw
    cleaned = value.strip().lower()
    if not cleaned:
        return "all"
    resolved = _ALLOWED_ROLES.get(cleaned)
    if resolved is None:
        raise ValueError(
            f"Invalid {ROLE_ENV_VAR} value {value!r}; expected one of 'all', 'dev', 'reviewer'."
        )
    return resolved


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


def ping() -> str:
    """Return a healthcheck pong with the current server version."""
    return f"pong (lapis-mata {__version__})"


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


def fetch_pr_review_feedback(
    cwd: str = "",
    repo: str = "",
    pr_number: int = 0,
    include_all_rounds: bool = False,
    include_human_comments: bool = True,
) -> str:
    """Fetch independent LapisMata PR review feedback and trusted maintainer comments."""
    try:
        return fetch_pr_review_feedback_core(
            cwd=cwd,
            repo=repo,
            pr_number=pr_number,
            include_all_rounds=include_all_rounds,
            include_human_comments=include_human_comments,
        )
    except Exception as exc:
        logger.error(
            "Unexpected error in fetch_pr_review_feedback: %s",
            redact_secrets(str(exc)),
        )
        return format_error(
            "Unexpected failure while fetching PR review feedback.",
            "Inspect server stderr logs and GitHub App permissions, then retry.",
            detail=str(exc),
        )


def post_dev_response(
    summary: str,
    cwd: str = "",
    repo: str = "",
    pr_number: int = 0,
    head_sha: str = "",
    in_reply_to_round: int = 0,
    addressed_items: tuple[str, ...] = (),
    notes: str = "",
) -> str:
    """Append a structured Japanese dev-response audit comment to an open non-fork PR."""
    try:
        return post_dev_response_core(
            summary=summary,
            cwd=cwd,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            in_reply_to_round=in_reply_to_round,
            addressed_items=addressed_items,
            notes=notes,
        )
    except Exception as exc:
        logger.error(
            "Unexpected error in post_dev_response: %s",
            redact_secrets(str(exc)),
        )
        return format_error(
            "Unexpected failure while posting dev response comment.",
            "Inspect server stderr logs and GitHub App permissions, then retry.",
            detail=str(exc),
        )


def fetch_pending_review(
    repo: str = "",
    pr_number: int = 0,
    max_diff_chars: int = DEFAULT_REVIEW_FETCH_DIFF_CHARS,
    head_sha: str = "",
    file_paths: tuple[str, ...] = (),
    diff_offset: int = 0,
) -> str:
    """Fetch the next unreviewed PR payload or head_sha-pinned file diff slice."""
    try:
        return fetch_pending_review_core(
            repo=repo,
            pr_number=pr_number,
            max_diff_chars=max_diff_chars,
            head_sha=head_sha,
            file_paths=file_paths,
            diff_offset=diff_offset,
        )
    except Exception as exc:
        logger.error(
            "Unexpected error in fetch_pending_review: %s",
            redact_secrets(str(exc)),
        )
        return format_error(
            "Unexpected failure while fetching pending PR review.",
            "Inspect server stderr logs and GitHub App permissions, then retry.",
            detail=str(exc),
        )


def post_review_result(
    repo: str,
    pr_number: int,
    head_sha: str,
    verdict: ReviewVerdict,
    summary: str,
    strengths: tuple[str, ...] = (),
    findings: tuple[ReviewFindingInput, ...] = (),
    model_label: str = DEFAULT_PULL_REVIEWER_MODEL_LABEL,
    diff_truncated: bool = False,
) -> str:
    """Validate structured review arguments and append round-numbered PR comment."""
    try:
        return post_review_result_core(
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            verdict=verdict,
            summary=summary,
            strengths=strengths,
            findings=findings,
            model_label=model_label,
            diff_truncated=diff_truncated,
        )
    except Exception as exc:
        logger.error(
            "Unexpected error in post_review_result: %s",
            redact_secrets(str(exc)),
        )
        return format_error(
            "Unexpected failure while posting PR review result.",
            "Inspect server stderr logs and PR state, then retry.",
            detail=str(exc),
        )


def list_pr_timeline(
    cwd: str = "",
    repo: str = "",
    pr_number: int = 0,
    page: int = 1,
    per_page: int = DEFAULT_TIMELINE_PER_PAGE,
    newest_first: bool = True,
) -> str:
    """List paged PR audit timeline entries with 1-line previews and role-post counts."""
    try:
        return list_pr_timeline_core(
            cwd=cwd,
            repo=repo,
            pr_number=pr_number,
            page=page,
            per_page=per_page,
            newest_first=newest_first,
            allow_cwd=True,
        )
    except Exception as exc:
        logger.error("Unexpected error in list_pr_timeline: %s", redact_secrets(str(exc)))
        return format_error(
            "Unexpected failure while listing PR timeline.",
            "Inspect server stderr logs and GitHub App permissions, then retry.",
            detail=str(exc),
        )


def fetch_pr_timeline_entry(
    cwd: str = "",
    repo: str = "",
    pr_number: int = 0,
    index: int = -1,
) -> str:
    """Fetch a single PR audit timeline entry body by index (0=PR body, 1..N or -1..-N)."""
    try:
        return fetch_pr_timeline_entry_core(
            cwd=cwd,
            repo=repo,
            pr_number=pr_number,
            index=index,
            allow_cwd=True,
        )
    except Exception as exc:
        logger.error(
            "Unexpected error in fetch_pr_timeline_entry: %s",
            redact_secrets(str(exc)),
        )
        return format_error(
            "Unexpected failure while fetching PR timeline entry.",
            "Inspect server stderr logs and GitHub App permissions, then retry.",
            detail=str(exc),
        )


def list_pr_timeline_reviewer(
    repo: str,
    pr_number: int,
    page: int = 1,
    per_page: int = DEFAULT_TIMELINE_PER_PAGE,
    newest_first: bool = True,
) -> str:
    """List paged PR audit timeline entries via GitHub API only (reviewer role)."""
    try:
        return list_pr_timeline_core(
            cwd="",
            repo=repo,
            pr_number=pr_number,
            page=page,
            per_page=per_page,
            newest_first=newest_first,
            allow_cwd=False,
        )
    except Exception as exc:
        logger.error("Unexpected error in list_pr_timeline: %s", redact_secrets(str(exc)))
        return format_error(
            "Unexpected failure while listing PR timeline.",
            "Inspect server stderr logs and GitHub App permissions, then retry.",
            detail=str(exc),
        )


def fetch_pr_timeline_entry_reviewer(
    repo: str,
    pr_number: int,
    index: int = -1,
) -> str:
    """Fetch a single PR audit timeline entry body via GitHub API only (reviewer role)."""
    try:
        return fetch_pr_timeline_entry_core(
            cwd="",
            repo=repo,
            pr_number=pr_number,
            index=index,
            allow_cwd=False,
        )
    except Exception as exc:
        logger.error(
            "Unexpected error in fetch_pr_timeline_entry: %s",
            redact_secrets(str(exc)),
        )
        return format_error(
            "Unexpected failure while fetching PR timeline entry.",
            "Inspect server stderr logs and GitHub App permissions, then retry.",
            detail=str(exc),
        )


def create_server(role: ServerRole | None = None) -> MCPServer:
    """Create an MCPServer instance registering only the tools allowed for `role`."""
    effective_role = resolve_server_role() if role is None else resolve_server_role(role)
    server = MCPServer("lapis-mata", version=__version__)
    server.add_tool(ping)
    if effective_role in {"all", "dev"}:
        server.add_tool(inspect_workspace)
        server.add_tool(submit_for_review)
        server.add_tool(validate_decision_table)
        server.add_tool(fetch_pr_review_feedback)
        server.add_tool(post_dev_response)
        server.add_tool(list_pr_timeline)
        server.add_tool(fetch_pr_timeline_entry)
    if effective_role in {"all", "reviewer"}:
        server.add_tool(fetch_pending_review)
        server.add_tool(post_review_result)
    if effective_role == "reviewer":
        server.add_tool(list_pr_timeline_reviewer, name="list_pr_timeline")
        server.add_tool(fetch_pr_timeline_entry_reviewer, name="fetch_pr_timeline_entry")
    return server


mcp = create_server(role="all")


def main() -> None:
    """Start the LapisMata MCP server over stdio."""
    ensure_stderr_logging()
    try:
        role = resolve_server_role()
    except ValueError as exc:
        logger.error("%s", redact_secrets(str(exc)))
        raise SystemExit(2) from None
    logger.info("Starting lapis-mata MCP server v%s (role=%s)", __version__, role)
    server = create_server(role=role)
    server.run()


if __name__ == "__main__":
    main()
