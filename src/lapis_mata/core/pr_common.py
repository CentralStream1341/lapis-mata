from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from lapis_mata.core.github_api import GitHubAPIClient, PullRequestDetail
from lapis_mata.core.github_auth import (
    GitHubAppConfig,
    load_github_app_config,
    load_github_app_config_for_review,
)
from lapis_mata.core.redaction import format_error, redact_secrets
from lapis_mata.core.review_policy import sanitize_untrusted_text
from lapis_mata.core.submit import (
    CHECK_ACTIVE_ENV_VAR,
    PROTECTED_BRANCHES,
    _is_valid_branch_name,
    _run_git,
    parse_github_origin_url,
)

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_FORBIDDEN_HEADER_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]")


@dataclass(frozen=True)
class _WorkspaceTarget:
    repo_root: Path | None
    repo_slug: str
    head_branch: str | None


def _validate_repo_slug(repo: str, *, allow_empty: bool) -> str:
    cleaned = repo.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise ValueError("`repo` must be a non-empty 'owner/repo' slug.")
    if not _REPO_SLUG_RE.match(cleaned):
        raise ValueError(f"`repo` must be an 'owner/repo' slug (got {repo!r}).")
    return cleaned


def _validate_pr_number(pr_number: int, *, allow_zero: bool) -> int:
    if isinstance(pr_number, bool) or not isinstance(pr_number, int):
        raise ValueError("`pr_number` must be an integer.")
    if allow_zero:
        if pr_number < 0:
            raise ValueError("`pr_number` must be >= 0.")
    elif pr_number < 1:
        raise ValueError("`pr_number` must be >= 1.")
    return pr_number


def _sanitize_header_value(value: str, *, fallback: str = "") -> str:
    cleaned = _FORBIDDEN_HEADER_CTRL_RE.sub("", sanitize_untrusted_text(value)).strip()
    return cleaned or fallback


def _slice_prefix_to_limits(text: str, *, max_chars: int, max_bytes: int | None) -> str:
    if max_chars <= 0 or (max_bytes is not None and max_bytes <= 0) or not text:
        return ""
    candidate = text[:max_chars] if len(text) > max_chars else text
    if max_bytes is None:
        return candidate
    encoded = candidate.encode("utf-8")
    if len(encoded) <= max_bytes:
        return candidate
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _trim_partial_boundary_tag(prefix: str, *, all_tag_markers: tuple[str, ...]) -> str:
    last_nl = prefix.rfind("\n")
    tail_line = prefix[last_nl + 1 :]
    if tail_line.startswith("<") and any(
        marker.startswith(tail_line) for marker in all_tag_markers
    ):
        return prefix[: max(0, last_nl)]
    return prefix


def _sanitize_section_text(text: str, *, nonce: str, secret_values: Sequence[str]) -> str:
    cleaned = sanitize_untrusted_text(text)
    neutralized = re.sub(re.escape(nonce), "[nonce-redacted]", cleaned, flags=re.IGNORECASE)
    return redact_secrets(neutralized, secret_values)


def _bound_tagged_section(
    section_text: str,
    *,
    tag_name: str,
    nonce: str,
    max_chars: int,
    max_bytes: int,
) -> tuple[str, bool]:
    if not section_text:
        return "", False
    if max_chars <= 0 or max_bytes <= 0:
        return "", True
    if len(section_text) <= max_chars and len(section_text.encode()) <= max_bytes:
        return section_text, False

    open_tag = f'<{tag_name} nonce="{nonce}">'
    close_tag = f'</{tag_name} nonce="{nonce}">'
    trunc_marker = "\n... [truncated]"
    reserve_chars = len(trunc_marker) + 1 + len(close_tag)
    reserve_bytes = len(trunc_marker.encode()) + 1 + len(close_tag.encode())

    if (
        section_text.startswith(f"{open_tag}\n")
        and max_chars >= len(open_tag) + 1 + reserve_chars
        and max_bytes >= len(open_tag.encode()) + 1 + reserve_bytes
    ):
        prefix = _slice_prefix_to_limits(
            section_text,
            max_chars=max_chars - reserve_chars,
            max_bytes=max_bytes - reserve_bytes,
        )
        prefix = _trim_partial_boundary_tag(prefix, all_tag_markers=(open_tag, close_tag))
        if prefix.startswith(f"{open_tag}\n"):
            return f"{prefix}{trunc_marker}\n{close_tag}", True

    # Never emit raw sliced untrusted text or unclosed/partial nonce boundary tags.
    fallback = "... [truncated]"
    if len(fallback) <= max_chars and len(fallback.encode()) <= max_bytes:
        return fallback, True
    return "", True


def _check_not_in_verification_check(tool_name: str, *, caller_hint: str) -> str | None:
    if os.environ.get(CHECK_ACTIVE_ENV_VAR) == "1":
        return format_error(
            f"Refusing to run `{tool_name}` inside an active verification check "
            f"(`{CHECK_ACTIVE_ENV_VAR}=1`).",
            caller_hint,
        )
    return None


def _resolve_workspace_target(
    *,
    cwd: str,
    cleaned_repo: str,
    validated_pr_number: int,
) -> tuple[_WorkspaceTarget | None, str | None]:
    stripped_cwd = cwd.strip()
    if not stripped_cwd:
        if not cleaned_repo or validated_pr_number < 1:
            return None, format_error(
                "Both `repo` and `pr_number` are required when `cwd` is omitted.",
                "Pass `cwd` for the local Git workspace or specify both `repo` and `pr_number`.",
            )
        return _WorkspaceTarget(repo_root=None, repo_slug=cleaned_repo, head_branch=None), None

    try:
        candidate = Path(stripped_cwd).expanduser()
        if not candidate.exists():
            return None, format_error(
                f"Directory does not exist: {candidate}",
                "Pass a valid Git repository directory path for `cwd`.",
            )
        if not candidate.is_dir():
            return None, format_error(
                f"Path is not a directory: {candidate}",
                "Pass a directory path rather than a file path for `cwd`.",
            )
        resolved_cwd = candidate.resolve()
    except (ValueError, OSError) as exc:
        return None, format_error(
            f"Invalid or inaccessible `cwd` path: {cwd}",
            "Verify the directory path and permissions, then retry.",
            detail=str(exc),
        )

    ok_top, top_out, top_err = _run_git(
        ["rev-parse", "--show-toplevel"],
        resolved_cwd,
        readonly=True,
    )
    if not ok_top or not top_out.strip():
        return None, format_error(
            f"Target directory is not a Git repository: {resolved_cwd}",
            "Pass a valid Git workspace path or omit `cwd` with `repo` + `pr_number`.",
            detail=top_err,
        )
    repo_root = Path(top_out.strip()).resolve()

    ok_origin, origin_out, _ = _run_git(
        ["remote", "get-url", "origin"],
        repo_root,
        readonly=True,
    )
    parsed_origin = parse_github_origin_url(origin_out) if ok_origin else None
    origin_slug = f"{parsed_origin[0]}/{parsed_origin[1]}" if parsed_origin is not None else None

    resolved_repo = cleaned_repo or (origin_slug or "")
    if not resolved_repo:
        return None, format_error(
            "Unable to resolve GitHub `owner/repo` from `origin` remote.",
            "Configure a GitHub `origin` remote or pass `repo='owner/repo'` explicitly.",
        )

    head_branch: str | None = None
    if validated_pr_number == 0:
        if cleaned_repo and (origin_slug is None or cleaned_repo.lower() != origin_slug.lower()):
            return None, format_error(
                "`repo` does not match the workspace `origin` remote; cannot infer branch PR.",
                "Pass `pr_number` explicitly when querying a different repository.",
            )
        ok_sym, sym_out, sym_err = _run_git(
            ["symbolic-ref", "--short", "HEAD"],
            repo_root,
            readonly=True,
        )
        branch_name = sym_out.strip() if ok_sym else ""
        if not branch_name:
            return None, format_error(
                "Workspace is on a detached or unborn HEAD; cannot infer an open PR.",
                "Check out a feature branch or pass `pr_number` explicitly.",
                detail=sym_err,
            )
        if not _is_valid_branch_name(branch_name) or branch_name in PROTECTED_BRANCHES:
            return None, format_error(
                f"Cannot infer target PR for protected or invalid branch `{branch_name}`.",
                "Switch to a feature branch or pass `pr_number` explicitly.",
            )
        head_branch = branch_name

    return (
        _WorkspaceTarget(
            repo_root=repo_root,
            repo_slug=resolved_repo,
            head_branch=head_branch,
        ),
        None,
    )


def _load_app_config_for_target(
    target: _WorkspaceTarget,
    *,
    credentials_dir: Path | None,
) -> GitHubAppConfig:
    if target.repo_root is not None:
        return load_github_app_config(
            target.repo_root,
            target.repo_slug,
            credentials_dir=credentials_dir,
        )
    return load_github_app_config_for_review(
        expected_repo_full_name=target.repo_slug,
        credentials_dir=credentials_dir,
    )


def _fetch_target_pull_request(
    client: GitHubAPIClient,
    *,
    token: str,
    target: _WorkspaceTarget,
    pr_number: int,
    minted_tokens: Sequence[str],
) -> tuple[PullRequestDetail | None, str | None]:
    owner, repo_name = target.repo_slug.split("/", 1)
    if pr_number > 0:
        return (
            client.get_pull_request(
                token=token,
                owner=owner,
                repo=repo_name,
                pull_number=pr_number,
            ),
            None,
        )

    if target.head_branch is None:
        return None, format_error(
            "Unable to resolve target PR without `pr_number` or feature branch name.",
            "Pass `pr_number` explicitly or run from a Git feature branch.",
            secrets=minted_tokens,
        )

    matches = client.find_open_pull_requests_by_head(
        token=token,
        owner=owner,
        repo=repo_name,
        head_branch=target.head_branch,
    )
    if not matches:
        return None, format_error(
            f"No open PR found in `{target.repo_slug}` for branch `{target.head_branch}`.",
            "Submit a PR via submit_for_review or pass `pr_number` explicitly.",
            secrets=minted_tokens,
        )
    if len(matches) > 1:
        pr_nums = ", ".join(f"#{item.number}" for item in matches)
        return None, format_error(
            f"Multiple open PRs found for branch `{target.head_branch}`: {pr_nums}.",
            "Pass `pr_number` explicitly to select a single PR.",
            secrets=minted_tokens,
        )
    return matches[0], None
