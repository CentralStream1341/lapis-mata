from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from lapis_mata.core.github_api import GitHubAPIClient, GitHubAPIError
from lapis_mata.core.github_auth import GitHubAuthError, mint_installation_token
from lapis_mata.core.pr_common import (
    _check_not_in_verification_check,
    _fetch_target_pull_request,
    _load_app_config_for_target,
    _resolve_workspace_target,
    _validate_pr_number,
    _validate_repo_slug,
)
from lapis_mata.core.redaction import format_error, redact_secrets
from lapis_mata.core.review_policy import (
    _neutralize_marker_spoofing,
    extract_reviewed_sha,
    normalize_commit_sha,
    sanitize_untrusted_text,
)
from lapis_mata.core.review_policy import (
    extract_dev_response_sha as extract_dev_response_sha,
)

DEV_RESPONSE_WRITE_PERMISSIONS: dict[str, str] = {"pull_requests": "write"}
DEV_RESPONSE_MARKER_PREFIX: str = "<!-- lapis-mata-dev-response: sha="
DEV_RESPONSE_MARKER_SUFFIX: str = " -->"

MAX_DEV_RESPONSE_SUMMARY_CHARS: int = 2_000
MAX_DEV_RESPONSE_ITEMS: int = 30
MAX_DEV_RESPONSE_ITEM_CHARS: int = 1_000
MAX_DEV_RESPONSE_NOTES_CHARS: int = 4_000
MAX_DEV_RESPONSE_COMMENT_CHARS: int = 20_000

_SPOOFED_DEV_MARKER_RE = re.compile(r"<!--\s*lapis-mata-dev-response\b", re.IGNORECASE)


def format_dev_response_marker(head_sha: str) -> str:
    """Return the hidden HTML comment marker identifying a LapisMata dev response."""
    normalized = normalize_commit_sha(head_sha)
    return f"{DEV_RESPONSE_MARKER_PREFIX}{normalized}{DEV_RESPONSE_MARKER_SUFFIX}"


def _neutralize_dev_marker_spoofing(text: str) -> str:
    """Escape embedded LapisMata dev-response or review markers inside body content."""
    escaped_review = _neutralize_marker_spoofing(text)
    return _SPOOFED_DEV_MARKER_RE.sub(
        "[lapis-mata-dev-response-marker-escaped]",
        escaped_review,
    )


def _validate_response_fields(
    *,
    summary: str,
    in_reply_to_round: int,
    addressed_items: Sequence[str],
    notes: str,
) -> tuple[str, tuple[str, ...], str]:
    if isinstance(in_reply_to_round, bool) or not isinstance(in_reply_to_round, int):
        raise ValueError("`in_reply_to_round` must be an integer.")
    if in_reply_to_round < 0:
        raise ValueError("`in_reply_to_round` must be >= 0.")

    if not isinstance(summary, str):
        raise ValueError("`summary` must be a string.")
    clean_summary = sanitize_untrusted_text(summary).strip()
    if not clean_summary:
        raise ValueError("`summary` must be a non-empty string.")
    if len(clean_summary) > MAX_DEV_RESPONSE_SUMMARY_CHARS:
        raise ValueError(
            f"`summary` exceeds maximum length ({len(clean_summary)} > "
            f"{MAX_DEV_RESPONSE_SUMMARY_CHARS} chars)."
        )

    if isinstance(addressed_items, (str, bytes)) or not isinstance(addressed_items, Sequence):
        raise ValueError("`addressed_items` must be a sequence of strings.")
    if len(addressed_items) > MAX_DEV_RESPONSE_ITEMS:
        raise ValueError(
            f"`addressed_items` exceeds maximum count ({len(addressed_items)} > "
            f"{MAX_DEV_RESPONSE_ITEMS})."
        )
    cleaned_items: list[str] = []
    for idx, raw_item in enumerate(addressed_items):
        if not isinstance(raw_item, str):
            raise ValueError(f"`addressed_items[{idx}]` must be a string.")
        cleaned = sanitize_untrusted_text(raw_item).strip()
        if not cleaned:
            raise ValueError(f"`addressed_items[{idx}]` must not be empty.")
        if len(cleaned) > MAX_DEV_RESPONSE_ITEM_CHARS:
            raise ValueError(
                f"`addressed_items[{idx}]` exceeds maximum length ({len(cleaned)} > "
                f"{MAX_DEV_RESPONSE_ITEM_CHARS} chars)."
            )
        cleaned_items.append(cleaned)

    if not isinstance(notes, str):
        raise ValueError("`notes` must be a string.")
    clean_notes = sanitize_untrusted_text(notes).strip()
    if len(clean_notes) > MAX_DEV_RESPONSE_NOTES_CHARS:
        raise ValueError(
            f"`notes` exceeds maximum length ({len(clean_notes)} > "
            f"{MAX_DEV_RESPONSE_NOTES_CHARS} chars)."
        )

    return clean_summary, tuple(cleaned_items), clean_notes


def format_dev_response_comment(
    *,
    summary: str,
    head_sha: str,
    in_reply_to_round: int = 0,
    addressed_items: Sequence[str] = (),
    notes: str = "",
    secrets: Iterable[str] = (),
    max_chars: int = MAX_DEV_RESPONSE_COMMENT_CHARS,
) -> str:
    """Format a structured Japanese dev-response PR comment with dedicated hidden marker."""
    normalized_sha = normalize_commit_sha(head_sha)
    marker = format_dev_response_marker(normalized_sha)
    min_chars = len(marker) + 1
    if (
        isinstance(max_chars, bool)
        or max_chars < min_chars
        or max_chars > MAX_DEV_RESPONSE_COMMENT_CHARS
    ):
        raise ValueError(
            f"`max_chars` must be between {min_chars} and {MAX_DEV_RESPONSE_COMMENT_CHARS} "
            f"(got {max_chars})."
        )

    clean_summary, cleaned_items, clean_notes = _validate_response_fields(
        summary=summary,
        in_reply_to_round=in_reply_to_round,
        addressed_items=addressed_items,
        notes=notes,
    )
    short_sha = normalized_sha[:7]

    heading = (
        f"## LapisMata 開発者レスポンス（Round {in_reply_to_round} への回答）"
        if in_reply_to_round >= 1
        else "## LapisMata 開発者レスポンス"
    )
    body_lines: list[str] = [
        heading,
        "",
        f"- **対象コミット**: `{short_sha}` (`{normalized_sha}`)",
    ]
    if in_reply_to_round >= 1:
        body_lines.append(f"- **対象レビューラウンド**: Round {in_reply_to_round}")

    body_lines.extend(["", "### 修正意図・サマリー", clean_summary])

    if cleaned_items:
        body_lines.extend(["", "### 対応・回答一覧"])
        for idx, item in enumerate(cleaned_items, start=1):
            body_lines.append(f"{idx}. {item}")

    if clean_notes:
        body_lines.extend(["", "### 補足・メモ", clean_notes])

    raw_body = "\n".join(body_lines)
    safe_body = _neutralize_dev_marker_spoofing(redact_secrets(raw_body, secrets))

    full_comment = f"{marker}\n{safe_body}\n"
    if len(full_comment) > max_chars:
        trunc_suffix = "\n\n... [コメント上限超過のため末尾を切り詰めました]\n"
        prefix = f"{marker}\n"
        budget = max_chars - len(prefix) - len(trunc_suffix)
        full_comment = prefix if budget <= 0 else f"{prefix}{safe_body[:budget]}{trunc_suffix}"

    if extract_reviewed_sha(full_comment) is not None:
        raise ValueError("Dev response comment must not contain a review completion marker.")
    return full_comment


def post_dev_response(
    *,
    summary: str,
    cwd: str = "",
    repo: str = "",
    pr_number: int = 0,
    head_sha: str = "",
    in_reply_to_round: int = 0,
    addressed_items: Sequence[str] = (),
    notes: str = "",
    credentials_dir: Path | None = None,
    api_client: GitHubAPIClient | None = None,
) -> str:
    """Append a structured Japanese dev response comment to an open non-fork PR."""
    recursion_err = _check_not_in_verification_check(
        "post_dev_response",
        caller_hint="Call `post_dev_response` only from an interactive development session.",
    )
    if recursion_err is not None:
        return recursion_err

    try:
        cleaned_repo = _validate_repo_slug(repo, allow_empty=True)
        validated_pr = _validate_pr_number(pr_number, allow_zero=True)
        expected_sha: str | None = None
        if head_sha.strip():
            normalized_input_sha = normalize_commit_sha(head_sha)
            if len(normalized_input_sha) != 40:
                raise ValueError(
                    "`head_sha` must be a full 40-character commit SHA when specified "
                    f"(got {len(normalized_input_sha)} chars)."
                )
            expected_sha = normalized_input_sha
        _validate_response_fields(
            summary=summary,
            in_reply_to_round=in_reply_to_round,
            addressed_items=addressed_items,
            notes=notes,
        )
    except ValueError as exc:
        return format_error(
            str(exc),
            "Pass non-empty `summary`, valid optional `repo` / `pr_number` / 40-char `head_sha`, "
            "non-negative `in_reply_to_round`, and bounded `addressed_items` / `notes`.",
        )

    target, target_err = _resolve_workspace_target(
        cwd=cwd,
        cleaned_repo=cleaned_repo,
        validated_pr_number=validated_pr,
    )
    if target is None:
        return target_err or format_error(
            "Failed to resolve target repository or PR.",
            "Pass a valid `cwd` or explicit `repo` and `pr_number`.",
        )

    client = api_client or GitHubAPIClient()
    minted_tokens: list[str] = []
    owner, repo_name = target.repo_slug.split("/", 1)

    try:
        config = _load_app_config_for_target(target, credentials_dir=credentials_dir)

        write_token = mint_installation_token(
            config,
            repo_name,
            client,
            permissions=DEV_RESPONSE_WRITE_PERMISSIONS,
        )
        minted_tokens.append(write_token)

        pr, pr_err = _fetch_target_pull_request(
            client,
            token=write_token,
            target=target,
            pr_number=validated_pr,
            minted_tokens=minted_tokens,
        )
        if pr is None:
            return pr_err or format_error(
                "Failed to resolve target PR.",
                "Pass `pr_number` explicitly or run from a Git feature branch.",
                secrets=minted_tokens,
            )

        if pr.is_fork:
            return format_error(
                f"Refused to post dev response on PR #{pr.number} in `{target.repo_slug}`: "
                "fork PRs are excluded.",
                "Never post automated or App comments onto fork PRs.",
                secrets=minted_tokens,
            )
        if pr.state.lower() != "open":
            return format_error(
                f"Refused to post dev response on PR #{pr.number} in `{target.repo_slug}`: "
                f"PR state is `{pr.state}` (expected `open`).",
                "Open or target an open PR before calling `post_dev_response`.",
                secrets=minted_tokens,
            )
        if expected_sha is not None and pr.head_sha != expected_sha:
            return format_error(
                f"Refused to post dev response on PR #{pr.number} in `{target.repo_slug}`: "
                f"stale_head_sha (current={pr.head_sha}, expected={expected_sha}).",
                (
                    "Re-check the latest PR state (`list_pr_timeline` / "
                    "`fetch_pr_timeline_entry`) before posting."
                ),
                secrets=minted_tokens,
            )

        comment_body = format_dev_response_comment(
            summary=summary,
            head_sha=pr.head_sha,
            in_reply_to_round=in_reply_to_round,
            addressed_items=addressed_items,
            notes=notes,
            secrets=minted_tokens,
        )
        posted = client.post_pr_comment(
            token=write_token,
            owner=owner,
            repo=repo_name,
            pull_number=pr.number,
            body=comment_body,
        )
    except GitHubAuthError as exc:
        return format_error(exc.message, exc.next_step, secrets=minted_tokens)
    except (GitHubAPIError, ValueError) as exc:
        return format_error(
            str(exc),
            "Verify GitHub App `pull_requests: write` permission and PR state, then retry.",
            secrets=minted_tokens,
        )

    reply_label = f"Round {in_reply_to_round}" if in_reply_to_round >= 1 else "general"
    lines = [
        "Status: POSTED",
        f"Repository: {target.repo_slug}",
        f"PR: #{pr.number}",
        f"Head SHA: {pr.head_sha}",
        f"In reply to: {reply_label}",
        f"Comment: {posted.html_url or '(created)'}",
    ]
    return redact_secrets("\n".join(lines), minted_tokens)
