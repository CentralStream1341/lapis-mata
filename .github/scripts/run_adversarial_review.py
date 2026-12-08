"""Lightweight GitHub Actions runner for LapisMata Track A adversarial PR review.

Security invariants:
- Never runs arbitrary commands from PR diffs, titles, bodies, or comments.
- Never uses pull_request_target or exposes API secrets to fork PRs.
- Reads repository guidelines (`AGENTS.md`) strictly from `<base_sha>:AGENTS.md`
  (trusted base revision, never the untrusted PR head or working tree).
- Computes diffs strictly on `merge-base(base_sha, head_sha)..head_sha`.
- Appends round-numbered PR audit-log comments (never overwrites/deletes history).
- Degrades safely (exit code 0) on missing API key, fork/draft/duplicate-SHA/empty-diff
  skips, or transient provider/API errors so AI review never blocks Branch Protection.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, Literal

from lapis_mata.core.redaction import redact_secrets, truncate_output
from lapis_mata.core.review_policy import (
    DEFAULT_MAX_DIFF_CHARS,
    HARD_MAX_DIFF_CHARS,
    ReviewCommentRecord,
    ReviewRequest,
    ReviewVerdict,
    evaluate_review_trigger,
    format_degraded_review_notice,
    format_review_comment,
    has_reviewed_sha,
    next_review_round,
    normalize_commit_sha,
)
from lapis_mata.core.review_provider import (
    DEFAULT_GEMINI_FALLBACK_MODEL,
    DEFAULT_GEMINI_MAX_OUTPUT_TOKENS,
    DEFAULT_GEMINI_MODEL,
    MAX_GEMINI_MAX_OUTPUT_TOKENS,
    MIN_GEMINI_MAX_OUTPUT_TOKENS,
    FallbackReviewProvider,
    GeminiReviewProvider,
    ReviewProvider,
    ReviewProviderError,
)

GITHUB_API_BASE_URL: str = "https://api.github.com"
GITHUB_API_HOST: str = "api.github.com"
GITHUB_API_VERSION: str = "2022-11-28"
GITHUB_API_TIMEOUT_SECONDS: float = 30.0
GIT_TIMEOUT_SECONDS: float = 30.0
MAX_EVENT_BYTES: int = 5 * 1024 * 1024
MAX_API_RESPONSE_BYTES: int = 2 * 1024 * 1024
MAX_COMMENT_PAGES: int = 10
COMMENTS_PER_PAGE: int = 100
DEFAULT_MAX_PROVIDER_ATTEMPTS: int = 2
DEFAULT_RETRY_BACKOFF_SECONDS: float = 2.0
DEFAULT_TRUSTED_BOT_AUTHORS: tuple[str, ...] = ("github-actions[bot]",)
USER_AGENT: str = "lapis-mata-adversarial-review"

_LINK_NEXT_RE = re.compile(r'<[^>]+>\s*;\s*rel="next"', re.IGNORECASE)

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

RunStatus = Literal["posted", "skipped", "degraded"]


class RunnerError(RuntimeError):
    """Raised on local configuration, Git inspection, or GitHub API errors."""


@dataclass(frozen=True)
class PullRequestContext:
    owner: str
    repo: str
    pr_number: int
    head_sha: str
    base_sha: str
    base_branch: str
    head_branch: str
    pr_title: str
    pr_body: str
    is_fork: bool
    is_draft: bool


@dataclass(frozen=True)
class ReviewRunOutcome:
    status: RunStatus
    reason: str
    exit_code: int = 0
    verdict: ReviewVerdict | None = None
    round_number: int | None = None
    comment_url: str | None = None


class _SafeGitHubAPIRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject mutating redirects and any redirect leaving https://api.github.com."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        method = req.get_method().upper()
        if method not in {"GET", "HEAD"}:
            raise RunnerError(f"Refused HTTP {code} redirect for mutating request ({method}).")
        parsed = urllib.parse.urlparse(newurl)
        if (
            parsed.scheme.lower() != "https"
            or (parsed.hostname or "").lower() != GITHUB_API_HOST
            or parsed.port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise RunnerError(
                f"Refused HTTP {code} redirect to disallowed destination: "
                f"{parsed.scheme}://{parsed.hostname}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_bounded_body(stream: IO[bytes], *, max_bytes: int = MAX_API_RESPONSE_BYTES) -> str:
    raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise RunnerError(f"GitHub API response exceeded maximum allowed size ({max_bytes} bytes).")
    return raw.decode("utf-8", errors="replace")


def _validate_github_base_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if (
        parsed.scheme.lower() != "https"
        or (parsed.hostname or "").lower() != GITHUB_API_HOST
        or parsed.port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.username is not None
        or parsed.password is not None
        or bool(parsed.query)
        or bool(parsed.fragment)
    ):
        raise ValueError(
            f"GitHub API `base_url` must be https://{GITHUB_API_HOST} with empty path."
        )
    return cleaned


class GitHubPRCommentClient:
    """Narrow GitHub REST client strictly scoped to PR issue-comment list & append."""

    def __init__(
        self,
        *,
        token: str,
        base_url: str = GITHUB_API_BASE_URL,
        timeout: float = GITHUB_API_TIMEOUT_SECONDS,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        cleaned_token = token.strip()
        if not cleaned_token:
            raise ValueError("`token` must be a non-empty string.")
        self._token = cleaned_token
        self._base_url = _validate_github_base_url(base_url)
        self._timeout = timeout
        self._opener = opener or urllib.request.build_opener(_SafeGitHubAPIRedirectHandler())

    def _request_json_with_headers(
        self,
        method: Literal["GET", "POST"],
        path: str,
        *,
        payload: dict[str, object] | None = None,
    ) -> tuple[object, str]:
        url = f"{self._base_url}{path}"
        body_bytes = (
            json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
        )
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": USER_AGENT,
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            url=url,
            data=body_bytes,
            headers=headers,
            method=method,
        )
        secrets = [self._token]

        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                text = _read_bounded_body(response)
                resp_headers = response.headers
                link_header = str(resp_headers.get("Link", "")) if resp_headers is not None else ""
        except RunnerError:
            raise
        except urllib.error.HTTPError as exc:
            try:
                err_body = _read_bounded_body(exc, max_bytes=16_384)
            except Exception:
                err_body = ""
            safe_detail = truncate_output(
                redact_secrets(err_body or str(exc.reason), secrets).strip(),
                max_chars=500,
            )
            raise RunnerError(
                f"GitHub API {method} {path} failed with HTTP {exc.code}: {safe_detail}"
            ) from None
        except urllib.error.URLError as exc:
            safe_reason = redact_secrets(str(exc.reason), secrets).strip()
            raise RunnerError(
                f"GitHub API network error during {method} {path}: {safe_reason}"
            ) from None
        except http.client.HTTPException as exc:
            safe_reason = redact_secrets(str(exc), secrets).strip()
            raise RunnerError(
                f"GitHub API protocol error during {method} {path}: {safe_reason}"
            ) from None
        except TimeoutError:
            raise RunnerError(
                f"GitHub API {method} {path} timed out after {self._timeout:.0f}s."
            ) from None
        except OSError as exc:
            safe_reason = redact_secrets(str(exc), secrets).strip()
            raise RunnerError(
                f"GitHub API I/O error during {method} {path}: {safe_reason}"
            ) from None

        try:
            return json.loads(text), link_header
        except json.JSONDecodeError as exc:
            safe_msg = redact_secrets(str(exc), secrets)
            raise RunnerError(f"GitHub API returned invalid JSON: {safe_msg}") from None

    def list_pr_comments(
        self,
        *,
        owner: str,
        repo: str,
        pr_number: int,
    ) -> list[ReviewCommentRecord]:
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")
        records: list[ReviewCommentRecord] = []

        for page in range(1, MAX_COMMENT_PAGES + 1):
            path = (
                f"/repos/{encoded_owner}/{encoded_repo}/issues/{pr_number}/comments"
                f"?per_page={COMMENTS_PER_PAGE}&page={page}"
            )
            data, link_header = self._request_json_with_headers("GET", path)
            if not isinstance(data, list):
                raise RunnerError("Unexpected GitHub comments payload (expected JSON array).")
            for item in data:
                if not isinstance(item, dict):
                    continue
                body = item.get("body")
                user = item.get("user")
                login = user.get("login", "") if isinstance(user, dict) else ""
                if isinstance(body, str):
                    records.append(
                        ReviewCommentRecord(
                            body=body,
                            author_login=login if isinstance(login, str) else "",
                        )
                    )
            has_next = bool(_LINK_NEXT_RE.search(link_header))
            if len(data) < COMMENTS_PER_PAGE and not has_next:
                break
            if page == MAX_COMMENT_PAGES and (has_next or len(data) >= COMMENTS_PER_PAGE):
                raise RunnerError(
                    f"PR comment count exceeded pagination limit "
                    f"({MAX_COMMENT_PAGES * COMMENTS_PER_PAGE} comments); aborting to prevent "
                    "duplicate review posting."
                )
        return records

    def post_pr_comment(
        self,
        *,
        owner: str,
        repo: str,
        pr_number: int,
        body: str,
    ) -> str:
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")
        path = f"/repos/{encoded_owner}/{encoded_repo}/issues/{pr_number}/comments"
        data, _ = self._request_json_with_headers("POST", path, payload={"body": body})
        if not isinstance(data, dict):
            raise RunnerError("Unexpected GitHub comment creation payload (expected JSON object).")
        html_url = data.get("html_url")
        return html_url if isinstance(html_url, str) else ""


def parse_pull_request_event(payload: object) -> PullRequestContext:
    """Parse a GitHub `pull_request` webhook event payload with fail-closed fork detection."""
    if not isinstance(payload, dict):
        raise RunnerError("GitHub event payload must be a JSON object.")

    pr = payload.get("pull_request")
    if not isinstance(pr, dict):
        raise RunnerError("GitHub event payload is missing `pull_request` object.")

    repo_obj = payload.get("repository")
    repo_full_name = repo_obj.get("full_name") if isinstance(repo_obj, dict) else None
    if not isinstance(repo_full_name, str) or not _REPO_SLUG_RE.match(repo_full_name.strip()):
        raise RunnerError("GitHub event payload is missing valid `repository.full_name`.")
    owner, repo = repo_full_name.strip().split("/", 1)

    raw_number = pr.get("number")
    if isinstance(raw_number, bool) or not isinstance(raw_number, int) or raw_number < 1:
        raise RunnerError("GitHub event `pull_request.number` must be a positive integer.")

    head = pr.get("head")
    base = pr.get("base")
    if not isinstance(head, dict) or not isinstance(base, dict):
        raise RunnerError("GitHub event `pull_request` is missing `head` or `base`.")

    raw_head_sha = head.get("sha")
    raw_base_sha = base.get("sha")
    if not isinstance(raw_head_sha, str) or not isinstance(raw_base_sha, str):
        raise RunnerError("GitHub event `pull_request` is missing `head.sha` or `base.sha`.")
    try:
        head_sha = normalize_commit_sha(raw_head_sha)
        base_sha = normalize_commit_sha(raw_base_sha)
    except ValueError as exc:
        raise RunnerError(f"Invalid commit SHA in GitHub event payload: {exc}") from None

    head_repo = head.get("repo")
    base_repo = base.get("repo")
    # Fail-closed cross-repo fork check: if head.repo or base.repo is missing (e.g. deleted fork)
    # or their full_name / id differ, treat as a fork PR.
    if not isinstance(head_repo, dict) or not isinstance(base_repo, dict):
        is_fork = True
    else:
        head_name = head_repo.get("full_name")
        base_name = base_repo.get("full_name")
        head_id = head_repo.get("id")
        base_id = base_repo.get("id")
        same_name = (
            isinstance(head_name, str)
            and isinstance(base_name, str)
            and head_name.strip().lower() == base_name.strip().lower()
        )
        same_id = (
            not isinstance(head_id, bool)
            and not isinstance(base_id, bool)
            and isinstance(head_id, int)
            and isinstance(base_id, int)
            and head_id == base_id
        )
        is_fork = not (same_name and (same_id or (head_id is None and base_id is None)))

    is_draft = bool(pr.get("draft", False))
    raw_base_branch = base.get("ref")
    raw_head_branch = head.get("ref")
    raw_pr_title = pr.get("title")
    raw_pr_body = pr.get("body")
    base_branch = raw_base_branch if isinstance(raw_base_branch, str) else ""
    head_branch = raw_head_branch if isinstance(raw_head_branch, str) else ""
    pr_title = raw_pr_title if isinstance(raw_pr_title, str) else ""
    pr_body = raw_pr_body if isinstance(raw_pr_body, str) else ""

    return PullRequestContext(
        owner=owner,
        repo=repo,
        pr_number=raw_number,
        head_sha=head_sha,
        base_sha=base_sha,
        base_branch=base_branch,
        head_branch=head_branch,
        pr_title=pr_title,
        pr_body=pr_body,
        is_fork=is_fork,
        is_draft=is_draft,
    )


def load_pull_request_event_file(event_path: Path) -> PullRequestContext:
    if not event_path.is_file():
        raise RunnerError(f"GitHub event file does not exist: {event_path}")
    raw_bytes = event_path.read_bytes()
    if len(raw_bytes) > MAX_EVENT_BYTES:
        raise RunnerError(f"GitHub event file exceeds max size ({MAX_EVENT_BYTES} bytes).")
    try:
        payload: object = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RunnerError(f"Failed to parse GitHub event JSON: {exc}") from None
    return parse_pull_request_event(payload)


def _run_git_readonly(repo_dir: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "--no-optional-locks", *args],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RunnerError(
            f"Read-only git command timed out after {GIT_TIMEOUT_SECONDS:.0f}s."
        ) from None
    except OSError as exc:
        raise RunnerError(f"Failed to execute git command: {exc}") from None


def collect_pr_git_inputs(
    repo_dir: Path,
    *,
    base_sha: str,
    head_sha: str,
) -> tuple[str, tuple[str, ...], str]:
    """Collect (diff, changed_files, trusted_base_agents_md) strictly from Git objects."""
    resolved = repo_dir.resolve()
    mb_proc = _run_git_readonly(resolved, ["merge-base", base_sha, head_sha])
    if mb_proc.returncode != 0 or not mb_proc.stdout.strip():
        detail = (mb_proc.stderr or mb_proc.stdout).strip()
        raise RunnerError(f"Failed to compute git merge-base ({base_sha}..{head_sha}): {detail}")
    merge_base = normalize_commit_sha(mb_proc.stdout.strip())

    files_proc = _run_git_readonly(resolved, ["diff", "--name-only", merge_base, head_sha])
    if files_proc.returncode != 0:
        detail = (files_proc.stderr or files_proc.stdout).strip()
        raise RunnerError(f"Failed to list changed files: {detail}")
    changed_files = tuple(line.strip() for line in files_proc.stdout.splitlines() if line.strip())

    diff_proc = _run_git_readonly(
        resolved,
        ["diff", "--no-color", "--unified=3", merge_base, head_sha],
    )
    if diff_proc.returncode != 0:
        detail = (diff_proc.stderr or diff_proc.stdout).strip()
        raise RunnerError(f"Failed to generate unified PR diff: {detail}")

    # Security invariant: ALWAYS load AGENTS.md from the trusted base revision, never PR head.
    agents_proc = _run_git_readonly(resolved, ["show", f"{base_sha}:AGENTS.md"])
    trusted_agents_md = agents_proc.stdout if agents_proc.returncode == 0 else ""

    return diff_proc.stdout, changed_files, trusted_agents_md


def _parse_trusted_authors(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return DEFAULT_TRUSTED_BOT_AUTHORS
    parsed = tuple(part.strip() for part in raw.split(",") if part.strip())
    return parsed if parsed else DEFAULT_TRUSTED_BOT_AUTHORS


def _parse_bool_env(raw: str | None, *, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int_env(
    raw: str | None,
    *,
    name: str,
    default: int,
    min_value: int,
    max_value: int,
) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        raise RunnerError(f"Environment variable `{name}` must be an integer (got {raw!r}).") from (
            None
        )
    if value < min_value or value > max_value:
        raise RunnerError(
            f"Environment variable `{name}` must be in [{min_value}, {max_value}] (got {value})."
        )
    return value


def _write_step_summary(
    summary_path: Path | None,
    lines: Sequence[str],
    secrets: Iterable[str],
) -> None:
    if summary_path is None:
        return
    try:
        text = redact_secrets("\n".join(lines) + "\n", secrets)
        with summary_path.open("a", encoding="utf-8") as handle:
            handle.write(text)
    except OSError:
        # Step summary is best-effort telemetry only; never fail the job on summary write errors.
        return


def _try_post_degraded_notice(
    *,
    comment_client: GitHubPRCommentClient | None,
    ctx: PullRequestContext,
    reason: str,
    round_number: int | None,
    secrets: Iterable[str],
    post_degraded_notice: bool,
) -> None:
    if not post_degraded_notice or comment_client is None:
        return
    notice = format_degraded_review_notice(
        head_sha=ctx.head_sha,
        reason=reason,
        round_number=round_number,
        secrets=secrets,
    )
    try:
        comment_client.post_pr_comment(
            owner=ctx.owner,
            repo=ctx.repo,
            pr_number=ctx.pr_number,
            body=notice,
        )
    except RunnerError:
        return


def _resolve_fallback_model(env: Mapping[str, str]) -> str:
    """Return fallback model from env; explicit empty string disables fallback."""
    if "REVIEW_FALLBACK_MODEL" not in env:
        return DEFAULT_GEMINI_FALLBACK_MODEL
    return env["REVIEW_FALLBACK_MODEL"].strip()


def _build_default_provider(
    *,
    api_key: str,
    model: str,
    fallback_model: str,
    max_output_tokens: int,
) -> ReviewProvider:
    primary = GeminiReviewProvider(
        api_key=api_key,
        model=model,
        max_output_tokens=max_output_tokens,
    )
    cleaned_fallback = fallback_model.strip()
    if not cleaned_fallback or cleaned_fallback == primary.model_name:
        return primary
    secondary = GeminiReviewProvider(
        api_key=api_key,
        model=cleaned_fallback,
        max_output_tokens=max_output_tokens,
    )
    return FallbackReviewProvider([primary, secondary])


def run_adversarial_review(
    *,
    ctx: PullRequestContext,
    repo_dir: Path,
    api_key: str,
    comment_client: GitHubPRCommentClient | None,
    provider: ReviewProvider | None = None,
    model: str = DEFAULT_GEMINI_MODEL,
    fallback_model: str = DEFAULT_GEMINI_FALLBACK_MODEL,
    max_diff_chars: int = DEFAULT_MAX_DIFF_CHARS,
    max_output_tokens: int = DEFAULT_GEMINI_MAX_OUTPUT_TOKENS,
    trusted_authors: Sequence[str] = DEFAULT_TRUSTED_BOT_AUTHORS,
    post_degraded_notice: bool = False,
    step_summary_path: Path | None = None,
    max_provider_attempts: int = DEFAULT_MAX_PROVIDER_ATTEMPTS,
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> ReviewRunOutcome:
    """Execute one idempotent adversarial PR review round with safe degradation."""
    cleaned_key = api_key.strip()
    has_api_key = bool(cleaned_key)
    secrets_list = [cleaned_key] if cleaned_key else []

    # Fast-path guard: reject fork/draft PRs before touching GitHub comments, git diff, or secrets.
    early_decision = evaluate_review_trigger(
        is_fork=ctx.is_fork,
        is_draft=ctx.is_draft,
        already_reviewed_sha=False,
        has_api_key=True,
        has_diff=True,
    )
    if not early_decision.should_run:
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Skipped",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: `{early_decision.reason}`",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(status="skipped", reason=early_decision.reason, exit_code=0)

    if comment_client is None:
        reason = "missing_github_token"
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Degraded (Fail-Open)",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: `{reason}`",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(status="degraded", reason=reason, exit_code=0)

    try:
        existing_comments = comment_client.list_pr_comments(
            owner=ctx.owner,
            repo=ctx.repo,
            pr_number=ctx.pr_number,
        )
    except RunnerError as exc:
        safe_reason = redact_secrets(str(exc), secrets_list)
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Degraded (Fail-Open)",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: {safe_reason}",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(status="degraded", reason=safe_reason, exit_code=0)

    already_reviewed = has_reviewed_sha(
        existing_comments,
        ctx.head_sha,
        trusted_authors=trusted_authors,
    )
    round_number = next_review_round(existing_comments, trusted_authors=trusted_authors)

    mid_decision = evaluate_review_trigger(
        is_fork=ctx.is_fork,
        is_draft=ctx.is_draft,
        already_reviewed_sha=already_reviewed,
        has_api_key=has_api_key,
        has_diff=True,
    )
    if not mid_decision.should_run:
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Skipped",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: `{mid_decision.reason}`",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(status="skipped", reason=mid_decision.reason, exit_code=0)

    try:
        diff_text, changed_files, trusted_agents_md = collect_pr_git_inputs(
            repo_dir,
            base_sha=ctx.base_sha,
            head_sha=ctx.head_sha,
        )
    except RunnerError as exc:
        safe_reason = redact_secrets(str(exc), secrets_list)
        _try_post_degraded_notice(
            comment_client=comment_client,
            ctx=ctx,
            reason=safe_reason,
            round_number=round_number,
            secrets=secrets_list,
            post_degraded_notice=post_degraded_notice,
        )
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Degraded (Fail-Open)",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: {safe_reason}",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(
            status="degraded",
            reason=safe_reason,
            round_number=round_number,
            exit_code=0,
        )

    final_decision = evaluate_review_trigger(
        is_fork=ctx.is_fork,
        is_draft=ctx.is_draft,
        already_reviewed_sha=already_reviewed,
        has_api_key=has_api_key,
        has_diff=bool(diff_text.strip()),
    )
    if not final_decision.should_run:
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Skipped",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: `{final_decision.reason}`",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(status="skipped", reason=final_decision.reason, exit_code=0)

    try:
        active_provider: ReviewProvider = (
            provider
            if provider is not None
            else _build_default_provider(
                api_key=cleaned_key,
                model=model,
                fallback_model=fallback_model,
                max_output_tokens=max_output_tokens,
            )
        )
        request = ReviewRequest(
            pr_number=ctx.pr_number,
            head_sha=ctx.head_sha,
            base_branch=ctx.base_branch,
            head_branch=ctx.head_branch,
            pr_title=ctx.pr_title,
            pr_body=ctx.pr_body,
            diff=diff_text,
            changed_files=changed_files,
            round_number=round_number,
            agents_md=trusted_agents_md,
            max_diff_chars=max_diff_chars,
        )
    except ValueError as exc:
        safe_reason = redact_secrets(str(exc), secrets_list)
        _try_post_degraded_notice(
            comment_client=comment_client,
            ctx=ctx,
            reason=safe_reason,
            round_number=round_number,
            secrets=secrets_list,
            post_degraded_notice=post_degraded_notice,
        )
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Degraded (Invalid Configuration)",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: {safe_reason}",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(
            status="degraded",
            reason=safe_reason,
            round_number=round_number,
            exit_code=0,
        )

    # Avoid multiplying retries across multi-model FallbackReviewProvider chains:
    # single-provider runs retry up to max_provider_attempts, whereas composite fallback
    # chains already attempt primary -> fallback in a single bounded pass.
    attempts = (
        1 if isinstance(active_provider, FallbackReviewProvider) else max(1, max_provider_attempts)
    )
    last_provider_error: ReviewProviderError | None = None
    result = None
    for attempt in range(1, attempts + 1):
        try:
            result = active_provider.review(request)
            break
        except ReviewProviderError as exc:
            last_provider_error = exc
            if exc.retryable and attempt < attempts:
                if retry_backoff_seconds > 0:
                    sleep_fn(retry_backoff_seconds * attempt)
                continue
            break

    if result is None:
        assert last_provider_error is not None
        safe_reason = redact_secrets(str(last_provider_error), secrets_list)
        _try_post_degraded_notice(
            comment_client=comment_client,
            ctx=ctx,
            reason=safe_reason,
            round_number=round_number,
            secrets=secrets_list,
            post_degraded_notice=post_degraded_notice,
        )
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Degraded (Fail-Open)",
                f"- Commit: `{ctx.head_sha[:7]}` (Round {round_number} pending retry)",
                f"- Reason: {safe_reason}",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(
            status="degraded",
            reason=safe_reason,
            round_number=round_number,
            exit_code=0,
        )

    comment_body = format_review_comment(
        result,
        head_sha=ctx.head_sha,
        round_number=round_number,
        secrets=secrets_list,
    )
    try:
        comment_url = comment_client.post_pr_comment(
            owner=ctx.owner,
            repo=ctx.repo,
            pr_number=ctx.pr_number,
            body=comment_body,
        )
    except RunnerError as exc:
        safe_reason = redact_secrets(str(exc), secrets_list)
        _write_step_summary(
            step_summary_path,
            [
                "### LapisMata Adversarial Review: Degraded (Comment Post Failed)",
                f"- Commit: `{ctx.head_sha[:7]}`",
                f"- Reason: {safe_reason}",
            ],
            secrets_list,
        )
        return ReviewRunOutcome(
            status="degraded",
            reason=safe_reason,
            verdict=result.verdict,
            round_number=round_number,
            exit_code=0,
        )

    _write_step_summary(
        step_summary_path,
        [
            f"### LapisMata Adversarial Review: Round {round_number} Posted",
            f"- Verdict: `{result.verdict}`",
            f"- Commit: `{ctx.head_sha[:7]}`",
            f"- Findings: must_fix={len(result.must_fix_findings)}, "
            f"optional={len(result.optional_findings)}",
            f"- Comment: {comment_url or '(created)'}",
        ],
        secrets_list,
    )
    return ReviewRunOutcome(
        status="posted",
        reason="posted",
        exit_code=0,
        verdict=result.verdict,
        round_number=round_number,
        comment_url=comment_url or None,
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Run LapisMata adversarial PR review in GitHub Actions."
    )
    parser.add_argument(
        "--repo-dir",
        default=None,
        help=(
            "Path to the checked-out target PR repository "
            "(defaults to REVIEW_TARGET_REPO_DIR or .)."
        ),
    )
    parser.add_argument(
        "--event-path",
        default=None,
        help="Path to GitHub Actions event JSON (defaults to GITHUB_EVENT_PATH).",
    )
    args = parser.parse_args(argv)
    effective_env = env if env is not None else os.environ

    api_key = effective_env.get("GEMINI_API_KEY", "")
    github_token = effective_env.get("GITHUB_TOKEN", "")
    secrets_list = [s for s in (api_key.strip(), github_token.strip()) if s]

    raw_event_path = args.event_path or effective_env.get("GITHUB_EVENT_PATH", "")
    if not raw_event_path.strip():
        sys.stderr.write("ERROR: GITHUB_EVENT_PATH (or --event-path) is required.\n")
        return 2

    repo_dir = Path(args.repo_dir or effective_env.get("REVIEW_TARGET_REPO_DIR", ".")).resolve()
    summary_raw = effective_env.get("GITHUB_STEP_SUMMARY", "").strip()
    summary_path = Path(summary_raw) if summary_raw else None

    try:
        ctx = load_pull_request_event_file(Path(raw_event_path))
        model = effective_env.get("REVIEW_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
        fallback_model = _resolve_fallback_model(effective_env)
        max_diff_chars = _parse_int_env(
            effective_env.get("REVIEW_MAX_DIFF_CHARS"),
            name="REVIEW_MAX_DIFF_CHARS",
            default=DEFAULT_MAX_DIFF_CHARS,
            min_value=1,
            max_value=HARD_MAX_DIFF_CHARS,
        )
        max_output_tokens = _parse_int_env(
            effective_env.get("REVIEW_MAX_OUTPUT_TOKENS"),
            name="REVIEW_MAX_OUTPUT_TOKENS",
            default=DEFAULT_GEMINI_MAX_OUTPUT_TOKENS,
            min_value=MIN_GEMINI_MAX_OUTPUT_TOKENS,
            max_value=MAX_GEMINI_MAX_OUTPUT_TOKENS,
        )
        trusted_authors = _parse_trusted_authors(effective_env.get("REVIEW_TRUSTED_AUTHORS"))
        post_degraded = _parse_bool_env(
            effective_env.get("REVIEW_POST_DEGRADED_NOTICE"),
            default=False,
        )
    except (RunnerError, ValueError) as exc:
        safe_err = redact_secrets(str(exc), secrets_list)
        sys.stderr.write(f"ERROR: {safe_err}\n")
        return 2

    comment_client = (
        GitHubPRCommentClient(token=github_token.strip()) if github_token.strip() else None
    )
    outcome = run_adversarial_review(
        ctx=ctx,
        repo_dir=repo_dir,
        api_key=api_key,
        comment_client=comment_client,
        model=model,
        fallback_model=fallback_model,
        max_diff_chars=max_diff_chars,
        max_output_tokens=max_output_tokens,
        trusted_authors=trusted_authors,
        post_degraded_notice=post_degraded,
        step_summary_path=summary_path,
    )

    safe_reason = redact_secrets(outcome.reason, secrets_list)
    sys.stderr.write(
        f"LapisMata adversarial review finished: status={outcome.status} "
        f"reason={safe_reason} verdict={outcome.verdict or '-'} "
        f"round={outcome.round_number or '-'}\n"
    )
    return outcome.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
