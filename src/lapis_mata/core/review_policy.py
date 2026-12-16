from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import ClassVar, Literal

from lapis_mata.core.redaction import redact_secrets, truncate_output

ReviewAction = Literal["run", "skip"]
ReviewTriggerReason = Literal[
    "eligible",
    "fork_pr",
    "draft_pr",
    "already_reviewed_sha",
    "missing_api_key",
    "empty_diff",
]
ReviewVerdict = Literal["LGTM", "REQUEST_CHANGES", "COMMENT"]
FindingSeverity = Literal["must_fix", "optional"]

DEFAULT_MAX_DIFF_CHARS: int = 60_000
HARD_MAX_DIFF_CHARS: int = 200_000
MAX_PR_COMMENT_CHARS: int = 60_000
MARKER_PREFIX: str = "<!-- lapis-mata-review: sha="
MARKER_SUFFIX: str = " -->"
TRUSTED_HUMAN_ASSOCIATIONS: frozenset[str] = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
MAX_REVIEW_SUMMARY_CHARS: int = 4_000
MAX_REVIEW_STRENGTHS_COUNT: int = 20
MAX_REVIEW_STRENGTH_CHARS: int = 1_000
MAX_REVIEW_FINDINGS_COUNT: int = 50
MAX_REVIEW_FINDING_TEXT_CHARS: int = 2_000
MAX_REVIEW_FINDING_PATH_CHARS: int = 500

_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_SHA_MARKER_LINE_RE = re.compile(r"^<!-- lapis-mata-review: sha=([0-9a-fA-F]{7,40}) -->$")
_DEV_MARKER_LINE_RE = re.compile(r"^<!-- lapis-mata-dev-response: sha=([0-9a-fA-F]{7,40}) -->$")
_SPOOFED_MARKER_RE = re.compile(r"<!--\s*lapis-mata-review\b", re.IGNORECASE)
_OPEN_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_CLOSE_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})\s*$")
_BIDI_AND_NULL_RE = re.compile(r"[\x00\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")

_VERDICT_LABELS: dict[ReviewVerdict, str] = {
    "LGTM": "LGTM",
    "REQUEST_CHANGES": "要修正（要検討あり）",
    "COMMENT": "コメント（任意のみ）",
}
_VERDICT_LOOKUP: dict[str, ReviewVerdict] = {
    "LGTM": "LGTM",
    "REQUEST_CHANGES": "REQUEST_CHANGES",
    "COMMENT": "COMMENT",
}
_SEVERITY_LOOKUP: dict[str, FindingSeverity] = {
    "must_fix": "must_fix",
    "optional": "optional",
}
_ALLOWED_FINDING_KEYS: frozenset[str] = frozenset(
    {"severity", "title", "rationale", "suggestion", "file_path", "line"}
)


@dataclass(frozen=True)
class ReviewTriggerDecision:
    action: ReviewAction
    reason: ReviewTriggerReason

    @property
    def should_run(self) -> bool:
        return self.action == "run"


@dataclass(frozen=True)
class DiffBudgetResult:
    diff: str
    truncated: bool
    original_chars: int


@dataclass(frozen=True)
class ReviewCommentRecord:
    body: str
    author_login: str = ""
    author_association: str = ""
    created_at: str = ""


@dataclass(frozen=True)
class TokenUsage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None


@dataclass(frozen=True)
class ReviewFinding:
    severity: FindingSeverity
    title: str
    rationale: str
    suggestion: str
    file_path: str | None = None
    line: int | None = None


@dataclass(frozen=True)
class ReviewFindingInput:
    """Structured finding input for MCP `post_review_result`."""

    __pydantic_config__: ClassVar[dict[str, object]] = {"extra": "forbid"}

    severity: FindingSeverity
    title: str
    rationale: str
    suggestion: str
    file_path: str = ""
    line: int = 0


@dataclass(frozen=True)
class ReviewRequest:
    """Input payload for an adversarial PR review round.

    Security contract: ``agents_md`` MUST be loaded from the trusted base branch
    revision (never the untrusted PR head) so a PR cannot weaken its own rules.
    """

    pr_number: int
    head_sha: str
    base_branch: str
    head_branch: str
    pr_title: str
    pr_body: str
    diff: str
    changed_files: tuple[str, ...] = ()
    round_number: int = 1
    agents_md: str = ""
    max_diff_chars: int = DEFAULT_MAX_DIFF_CHARS

    def __post_init__(self) -> None:
        if self.pr_number < 1:
            raise ValueError("`pr_number` must be a positive integer.")
        normalized_sha = normalize_commit_sha(self.head_sha)
        object.__setattr__(self, "head_sha", normalized_sha)
        if self.round_number < 1:
            raise ValueError("`round_number` must be >= 1.")
        if self.max_diff_chars < 1 or self.max_diff_chars > HARD_MAX_DIFF_CHARS:
            raise ValueError(
                f"`max_diff_chars` must be between 1 and {HARD_MAX_DIFF_CHARS} "
                f"(got {self.max_diff_chars})."
            )


@dataclass(frozen=True)
class ReviewResult:
    provider: str
    model: str
    verdict: ReviewVerdict
    summary: str
    strengths: tuple[str, ...] = ()
    findings: tuple[ReviewFinding, ...] = ()
    diff_truncated: bool = False
    usage: TokenUsage = TokenUsage()

    def __post_init__(self) -> None:
        # Fail-safe invariant: whenever any must_fix finding exists, verdict MUST be
        # REQUEST_CHANGES (never LGTM or COMMENT).
        if self.verdict != "REQUEST_CHANGES" and any(
            f.severity == "must_fix" for f in self.findings
        ):
            object.__setattr__(self, "verdict", "REQUEST_CHANGES")

    @property
    def must_fix_findings(self) -> tuple[ReviewFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "must_fix")

    @property
    def optional_findings(self) -> tuple[ReviewFinding, ...]:
        return tuple(f for f in self.findings if f.severity == "optional")


def _parse_structured_finding(
    item: ReviewFindingInput | Mapping[str, object],
    *,
    index: int,
) -> ReviewFinding:
    if isinstance(item, ReviewFindingInput):
        raw_sev: object = item.severity
        raw_title: object = item.title
        raw_rationale: object = item.rationale
        raw_suggestion: object = item.suggestion
        raw_file_path: object = item.file_path
        raw_line: object = item.line
    elif isinstance(item, Mapping):
        unknown_keys = sorted(set(item.keys()) - _ALLOWED_FINDING_KEYS)
        if unknown_keys:
            raise ValueError(f"Finding #{index} contains unsupported keys: {unknown_keys}")
        raw_sev = item.get("severity")
        raw_title = item.get("title")
        raw_rationale = item.get("rationale")
        raw_suggestion = item.get("suggestion")
        raw_file_path = item.get("file_path")
        raw_line = item.get("line")
    else:
        raise ValueError(f"Finding #{index} must be a ReviewFindingInput or mapping object.")

    if not isinstance(raw_sev, str):
        raise ValueError(f"Finding #{index} missing string `severity`.")
    severity = _SEVERITY_LOOKUP.get(raw_sev.strip().lower())
    if severity is None:
        safe_sev = truncate_output(
            redact_secrets(sanitize_untrusted_text(repr(raw_sev))),
            max_chars=200,
        )
        raise ValueError(f"Finding #{index} returned unsupported `severity`: {safe_sev}")

    clean_fields: list[str] = []
    for field_name, raw_val in (
        ("title", raw_title),
        ("rationale", raw_rationale),
        ("suggestion", raw_suggestion),
    ):
        if not isinstance(raw_val, str):
            raise ValueError(f"Finding #{index} missing non-empty `{field_name}`.")
        cleaned = sanitize_untrusted_text(raw_val).strip()
        if not cleaned:
            raise ValueError(f"Finding #{index} missing non-empty `{field_name}`.")
        if len(cleaned) > MAX_REVIEW_FINDING_TEXT_CHARS:
            raise ValueError(
                f"Finding #{index} `{field_name}` exceeds maximum length "
                f"({len(cleaned)} > {MAX_REVIEW_FINDING_TEXT_CHARS} chars)."
            )
        clean_fields.append(cleaned)

    file_path: str | None = None
    if raw_file_path is not None:
        if not isinstance(raw_file_path, str):
            raise ValueError(f"Finding #{index} `file_path` must be a string or null.")
        cleaned_path = sanitize_untrusted_text(raw_file_path).strip()
        if len(cleaned_path) > MAX_REVIEW_FINDING_PATH_CHARS:
            raise ValueError(
                f"Finding #{index} `file_path` exceeds maximum length "
                f"({len(cleaned_path)} > {MAX_REVIEW_FINDING_PATH_CHARS} chars)."
            )
        file_path = cleaned_path or None

    line: int | None = None
    if raw_line is not None:
        if isinstance(raw_line, bool) or not isinstance(raw_line, int):
            raise ValueError(f"Finding #{index} `line` must be an integer or null.")
        if raw_line < 0:
            raise ValueError(f"Finding #{index} `line` must be >= 0 (got {raw_line}).")
        line = raw_line if raw_line >= 1 else None

    return ReviewFinding(
        severity=severity,
        title=clean_fields[0],
        rationale=clean_fields[1],
        suggestion=clean_fields[2],
        file_path=file_path,
        line=line,
    )


def build_structured_review_result(
    *,
    provider: str,
    model: str,
    verdict: str,
    summary: str,
    strengths: Sequence[str] = (),
    findings: Sequence[ReviewFindingInput | Mapping[str, object]] = (),
    diff_truncated: bool = False,
) -> ReviewResult:
    """Strictly validate top-level structured review inputs and construct a ReviewResult."""
    if not isinstance(verdict, str):
        raise ValueError("`verdict` must be a string.")
    resolved_verdict = _VERDICT_LOOKUP.get(verdict.strip().upper())
    if resolved_verdict is None:
        safe_verdict = truncate_output(
            redact_secrets(sanitize_untrusted_text(repr(verdict))),
            max_chars=200,
        )
        raise ValueError(f"Unsupported `verdict`: {safe_verdict}")

    if not isinstance(summary, str):
        raise ValueError("`summary` must be a non-empty string.")
    clean_summary = sanitize_untrusted_text(summary).strip()
    if not clean_summary:
        raise ValueError("`summary` must be a non-empty string.")
    if len(clean_summary) > MAX_REVIEW_SUMMARY_CHARS:
        raise ValueError(
            f"`summary` exceeds maximum length ({len(clean_summary)} > "
            f"{MAX_REVIEW_SUMMARY_CHARS} chars)."
        )

    if isinstance(strengths, (str, bytes)) or not isinstance(strengths, Sequence):
        raise ValueError("`strengths` must be a sequence of strings.")
    if len(strengths) > MAX_REVIEW_STRENGTHS_COUNT:
        raise ValueError(
            f"`strengths` exceeds maximum count ({len(strengths)} > {MAX_REVIEW_STRENGTHS_COUNT})."
        )
    cleaned_strengths: list[str] = []
    for idx, raw_strength in enumerate(strengths, start=1):
        if not isinstance(raw_strength, str):
            raise ValueError(f"`strengths[{idx}]` must be a non-empty string.")
        cleaned = sanitize_untrusted_text(raw_strength).strip()
        if not cleaned:
            raise ValueError(f"`strengths[{idx}]` must not be empty.")
        if len(cleaned) > MAX_REVIEW_STRENGTH_CHARS:
            raise ValueError(
                f"`strengths[{idx}]` exceeds maximum length ({len(cleaned)} > "
                f"{MAX_REVIEW_STRENGTH_CHARS} chars)."
            )
        cleaned_strengths.append(cleaned)

    if isinstance(findings, (str, bytes)) or not isinstance(findings, Sequence):
        raise ValueError("`findings` must be a sequence of finding objects.")
    if len(findings) > MAX_REVIEW_FINDINGS_COUNT:
        raise ValueError(
            f"`findings` exceeds maximum count ({len(findings)} > {MAX_REVIEW_FINDINGS_COUNT})."
        )
    cleaned_findings = [
        _parse_structured_finding(entry, index=idx) for idx, entry in enumerate(findings, start=1)
    ]

    return ReviewResult(
        provider=provider,
        model=model,
        verdict=resolved_verdict,
        summary=clean_summary,
        strengths=tuple(cleaned_strengths),
        findings=tuple(cleaned_findings),
        diff_truncated=bool(diff_truncated),
    )


def evaluate_review_trigger(
    *,
    is_fork: bool,
    is_draft: bool,
    already_reviewed_sha: bool,
    has_api_key: bool,
    has_diff: bool,
) -> ReviewTriggerDecision:
    """Evaluate PR adversarial review trigger policy (matches Q1 decision table 1:1)."""
    if is_fork:
        return ReviewTriggerDecision(action="skip", reason="fork_pr")
    if is_draft:
        return ReviewTriggerDecision(action="skip", reason="draft_pr")
    if already_reviewed_sha:
        return ReviewTriggerDecision(action="skip", reason="already_reviewed_sha")
    if not has_api_key:
        return ReviewTriggerDecision(action="skip", reason="missing_api_key")
    if not has_diff:
        return ReviewTriggerDecision(action="skip", reason="empty_diff")
    return ReviewTriggerDecision(action="run", reason="eligible")


def normalize_commit_sha(sha: str) -> str:
    """Validate and normalize a Git commit SHA (7..40 hex chars) to lowercase."""
    cleaned = sha.strip()
    if not _COMMIT_SHA_RE.match(cleaned):
        raise ValueError(f"Invalid Git commit SHA: {sha!r}")
    return cleaned.lower()


def format_sha_marker(head_sha: str) -> str:
    """Return the hidden HTML comment marker used for per-SHA duplicate prevention."""
    normalized = normalize_commit_sha(head_sha)
    return f"{MARKER_PREFIX}{normalized}{MARKER_SUFFIX}"


def sanitize_untrusted_text(text: str) -> str:
    """Strip NUL and Unicode bidirectional control characters from untrusted text."""
    if not text:
        return ""
    return _BIDI_AND_NULL_RE.sub("", text)


def _neutralize_marker_spoofing(text: str) -> str:
    """Prevent LLM or PR text from forging a hidden LapisMata SHA marker."""
    return _SPOOFED_MARKER_RE.sub("[lapis-mata-review-marker-escaped]", text)


def _extract_marker_sha_outside_fences(
    comment_body: str,
    marker_re: re.Pattern[str],
) -> str | None:
    """Extract a SHA from a standalone marker line outside fenced code blocks."""
    in_fence = False
    fence_char = ""
    fence_len = 0

    for raw_line in comment_body.splitlines():
        if not in_fence:
            open_match = _OPEN_FENCE_RE.match(raw_line)
            if open_match:
                token = open_match.group(1)
                info = open_match.group(2)
                # CommonMark: backtick fence info strings cannot contain backticks.
                if token[0] == "~" or "`" not in info:
                    in_fence = True
                    fence_char = token[0]
                    fence_len = len(token)
                    continue
        else:
            close_match = _CLOSE_FENCE_RE.match(raw_line)
            if close_match:
                token = close_match.group(1)
                if token[0] == fence_char and len(token) >= fence_len:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
            continue

        match = marker_re.match(raw_line.strip())
        if match:
            return match.group(1).lower()
    return None


def extract_reviewed_sha(comment_body: str) -> str | None:
    """Extract the reviewed commit SHA from a LapisMata marker outside fenced code blocks."""
    return _extract_marker_sha_outside_fences(comment_body, _SHA_MARKER_LINE_RE)


def extract_dev_response_sha(comment_body: str) -> str | None:
    """Extract the commit SHA from a dev-response marker outside fenced code blocks."""
    return _extract_marker_sha_outside_fences(comment_body, _DEV_MARKER_LINE_RE)


def summarize_discussion_since_last_review(
    comments: Sequence[ReviewCommentRecord],
    *,
    trusted_bot_authors: Collection[str],
) -> str:
    """Summarize trusted dev_response and human comments posted after the last review."""
    trusted_lower = {author.strip().lower() for author in trusted_bot_authors if author.strip()}
    dev_after = 0
    human_after = 0

    for comment in comments:
        login_lower = comment.author_login.strip().lower()
        if login_lower in trusted_lower:
            if extract_reviewed_sha(comment.body) is not None:
                dev_after = 0
                human_after = 0
            elif extract_dev_response_sha(comment.body) is not None:
                dev_after += 1
        elif (
            login_lower
            and not login_lower.endswith("[bot]")
            and comment.author_association.strip().upper() in TRUSTED_HUMAN_ASSOCIATIONS
        ):
            human_after += 1

    if dev_after == 0 and human_after == 0:
        return "0 new"

    parts: list[str] = []
    if dev_after:
        parts.append(f"{dev_after} dev_response")
    if human_after:
        parts.append(f"{human_after} human")
    return f"{', '.join(parts)} (use list_pr_timeline / fetch_pr_timeline_entry to inspect)"


def _iter_eligible_comment_bodies(
    comments: Sequence[str | ReviewCommentRecord],
    *,
    trusted_authors: Collection[str] | None = None,
) -> list[str]:
    normalized_authors = (
        {author.strip().lower() for author in trusted_authors if author.strip()}
        if trusted_authors is not None
        else None
    )
    bodies: list[str] = []
    for item in comments:
        if isinstance(item, ReviewCommentRecord):
            if normalized_authors is not None:
                if item.author_login.strip().lower() not in normalized_authors:
                    continue
            bodies.append(item.body)
        else:
            if normalized_authors is not None:
                raise ValueError(
                    "Raw string comments cannot be verified against `trusted_authors`; "
                    "pass `ReviewCommentRecord` instances instead."
                )
            bodies.append(item)
    return bodies


def extract_reviewed_shas(
    comments: Sequence[str | ReviewCommentRecord],
    *,
    trusted_authors: Collection[str] | None = None,
) -> tuple[str, ...]:
    """Return reviewed commit SHAs in chronological order across existing PR comments."""
    shas: list[str] = []
    for body in _iter_eligible_comment_bodies(comments, trusted_authors=trusted_authors):
        found = extract_reviewed_sha(body)
        if found is not None:
            shas.append(found)
    return tuple(shas)


def has_reviewed_sha(
    comments: Sequence[str | ReviewCommentRecord],
    head_sha: str,
    *,
    trusted_authors: Collection[str] | None = None,
) -> bool:
    """Return True if `head_sha` already has a LapisMata review comment."""
    target = normalize_commit_sha(head_sha)
    return target in extract_reviewed_shas(comments, trusted_authors=trusted_authors)


def next_review_round(
    comments: Sequence[str | ReviewCommentRecord],
    *,
    trusted_authors: Collection[str] | None = None,
) -> int:
    """Compute the next 1-based audit-log round number (append-only, never overwrites)."""
    return len(extract_reviewed_shas(comments, trusted_authors=trusted_authors)) + 1


def bound_diff(
    diff: str,
    *,
    max_chars: int = DEFAULT_MAX_DIFF_CHARS,
    secrets: Iterable[str] = (),
) -> DiffBudgetResult:
    """Redact secrets and truncate oversized diffs deterministically."""
    if max_chars < 1 or max_chars > HARD_MAX_DIFF_CHARS:
        raise ValueError(
            f"`max_chars` must be between 1 and {HARD_MAX_DIFF_CHARS} (got {max_chars})."
        )
    sanitized = redact_secrets(sanitize_untrusted_text(diff), secrets)
    original_chars = len(sanitized)
    if original_chars <= max_chars:
        return DiffBudgetResult(diff=sanitized, truncated=False, original_chars=original_chars)

    notice = (
        f"\n... [DIFF TRUNCATED: {original_chars - max_chars} chars omitted "
        f"(limit={max_chars} chars)]"
    )
    if max_chars <= len(notice):
        return DiffBudgetResult(
            diff=sanitized[:max_chars],
            truncated=True,
            original_chars=original_chars,
        )
    keep = max_chars - len(notice)
    return DiffBudgetResult(
        diff=f"{sanitized[:keep]}{notice}",
        truncated=True,
        original_chars=original_chars,
    )


def _format_finding_block(index: int, finding: ReviewFinding) -> str:
    location_parts: list[str] = []
    if finding.file_path:
        clean_path = finding.file_path.strip().replace("`", "")
        if clean_path:
            if finding.line is not None and finding.line >= 1:
                location_parts.append(f"`{clean_path}:{finding.line}`")
            else:
                location_parts.append(f"`{clean_path}`")
    location_suffix = f" ({location_parts[0]})" if location_parts else ""
    lines = [
        f"{index}. **{finding.title.strip()}**{location_suffix}",
        f"   - **根拠**: {finding.rationale.strip()}",
        f"   - **改善案・確認質問**: {finding.suggestion.strip()}",
    ]
    return "\n".join(lines)


def format_review_comment(
    result: ReviewResult,
    *,
    head_sha: str,
    round_number: int,
    secrets: Iterable[str] = (),
    max_chars: int = MAX_PR_COMMENT_CHARS,
) -> str:
    """Format a Japanese round-numbered PR audit-log review comment with hidden SHA marker."""
    if round_number < 1:
        raise ValueError("`round_number` must be >= 1.")
    normalized_sha = normalize_commit_sha(head_sha)
    marker = format_sha_marker(normalized_sha)
    min_chars = len(marker) + 1
    if isinstance(max_chars, bool) or max_chars < min_chars or max_chars > MAX_PR_COMMENT_CHARS:
        raise ValueError(
            f"`max_chars` must be between {min_chars} and {MAX_PR_COMMENT_CHARS} (got {max_chars})."
        )
    short_sha = normalized_sha[:7]

    verdict_label = _VERDICT_LABELS[result.verdict]
    must_fix = result.must_fix_findings
    optional = result.optional_findings

    body_lines: list[str] = [
        f"## LapisMata 敵対的レビュー（Round {round_number}）",
        "",
        f"- **判定**: {verdict_label}",
        f"- **対象コミット**: `{short_sha}` (`{normalized_sha}`)",
        f"- **レビューエンジン**: `{result.provider}` / `{result.model}`",
        f"- **指摘件数**: 要検討 {len(must_fix)} 件 / 任意 {len(optional)} 件",
    ]

    if result.usage.total_tokens is not None:
        body_lines.append(
            f"- **トークン消費**: 合計 {result.usage.total_tokens} "
            f"(入力 {result.usage.input_tokens or 0} / 出力 {result.usage.output_tokens or 0})"
        )

    if result.diff_truncated:
        body_lines.extend(
            [
                "",
                "> [!WARNING]",
                "> PR 差分が上限を超過したため一部を切り詰めてレビューしました。"
                "省略範囲については人間レビューで必ず確認してください。",
            ]
        )

    body_lines.extend(
        [
            "",
            "### サマリー",
            result.summary.strip() or "（サマリーなし）",
        ]
    )

    if result.strengths:
        body_lines.extend(["", "### 妥当・優れている点"])
        for strength in result.strengths:
            cleaned = strength.strip()
            if cleaned:
                body_lines.append(f"- {cleaned}")

    body_lines.extend(["", "### 要検討（設計リスク・防御境界・仕様漏れ）"])
    if must_fix:
        for idx, finding in enumerate(must_fix, start=1):
            body_lines.append(_format_finding_block(idx, finding))
    else:
        body_lines.append("- なし")

    body_lines.extend(["", "### 任意（小改善・補足）"])
    if optional:
        for idx, finding in enumerate(optional, start=1):
            body_lines.append(_format_finding_block(idx, finding))
    else:
        body_lines.append("- なし")

    raw_body = "\n".join(body_lines)
    safe_body = _neutralize_marker_spoofing(
        redact_secrets(sanitize_untrusted_text(raw_body), secrets)
    )

    full_comment = f"{marker}\n{safe_body}\n"
    if len(full_comment) <= max_chars:
        return full_comment

    trunc_suffix = "\n\n... [コメント上限超過のため末尾を切り詰めました]\n"
    prefix = f"{marker}\n"
    budget = max_chars - len(prefix) - len(trunc_suffix)
    if budget <= 0:
        return prefix
    return f"{prefix}{safe_body[:budget]}{trunc_suffix}"


def format_degraded_review_notice(
    *,
    head_sha: str,
    reason: str,
    round_number: int | None = None,
    secrets: Iterable[str] = (),
    max_chars: int = MAX_PR_COMMENT_CHARS,
) -> str:
    """Format a safe-degradation notice WITHOUT the SHA marker so the commit can be retried."""
    if isinstance(max_chars, bool) or max_chars < 1 or max_chars > MAX_PR_COMMENT_CHARS:
        raise ValueError(
            f"`max_chars` must be between 1 and {MAX_PR_COMMENT_CHARS} (got {max_chars})."
        )
    normalized_sha = normalize_commit_sha(head_sha)
    short_sha = normalized_sha[:7]
    round_suffix = f"（Round {round_number} 予定）" if round_number is not None else ""
    safe_reason = truncate_output(
        _neutralize_marker_spoofing(
            redact_secrets(sanitize_untrusted_text(reason.strip()), secrets)
        ),
        max_chars=2_000,
    )
    lines = [
        f"## LapisMata 敵対的レビュー（安全縮退{round_suffix}）",
        "",
        f"- **対象コミット**: `{short_sha}` (`{normalized_sha}`)",
        f"- **状態**: スキップ／一時障害のため安全に縮退しました（理由: {safe_reason or '不明'}）",
        "- **CI への影響**: AI レビューは Branch Protection 必須チェックから独立しており、"
        "本事象でマージブロックは発生しません。",
        "- **再試行**: 本コメントには完了マーカーを付与していないため、"
        "環境復旧後に同一コミットを再実行できます。",
    ]
    full_notice = "\n".join(lines) + "\n"
    if len(full_notice) <= max_chars:
        return full_notice
    return truncate_output(full_notice, max_chars=max_chars)
