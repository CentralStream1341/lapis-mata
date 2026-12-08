from __future__ import annotations

import http.client
import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Sequence
from http.client import HTTPMessage
from typing import IO, Protocol, runtime_checkable

from lapis_mata.core.redaction import redact_secrets, truncate_output
from lapis_mata.core.review_policy import (
    FindingSeverity,
    ReviewFinding,
    ReviewRequest,
    ReviewResult,
    ReviewVerdict,
    TokenUsage,
    sanitize_untrusted_text,
)
from lapis_mata.core.review_prompt import build_adversarial_review_prompt

GEMINI_API_BASE_URL: str = "https://generativelanguage.googleapis.com"
GEMINI_API_HOST: str = "generativelanguage.googleapis.com"
DEFAULT_GEMINI_MODEL: str = "gemini-3.8-flash"
DEFAULT_GEMINI_FALLBACK_MODEL: str = "gemini-3.6-flash"
DEFAULT_GEMINI_MAX_OUTPUT_TOKENS: int = 8_192
MIN_GEMINI_MAX_OUTPUT_TOKENS: int = 256
MAX_GEMINI_MAX_OUTPUT_TOKENS: int = 65_536
MAX_GEMINI_THINKING_BUDGET: int = 24_576
GEMINI_TIMEOUT_SECONDS: float = 60.0
MAX_GEMINI_TIMEOUT_SECONDS: float = 300.0
MAX_GEMINI_RESPONSE_BYTES: int = 1_048_576
MAX_GEMINI_ERROR_BYTES: int = 16_384
MAX_DIAGNOSTIC_VALUE_CHARS: int = 80
MAX_STRENGTHS_COUNT: int = 20
MAX_FINDINGS_COUNT: int = 50
USER_AGENT: str = "lapis-mata"

_DETERMINISTIC_BLOCK_FINISH_REASONS: frozenset[str] = frozenset(
    {"SAFETY", "RECITATION", "PROHIBITED_CONTENT", "SPII", "BLOCKLIST"}
)

_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CODE_FENCE_JSON_RE = re.compile(
    r"^\s*```(?:json)?\s*\n([\s\S]*?)\n\s*```\s*$",
    re.IGNORECASE,
)

_VERDICT_MAP: dict[str, ReviewVerdict] = {
    "LGTM": "LGTM",
    "REQUEST_CHANGES": "REQUEST_CHANGES",
    "COMMENT": "COMMENT",
}
_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "must_fix": "must_fix",
    "optional": "optional",
}

_GEMINI_REVIEW_RESPONSE_SCHEMA: dict[str, object] = {
    "type": "OBJECT",
    "properties": {
        "verdict": {
            "type": "STRING",
            "enum": ["LGTM", "REQUEST_CHANGES", "COMMENT"],
        },
        "summary": {"type": "STRING"},
        "strengths": {
            "type": "ARRAY",
            "items": {"type": "STRING"},
        },
        "findings": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "severity": {
                        "type": "STRING",
                        "enum": ["must_fix", "optional"],
                    },
                    "title": {"type": "STRING"},
                    "file_path": {"type": "STRING", "nullable": True},
                    "line": {"type": "INTEGER", "nullable": True},
                    "rationale": {"type": "STRING"},
                    "suggestion": {"type": "STRING"},
                },
                "required": ["severity", "title", "rationale", "suggestion"],
            },
        },
    },
    "required": ["verdict", "summary", "strengths", "findings"],
}


class ReviewProviderError(RuntimeError):
    """Raised when an AI review provider call fails or returns an invalid payload."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


@runtime_checkable
class ReviewProvider(Protocol):
    """Thin provider boundary for pluggable PR adversarial review engines."""

    @property
    def provider_name(self) -> str: ...

    @property
    def model_name(self) -> str: ...

    def review(self, request: ReviewRequest) -> ReviewResult: ...


class _RefuseAllRedirectsHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so API credentials in headers are never forwarded."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise ReviewProviderError(
            f"Refused HTTP {code} redirect during review provider request.",
            status_code=code,
            retryable=False,
        )


def _read_bounded_body(stream: IO[bytes], *, max_bytes: int) -> str:
    raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ReviewProviderError(
            f"Review provider response exceeded maximum allowed size ({max_bytes} bytes).",
            retryable=False,
        )
    return raw.decode("utf-8", errors="replace")


def _validate_base_url(base_url: str, *, allowed_host: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if (
        parsed.scheme.lower() != "https"
        or (parsed.hostname or "").lower() != allowed_host.lower()
        or parsed.port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.username is not None
        or parsed.password is not None
        or bool(parsed.query)
        or bool(parsed.fragment)
    ):
        raise ValueError(
            f"Review provider `base_url` must use https://{allowed_host} with empty path and "
            "without userinfo, query, fragment, or custom port "
            f"(got {parsed.scheme}://{parsed.hostname}{parsed.path})."
        )
    return cleaned


def _safe_diagnostic_value(
    value: object,
    *,
    secrets: Iterable[str] = (),
    max_chars: int = MAX_DIAGNOSTIC_VALUE_CHARS,
) -> str:
    raw = sanitize_untrusted_text(repr(value))
    redacted = redact_secrets(raw, secrets)
    return truncate_output(redacted, max_chars=max_chars)


def _validate_model_name(model: str) -> str:
    cleaned = model.strip()
    if not _MODEL_NAME_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid Gemini model name: {model!r}")
    return cleaned


def _parse_non_negative_int(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _strip_optional_json_fence(raw_text: str) -> str:
    stripped = raw_text.strip()
    match = _CODE_FENCE_JSON_RE.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def parse_review_response_json(
    raw_text: str,
    *,
    provider: str,
    model: str,
    diff_truncated: bool = False,
    usage: TokenUsage | None = None,
    secrets: Iterable[str] = (),
) -> ReviewResult:
    """Strictly parse and validate structured JSON output from a review model."""
    candidate_json = _strip_optional_json_fence(raw_text)
    if not candidate_json:
        raise ReviewProviderError("Review model returned an empty response.", retryable=True)

    try:
        payload: object = json.loads(candidate_json)
    except json.JSONDecodeError as exc:
        safe_err = truncate_output(
            redact_secrets(sanitize_untrusted_text(str(exc)), secrets),
            max_chars=200,
        )
        raise ReviewProviderError(
            f"Review model returned invalid JSON: {safe_err}",
            retryable=False,
        ) from None

    if not isinstance(payload, dict):
        raise ReviewProviderError(
            "Review model response must be a JSON object.",
            retryable=False,
        )

    raw_verdict = payload.get("verdict")
    if not isinstance(raw_verdict, str):
        raise ReviewProviderError("Review response missing string `verdict`.", retryable=False)
    verdict = _VERDICT_MAP.get(raw_verdict.strip().upper())
    if verdict is None:
        safe_verdict = _safe_diagnostic_value(raw_verdict, secrets=secrets)
        raise ReviewProviderError(
            f"Review response returned unsupported `verdict`: {safe_verdict}",
            retryable=False,
        )

    raw_summary = payload.get("summary")
    if not isinstance(raw_summary, str) or not raw_summary.strip():
        raise ReviewProviderError(
            "Review response missing non-empty string `summary`.",
            retryable=False,
        )

    raw_strengths = payload.get("strengths", [])
    if not isinstance(raw_strengths, list):
        raise ReviewProviderError("Review response `strengths` must be a JSON array.")
    strengths: list[str] = []
    for item in raw_strengths[:MAX_STRENGTHS_COUNT]:
        if not isinstance(item, str):
            raise ReviewProviderError("Each item in `strengths` must be a string.")
        cleaned = item.strip()
        if cleaned:
            strengths.append(cleaned)

    raw_findings = payload.get("findings", [])
    if not isinstance(raw_findings, list):
        raise ReviewProviderError("Review response `findings` must be a JSON array.")
    findings: list[ReviewFinding] = []
    for idx, entry in enumerate(raw_findings[:MAX_FINDINGS_COUNT]):
        if not isinstance(entry, dict):
            raise ReviewProviderError(f"Finding #{idx + 1} must be a JSON object.")

        raw_sev = entry.get("severity")
        if not isinstance(raw_sev, str):
            raise ReviewProviderError(f"Finding #{idx + 1} missing string `severity`.")
        severity = _SEVERITY_MAP.get(raw_sev.strip().lower())
        if severity is None:
            safe_sev = _safe_diagnostic_value(raw_sev, secrets=secrets)
            raise ReviewProviderError(
                f"Finding #{idx + 1} returned unsupported `severity`: {safe_sev}"
            )

        title = entry.get("title")
        rationale = entry.get("rationale")
        suggestion = entry.get("suggestion")
        if not isinstance(title, str) or not title.strip():
            raise ReviewProviderError(f"Finding #{idx + 1} missing non-empty `title`.")
        if not isinstance(rationale, str) or not rationale.strip():
            raise ReviewProviderError(f"Finding #{idx + 1} missing non-empty `rationale`.")
        if not isinstance(suggestion, str) or not suggestion.strip():
            raise ReviewProviderError(f"Finding #{idx + 1} missing non-empty `suggestion`.")

        raw_file_path = entry.get("file_path")
        file_path: str | None = None
        if raw_file_path is not None:
            if not isinstance(raw_file_path, str):
                raise ReviewProviderError(f"Finding #{idx + 1} `file_path` must be string or null.")
            file_path = raw_file_path.strip() or None

        raw_line = entry.get("line")
        line: int | None = None
        if raw_line is not None:
            if isinstance(raw_line, bool) or not isinstance(raw_line, int):
                raise ReviewProviderError(f"Finding #{idx + 1} `line` must be integer or null.")
            line = raw_line if raw_line >= 1 else None

        findings.append(
            ReviewFinding(
                severity=severity,
                title=title.strip(),
                rationale=rationale.strip(),
                suggestion=suggestion.strip(),
                file_path=file_path,
                line=line,
            )
        )

    return ReviewResult(
        provider=provider,
        model=model,
        verdict=verdict,
        summary=raw_summary.strip(),
        strengths=tuple(strengths),
        findings=tuple(findings),
        diff_truncated=diff_truncated,
        usage=usage or TokenUsage(),
    )


def _extract_gemini_text_and_usage(
    payload: object,
    *,
    secrets: Iterable[str] = (),
) -> tuple[str, TokenUsage]:
    if not isinstance(payload, dict):
        raise ReviewProviderError(
            "Gemini API returned unexpected non-object JSON payload.",
            retryable=False,
        )

    usage_raw = payload.get("usageMetadata")
    usage = TokenUsage()
    if isinstance(usage_raw, dict):
        usage = TokenUsage(
            input_tokens=_parse_non_negative_int(usage_raw.get("promptTokenCount")),
            output_tokens=_parse_non_negative_int(usage_raw.get("candidatesTokenCount")),
            total_tokens=_parse_non_negative_int(usage_raw.get("totalTokenCount")),
        )

    candidates = payload.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        prompt_feedback = payload.get("promptFeedback")
        if isinstance(prompt_feedback, dict) and prompt_feedback.get("blockReason"):
            reason = truncate_output(
                redact_secrets(
                    sanitize_untrusted_text(str(prompt_feedback["blockReason"])),
                    secrets,
                ),
                max_chars=MAX_DIAGNOSTIC_VALUE_CHARS,
            )
            raise ReviewProviderError(
                f"Gemini API blocked review prompt (blockReason={reason}).",
                retryable=False,
            )
        raise ReviewProviderError(
            "Gemini API response contained no candidates.",
            retryable=True,
        )

    first = candidates[0]
    if not isinstance(first, dict):
        raise ReviewProviderError("Gemini API first candidate is not a JSON object.")

    finish_reason = first.get("finishReason")
    if isinstance(finish_reason, str) and finish_reason not in {"STOP", ""}:
        if finish_reason == "MAX_TOKENS":
            raise ReviewProviderError(
                "Gemini API response was truncated by token limit (finishReason=MAX_TOKENS).",
                retryable=True,
            )
        safe_finish = truncate_output(
            redact_secrets(sanitize_untrusted_text(finish_reason), secrets),
            max_chars=MAX_DIAGNOSTIC_VALUE_CHARS,
        )
        retryable = finish_reason not in _DETERMINISTIC_BLOCK_FINISH_REASONS
        raise ReviewProviderError(
            f"Gemini API terminated response unexpectedly (finishReason={safe_finish}).",
            retryable=retryable,
        )

    content = first.get("content")
    if not isinstance(content, dict):
        safe_finish = _safe_diagnostic_value(finish_reason, secrets=secrets)
        raise ReviewProviderError(
            f"Gemini API candidate missing `content` (finishReason={safe_finish}).",
            retryable=True,
        )

    parts = content.get("parts")
    if not isinstance(parts, list) or not parts:
        raise ReviewProviderError("Gemini API candidate `content.parts` is empty.", retryable=True)

    text_chunks: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            continue
        if part.get("thought") is True:
            continue
        if isinstance(part.get("text"), str):
            text_chunks.append(part["text"])

    combined = "".join(text_chunks).strip()
    if not combined:
        raise ReviewProviderError(
            "Gemini API candidate contained no non-thought text parts.",
            retryable=True,
        )
    return combined, usage


class GeminiReviewProvider:
    """Gemini REST API (`generateContent`) implementation of `ReviewProvider`."""

    def __init__(
        self,
        *,
        api_key: str,
        model: str = DEFAULT_GEMINI_MODEL,
        base_url: str = GEMINI_API_BASE_URL,
        allowed_host: str = GEMINI_API_HOST,
        timeout: float = GEMINI_TIMEOUT_SECONDS,
        max_output_tokens: int = DEFAULT_GEMINI_MAX_OUTPUT_TOKENS,
        thinking_budget: int | None = None,
        temperature: float | None = None,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        cleaned_key = api_key.strip()
        if not cleaned_key:
            raise ValueError("`api_key` must be a non-empty string.")
        if (
            isinstance(timeout, bool)
            or not math.isfinite(timeout)
            or timeout <= 0
            or timeout > MAX_GEMINI_TIMEOUT_SECONDS
        ):
            raise ValueError(
                f"`timeout` must be a finite number in (0, {MAX_GEMINI_TIMEOUT_SECONDS}]."
            )
        if (
            isinstance(max_output_tokens, bool)
            or max_output_tokens < MIN_GEMINI_MAX_OUTPUT_TOKENS
            or max_output_tokens > MAX_GEMINI_MAX_OUTPUT_TOKENS
        ):
            raise ValueError(
                f"`max_output_tokens` must be between {MIN_GEMINI_MAX_OUTPUT_TOKENS} and "
                f"{MAX_GEMINI_MAX_OUTPUT_TOKENS}."
            )
        if thinking_budget is not None and (
            isinstance(thinking_budget, bool)
            or thinking_budget < 0
            or thinking_budget > MAX_GEMINI_THINKING_BUDGET
        ):
            raise ValueError(
                f"`thinking_budget` must be between 0 and {MAX_GEMINI_THINKING_BUDGET}."
            )
        if temperature is not None and (
            isinstance(temperature, bool)
            or not math.isfinite(temperature)
            or temperature < 0.0
            or temperature > 2.0
        ):
            raise ValueError("`temperature` must be a finite number in [0.0, 2.0].")

        self._api_key = cleaned_key
        self._model = _validate_model_name(model)
        self._base_url = _validate_base_url(base_url, allowed_host=allowed_host)
        self._timeout = float(timeout)
        self._max_output_tokens = max_output_tokens
        self._thinking_budget = thinking_budget
        self._temperature = float(temperature) if temperature is not None else None
        self._opener = opener or urllib.request.build_opener(_RefuseAllRedirectsHandler())

    def __repr__(self) -> str:
        return f"GeminiReviewProvider(model={self._model!r}, base_url={self._base_url!r})"

    @property
    def provider_name(self) -> str:
        return "gemini"

    @property
    def model_name(self) -> str:
        return self._model

    def review(self, request: ReviewRequest) -> ReviewResult:
        built = build_adversarial_review_prompt(
            request,
            secrets_to_redact=[self._api_key],
        )
        encoded_model = urllib.parse.quote(self._model, safe="")
        url = f"{self._base_url}/v1beta/models/{encoded_model}:generateContent"

        generation_config: dict[str, object] = {
            "maxOutputTokens": self._max_output_tokens,
            "responseMimeType": "application/json",
            "responseSchema": _GEMINI_REVIEW_RESPONSE_SCHEMA,
        }
        if self._temperature is not None:
            generation_config["temperature"] = self._temperature
        if self._thinking_budget is not None:
            generation_config["thinkingConfig"] = {"thinkingBudget": self._thinking_budget}

        payload: dict[str, object] = {
            "systemInstruction": {
                "parts": [{"text": built.system_prompt}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": built.user_prompt}],
                }
            ],
            "generationConfig": generation_config,
        }
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        http_request = urllib.request.Request(
            url=url,
            data=body_bytes,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": self._api_key,
                "User-Agent": USER_AGENT,
            },
            method="POST",
        )
        secrets_list = [self._api_key]

        try:
            with self._opener.open(http_request, timeout=self._timeout) as response:
                raw_response = _read_bounded_body(response, max_bytes=MAX_GEMINI_RESPONSE_BYTES)
        except ReviewProviderError:
            raise
        except urllib.error.HTTPError as exc:
            try:
                err_body = _read_bounded_body(exc, max_bytes=MAX_GEMINI_ERROR_BYTES)
            except Exception:
                err_body = ""
            safe_detail = redact_secrets(err_body or str(exc.reason), secrets_list).strip()
            retryable = exc.code in {408, 429} or exc.code >= 500
            raise ReviewProviderError(
                f"Gemini API request failed with HTTP {exc.code}: {safe_detail}",
                status_code=exc.code,
                retryable=retryable,
            ) from None
        except urllib.error.URLError as exc:
            safe_reason = redact_secrets(str(exc.reason), secrets_list).strip()
            raise ReviewProviderError(
                f"Gemini API network error: {safe_reason}",
                retryable=True,
            ) from None
        except http.client.HTTPException as exc:
            safe_reason = redact_secrets(str(exc), secrets_list).strip()
            raise ReviewProviderError(
                f"Gemini API HTTP protocol error: {safe_reason}",
                retryable=True,
            ) from None
        except TimeoutError:
            raise ReviewProviderError(
                f"Gemini API request timed out after {self._timeout:.0f}s.",
                retryable=True,
            ) from None
        except OSError as exc:
            safe_reason = redact_secrets(str(exc), secrets_list).strip()
            raise ReviewProviderError(
                f"Gemini API I/O error: {safe_reason}",
                retryable=True,
            ) from None

        try:
            outer_payload: object = json.loads(raw_response)
        except json.JSONDecodeError as exc:
            safe_msg = redact_secrets(str(exc), secrets_list)
            raise ReviewProviderError(
                f"Gemini API returned invalid JSON envelope: {safe_msg}",
                retryable=False,
            ) from None

        model_text, usage = _extract_gemini_text_and_usage(outer_payload, secrets=secrets_list)
        return parse_review_response_json(
            model_text,
            provider=self.provider_name,
            model=self.model_name,
            diff_truncated=built.diff_truncated,
            usage=usage,
            secrets=secrets_list,
        )


class FallbackReviewProvider:
    """Composite ReviewProvider that falls back on retryable or model-not-found (404) errors."""

    def __init__(self, providers: Sequence[ReviewProvider]) -> None:
        if not providers:
            raise ValueError("`providers` must contain at least one ReviewProvider.")
        self._providers: tuple[ReviewProvider, ...] = tuple(providers)

    def __repr__(self) -> str:
        models = ", ".join(p.model_name for p in self._providers)
        return f"FallbackReviewProvider(models=[{models}])"

    @property
    def provider_name(self) -> str:
        return self._providers[0].provider_name

    @property
    def model_name(self) -> str:
        return self._providers[0].model_name

    def review(self, request: ReviewRequest) -> ReviewResult:
        failures: list[str] = []
        last_error: ReviewProviderError | None = None
        for idx, candidate in enumerate(self._providers):
            try:
                return candidate.review(request)
            except ReviewProviderError as exc:
                last_error = exc
                should_fallback = exc.retryable or exc.status_code == 404
                if not should_fallback and idx == 0:
                    raise
                detail = truncate_output(str(exc), max_chars=400)
                failures.append(f"{candidate.model_name}: {detail}")
                if not should_fallback or idx == len(self._providers) - 1:
                    break
        assert last_error is not None
        if len(failures) == 1:
            raise last_error
        combined = truncate_output(" | ".join(failures), max_chars=1_500)
        raise ReviewProviderError(
            f"All review providers failed ({combined})",
            status_code=last_error.status_code,
            retryable=last_error.retryable,
        ) from None
