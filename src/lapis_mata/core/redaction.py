import base64
import re
from collections.abc import Iterable
from urllib.parse import quote

MAX_OUTPUT_CHARS: int = 8_000
TRUNCATION_MARKER: str = "\n... [truncated]"
TAIL_TRUNCATION_MARKER: str = "[truncated] ...\n"
REDACTED_PLACEHOLDER: str = "[REDACTED]"

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[psou]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{12,})\b")
_AUTH_HEADER_RE = re.compile(
    r"(Authorization\s*:\s*(?:Basic|Bearer|token)\s+)\S+",
    re.IGNORECASE,
)
_API_KEY_HEADER_RE = re.compile(
    r"((?:x-goog-api-key|x-api-key)\s*:\s*)\S+",
    re.IGNORECASE,
)
_API_KEY_QUERY_RE = re.compile(
    r"([?&]key=)[^&\s\"']+",
    re.IGNORECASE,
)
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")
_URL_CRED_RE = re.compile(
    r"(https?://)[^@\s/]+(@(?:github\.com|api\.github\.com))",
    re.IGNORECASE,
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


def _expand_secret_variants(secrets: Iterable[str]) -> list[str]:
    variants: set[str] = set()
    for raw in secrets:
        cleaned = raw.strip()
        if not cleaned:
            continue
        variants.add(cleaned)
        if raw != cleaned:
            variants.add(raw)
        url_encoded = quote(cleaned, safe="")
        if url_encoded != cleaned:
            variants.add(url_encoded)
        for candidate in (
            f"x-access-token:{cleaned}",
            f":{cleaned}",
            cleaned,
        ):
            encoded = base64.b64encode(candidate.encode("utf-8")).decode("ascii")
            if len(encoded) >= 8:
                variants.add(encoded)
    return sorted(variants, key=len, reverse=True)


def redact_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    """Redact known secrets, their encoded variants, and generic credential patterns."""
    if not text:
        return text

    sanitized = text
    for secret in _expand_secret_variants(secrets):
        if secret in sanitized:
            sanitized = sanitized.replace(secret, REDACTED_PLACEHOLDER)

    sanitized = _PEM_PRIVATE_KEY_RE.sub(REDACTED_PLACEHOLDER, sanitized)
    sanitized = _AUTH_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", sanitized)
    sanitized = _API_KEY_HEADER_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", sanitized)
    sanitized = _API_KEY_QUERY_RE.sub(rf"\1{REDACTED_PLACEHOLDER}", sanitized)
    sanitized = _URL_CRED_RE.sub(rf"\1{REDACTED_PLACEHOLDER}\2", sanitized)
    sanitized = _GITHUB_TOKEN_RE.sub(REDACTED_PLACEHOLDER, sanitized)
    sanitized = _GOOGLE_API_KEY_RE.sub(REDACTED_PLACEHOLDER, sanitized)
    sanitized = _JWT_RE.sub(REDACTED_PLACEHOLDER, sanitized)
    return sanitized


def truncate_output(
    text: str,
    max_chars: int = MAX_OUTPUT_CHARS,
    *,
    keep_tail: bool = False,
) -> str:
    """Truncate text to at most ``max_chars`` characters (head or tail preserved)."""
    if len(text) <= max_chars:
        return text
    if keep_tail:
        if max_chars <= len(TAIL_TRUNCATION_MARKER):
            return text[-max(0, max_chars) :] if max_chars > 0 else ""
        keep_len = max_chars - len(TAIL_TRUNCATION_MARKER)
        return f"{TAIL_TRUNCATION_MARKER}{text[-keep_len:]}"

    if max_chars <= len(TRUNCATION_MARKER):
        return text[: max(0, max_chars)]
    cutoff = max_chars - len(TRUNCATION_MARKER)
    return f"{text[:cutoff]}{TRUNCATION_MARKER}"


def format_error(
    message: str,
    next_step: str,
    *,
    detail: str | None = None,
    secrets: Iterable[str] = (),
    keep_tail: bool = False,
    max_chars: int = MAX_OUTPUT_CHARS,
) -> str:
    """Format a redacted, actionable ERROR response preserving Next step under max_chars."""
    safe_message = redact_secrets(message, secrets)
    safe_next_step = redact_secrets(next_step, secrets)
    cleaned_detail = redact_secrets(detail.strip(), secrets) if detail else ""

    prefix = "ERROR: "
    suffix = f"\nNext step: {safe_next_step}"

    if cleaned_detail:
        detail_label = "\nDetail: "
        fixed_len = len(prefix) + len(detail_label) + len(suffix)
        remaining = max(0, max_chars - fixed_len)
        if len(safe_message) + len(cleaned_detail) > remaining:
            msg_budget = min(len(safe_message), max(0, remaining // 2))
            truncated_msg = truncate_output(safe_message, msg_budget, keep_tail=False)
            detail_budget = max(0, remaining - len(truncated_msg))
            truncated_detail = truncate_output(
                cleaned_detail,
                detail_budget,
                keep_tail=keep_tail,
            )
            return f"{prefix}{truncated_msg}{detail_label}{truncated_detail}{suffix}"
        return f"{prefix}{safe_message}{detail_label}{cleaned_detail}{suffix}"

    fixed_len = len(prefix) + len(suffix)
    remaining = max(0, max_chars - fixed_len)
    truncated_msg = truncate_output(safe_message, remaining, keep_tail=False)
    return f"{prefix}{truncated_msg}{suffix}"
