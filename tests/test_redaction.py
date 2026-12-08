import base64
from urllib.parse import quote

from lapis_mata.core.redaction import (
    MAX_OUTPUT_CHARS,
    REDACTED_PLACEHOLDER,
    TAIL_TRUNCATION_MARKER,
    format_error,
    redact_secrets,
    truncate_output,
)


def test_redact_secrets_masks_raw_encoded_base64_and_generic_patterns() -> None:
    secret = "tok+with/special=chars_12345"
    url_enc = quote(secret, safe="")
    b64_git = base64.b64encode(f"x-access-token:{secret}".encode()).decode("ascii")
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
    fake_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxMjM0NSJ9.signature_segment_value"
    raw_text = (
        f"raw={secret}\n"
        f"url={url_enc}\n"
        f"b64={b64_git}\n"
        f"pat=github_pat_11ABCDEF1234567890_xyz\n"
        f"ghp=ghp_1234567890abcdef1234\n"
        f"ghs=ghs_1234567890abcdef\n"
        f"hdr_bearer=Authorization: Bearer super_secret_header_token\n"
        f"hdr_basic=Authorization: Basic c2VjcmV0X2Jhc2ljX3Rva2Vu\n"
        f"hdr_token=Authorization: token ghp_legacy_token_999999\n"
        f"urlcred=https://x-access-token:leaked@github.com/o/r.git\n"
        f"jwt={fake_jwt}\n"
        f"pem={pem}\n"
    )

    cleaned = redact_secrets(raw_text, [secret])

    assert secret not in cleaned
    assert url_enc not in cleaned
    assert b64_git not in cleaned
    assert "github_pat_" not in cleaned
    assert "ghp_1234567890" not in cleaned
    assert "ghs_1234567890" not in cleaned
    assert "super_secret_header_token" not in cleaned
    assert "c2VjcmV0X2Jhc2ljX3Rva2Vu" not in cleaned
    assert "ghp_legacy_token_999999" not in cleaned
    assert "x-access-token:leaked" not in cleaned
    assert fake_jwt not in cleaned
    assert "MIIEowIBAAKCAQEAtest" not in cleaned
    assert REDACTED_PLACEHOLDER in cleaned

    # Blank/whitespace secrets must never corrupt normal text.
    normal = "Workspace: /workspaces/lapis-mata (clean)"
    assert redact_secrets(normal, ["", "   ", "\n"]) == normal


def test_format_error_keep_tail_preserves_tail_next_step_and_redacts() -> None:
    secret = "ghs_secretTokenValue999999"
    huge_detail = (
        "early noise " * 800
    ) + f"\nFAILED tests/test_demo.py::test_x token={secret}\n=== 1 failed ==="

    formatted = format_error(
        f"Verification failed with {secret}",
        "Fix the failing test and retry.",
        detail=huge_detail,
        secrets=[secret],
        keep_tail=True,
    )

    assert len(formatted) <= MAX_OUTPUT_CHARS
    assert secret not in formatted
    assert formatted.startswith("ERROR:")
    assert TAIL_TRUNCATION_MARKER in formatted
    assert "=== 1 failed ===" in formatted
    assert formatted.endswith("\nNext step: Fix the failing test and retry.")

    # Also test keep_tail=False and secret redaction inside next_step.
    head_formatted = format_error(
        "Operation failed",
        f"Do not expose {secret} in next step.",
        detail="HEAD_MARKER " + ("x" * (MAX_OUTPUT_CHARS + 500)),
        secrets=[secret],
        keep_tail=False,
    )
    assert len(head_formatted) <= MAX_OUTPUT_CHARS
    assert secret not in head_formatted
    assert "HEAD_MARKER" in head_formatted
    assert "\nNext step: Do not expose [REDACTED] in next step." in head_formatted


def test_truncate_output_handles_head_and_tail_small_budgets() -> None:
    assert truncate_output("abcdef", 10, keep_tail=True) == "abcdef"
    assert truncate_output("abcdef", 3, keep_tail=True) == "def"
    assert truncate_output("abcdef", 3, keep_tail=False) == "abc"


def test_redact_secrets_masks_google_api_key_headers_and_query_params() -> None:
    fake_google_key = "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz0123456"
    raw = (
        f"header=x-goog-api-key: {fake_google_key}\n"
        "other=x-api-key: sk_live_custom_header_value_999\n"
        f"url=https://generativelanguage.googleapis.com/v1beta/models?key={fake_google_key}&alt=json\n"
        f"bare={fake_google_key}\n"
    )
    cleaned = redact_secrets(raw)

    assert fake_google_key not in cleaned
    assert "sk_live_custom_header_value_999" not in cleaned
    assert "x-goog-api-key: [REDACTED]" in cleaned
    assert "x-api-key: [REDACTED]" in cleaned
    assert "?key=[REDACTED]&alt=json" in cleaned
