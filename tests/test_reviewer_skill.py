from __future__ import annotations

import json
import re
from pathlib import Path

from lapis_mata.core import (
    DEFAULT_PULL_REVIEWER_MODEL_LABEL,
    DEFAULT_PULL_REVIEWER_PROVIDER,
    DEFAULT_REVIEW_FETCH_DIFF_CHARS,
    DEFAULT_REVIEW_FETCH_OUTPUT_BYTES,
    DEFAULT_REVIEW_FETCH_OUTPUT_CHARS,
    MAX_REVIEW_FETCH_DIFF_CHARS,
    build_structured_review_result,
    extract_reviewed_sha,
    format_review_comment,
    parse_review_response_json,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
REVIEWER_SKILL_DIR = REPO_ROOT / ".agents" / "skills" / "lapis-mata-reviewer"
REVIEWER_SKILL_FILE = REVIEWER_SKILL_DIR / "SKILL.md"
SCHEMA_REF_FILE = REVIEWER_SKILL_DIR / "references" / "review_output_schema.md"
SETUP_REF_FILE = REVIEWER_SKILL_DIR / "references" / "reviewer_setup.md"
EXECUTION_NOTES_FILE = REVIEWER_SKILL_DIR / "references" / "execution_notes.md"
DEV_SKILL_FILE = REPO_ROOT / ".agents" / "skills" / "lapis-mata-dev" / "SKILL.md"
CODEOWNERS_FILE = REPO_ROOT / ".github" / "CODEOWNERS"

_SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_FENCED_BLOCK_RE = re.compile(r"```[\s\S]*?```")
_JSON_FENCE_RE = re.compile(r"```json\s*\n([\s\S]*?)\n```")


def _parse_frontmatter(markdown_text: str) -> tuple[dict[str, str], str]:
    lines = markdown_text.splitlines()
    assert lines and lines[0].strip() == "---", "SKILL.md must start with YAML frontmatter `---`."
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    assert end_idx is not None, "SKILL.md YAML frontmatter is missing closing `---`."

    meta: dict[str, str] = {}
    for raw in lines[1:end_idx]:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        assert ":" in raw, f"Invalid frontmatter line: {raw!r}"
        key, value = raw.split(":", 1)
        meta[key.strip()] = value.strip().strip('"').strip("'")

    return meta, "\n".join(lines[end_idx + 1 :])


def _assert_relative_links_exist(markdown_file: Path, *, require_links: bool = True) -> None:
    content = _FENCED_BLOCK_RE.sub("", markdown_file.read_text(encoding="utf-8"))
    links = _MARKDOWN_LINK_RE.findall(content)
    if require_links:
        assert links, f"Expected at least one Markdown link in {markdown_file}"
    for target in links:
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean_target = target.split("#", 1)[0]
        resolved = (markdown_file.parent / clean_target).resolve()
        assert resolved.is_file() and resolved.is_relative_to(REPO_ROOT), (
            f"Broken relative link in {markdown_file}: {target!r} -> {resolved}"
        )


def test_lapis_mata_reviewer_skill_frontmatter_rules_and_links() -> None:
    assert REVIEWER_SKILL_FILE.is_file()
    content = REVIEWER_SKILL_FILE.read_text(encoding="utf-8")
    meta, body = _parse_frontmatter(content)

    skill_name = meta.get("name", "")
    assert skill_name == REVIEWER_SKILL_DIR.name == "lapis-mata-reviewer"
    assert _SKILL_NAME_RE.match(skill_name) is not None

    description = meta.get("description", "")
    for token in (
        "fetch_pending_review",
        "post_review_result",
        "LAPIS_MATA_ROLE=reviewer",
        "/schedule",
    ):
        assert token in description, f"SKILL.md description missing required token: {token}"

    for required_token in (
        "fetch_pending_review",
        "post_review_result",
        "LAPIS_MATA_ROLE=reviewer",
        "LAPIS_MATA_ROLE=dev",
        "run_command",
        "submit_for_review",
        "~/.config/lapis-mata/",
        "UNTRUSTED_PR_METADATA",
        "UNTRUSTED_PR_DIFF",
        "UNTRUSTED_PR_TIMELINE_INDEX",
        "UNTRUSTED_PR_DISCUSSION",
        "REPOSITORY_GUIDELINES",
        "list_pr_timeline",
        "fetch_pr_timeline_entry",
        "Discussion since last review",
        f"{DEFAULT_REVIEW_FETCH_DIFF_CHARS:,}",
        "DEFAULT_REVIEW_FETCH_DIFF_CHARS",
        f"{MAX_REVIEW_FETCH_DIFF_CHARS:,}",
        "MAX_REVIEW_FETCH_DIFF_CHARS",
        f"{DEFAULT_REVIEW_FETCH_OUTPUT_CHARS:,}",
        "DEFAULT_REVIEW_FETCH_OUTPUT_CHARS",
        f"{DEFAULT_REVIEW_FETCH_OUTPUT_BYTES:,}",
        "DEFAULT_REVIEW_FETCH_OUTPUT_BYTES",
        "L<行番号>:",
        "must_fix",
        "REQUEST_CHANGES",
        "diff_truncated",
        "stale_head_sha",
        "Remaining queue",
        "/schedule",
        "file_paths",
        "diff_offset",
        "PENDING_PAGE",
        "ruff",
        "mypy",
        "cheat_guard",
    ):
        assert required_token in body, f"Reviewer SKILL.md missing required token: {required_token}"

    setup_text = SETUP_REF_FILE.read_text(encoding="utf-8")
    assert "mcp_config.json" in setup_text
    assert "role=all" in setup_text

    for doc_file in (REVIEWER_SKILL_FILE, SCHEMA_REF_FILE, SETUP_REF_FILE, EXECUTION_NOTES_FILE):
        _assert_relative_links_exist(doc_file)

    dev_skill_text = DEV_SKILL_FILE.read_text(encoding="utf-8")
    assert "lapis-mata-reviewer" in dev_skill_text
    assert "LAPIS_MATA_ROLE=dev" in dev_skill_text


def test_reviewer_schema_reference_json_examples_parse_and_format() -> None:
    assert SCHEMA_REF_FILE.is_file()
    schema_text = SCHEMA_REF_FILE.read_text(encoding="utf-8")
    assert "L<行番号>:" in schema_text
    json_blocks = _JSON_FENCE_RE.findall(schema_text)
    assert len(json_blocks) >= 2

    seen_verdicts: set[str] = set()
    head_sha = "a" * 40
    for block in json_blocks:
        result = parse_review_response_json(
            block,
            provider=DEFAULT_PULL_REVIEWER_PROVIDER,
            model=DEFAULT_PULL_REVIEWER_MODEL_LABEL,
        )
        raw_obj = json.loads(block)
        structured = build_structured_review_result(
            provider=DEFAULT_PULL_REVIEWER_PROVIDER,
            model=DEFAULT_PULL_REVIEWER_MODEL_LABEL,
            verdict=raw_obj["verdict"],
            summary=raw_obj["summary"],
            strengths=raw_obj.get("strengths", []),
            findings=raw_obj.get("findings", []),
        )
        assert structured == result
        seen_verdicts.add(result.verdict)
        comment = format_review_comment(result, head_sha=head_sha, round_number=1)
        assert comment.startswith(f"<!-- lapis-mata-review: sha={head_sha} -->")
        assert extract_reviewed_sha(comment) == head_sha

    assert {"REQUEST_CHANGES", "LGTM"}.issubset(seen_verdicts)


def test_adversarial_review_execution_notes_documents_caveats_and_provider_todo() -> None:
    assert EXECUTION_NOTES_FILE.is_file()
    content = EXECUTION_NOTES_FILE.read_text(encoding="utf-8")
    for required_token in (
        "fetch_pending_review",
        "post_review_result",
        "GitHub Actions",
        "Free",
        "503",
        "reusable-adversarial-review.yml",
        "TODO",
        "ReviewProvider",
    ):
        assert required_token in content, (
            f"Execution notes missing required token: {required_token}"
        )


def test_codeowners_protects_reviewer_skill_guard_test() -> None:
    content = CODEOWNERS_FILE.read_text(encoding="utf-8")
    protected_paths = {
        line.split()[0]
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert "/tests/test_reviewer_skill.py" in protected_paths
