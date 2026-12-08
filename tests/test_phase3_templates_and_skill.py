from __future__ import annotations

import re
import textwrap
from pathlib import Path

from lapis_mata.core import (
    generate_test_cases,
    parse_decision_table_json,
    validate_decision_table_spec,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
ISSUE_TEMPLATE_DIR = REPO_ROOT / ".github" / "ISSUE_TEMPLATE"
SKILL_DIR = REPO_ROOT / ".agents" / "skills" / "lapis-mata-dev"
SKILL_FILE = SKILL_DIR / "SKILL.md"
PR_TEMPLATE_FILE = SKILL_DIR / "references" / "pr_template.md"
AGENTS_MD = REPO_ROOT / "AGENTS.md"

_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _extract_yaml_block_scalar(text: str, marker_line: str) -> str:
    """Extract a YAML literal block scalar (`|`) following the exact marker line."""
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == marker_line.strip():
            marker_indent = len(line) - len(line.lstrip(" "))
            block_lines: list[str] = []
            for follow in lines[idx + 1 :]:
                if not follow.strip():
                    block_lines.append("")
                    continue
                indent = len(follow) - len(follow.lstrip(" "))
                if indent <= marker_indent:
                    break
                block_lines.append(follow)
            return textwrap.dedent("\n".join(block_lines)).strip()
    raise AssertionError(f"YAML block marker not found: {marker_line!r}")


def _extract_section_by_id(text: str, item_id: str) -> str:
    """Slice a single GitHub Issue Form body item containing `id: <item_id>`."""
    chunks = re.split(r"(?m)^  - type: ", text)
    for chunk in chunks[1:]:
        if re.search(rf"(?m)^    id:\s*{re.escape(item_id)}\s*$", chunk):
            return "  - type: " + chunk
    raise AssertionError(f"Issue form item with id={item_id!r} not found")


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

    body = "\n".join(lines[end_idx + 1 :])
    return meta, body


def test_issue_template_config_enables_blank_issues() -> None:
    config_path = ISSUE_TEMPLATE_DIR / "config.yml"
    assert config_path.is_file()
    content = config_path.read_text(encoding="utf-8")
    assert "\t" not in content
    non_comment_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "blank_issues_enabled: true" in non_comment_lines


def test_feature_spec_issue_form_structure_and_valid_json_skeleton() -> None:
    form_path = ISSUE_TEMPLATE_DIR / "feature_spec.yml"
    assert form_path.is_file()
    content = form_path.read_text(encoding="utf-8")
    assert "\t" not in content

    for top_key in ("name:", "description:", "title:", "body:"):
        assert re.search(rf"(?m)^{re.escape(top_key)}", content), f"Missing top-level {top_key}"

    for required_id in (
        "summary",
        "non_goals",
        "decision_table",
        "open_questions",
        "acceptance_criteria",
        "entry_checklist",
    ):
        _extract_section_by_id(content, required_id)

    non_goals_section = _extract_section_by_id(content, "non_goals")
    assert "required: true" in non_goals_section

    acceptance_section = _extract_section_by_id(content, "acceptance_criteria")
    assert acceptance_section.startswith("  - type: textarea")
    assert "validate_decision_table" in acceptance_section
    assert "uv run poe check" in acceptance_section

    decision_section = _extract_section_by_id(content, "decision_table")
    assert "render: json" in decision_section
    skeleton_json = _extract_yaml_block_scalar(decision_section, "placeholder: |")

    spec = parse_decision_table_json(skeleton_json)
    report = validate_decision_table_spec(spec)
    assert report.passed is True
    assert not report.gaps
    assert not report.contradictions
    assert not report.redundant_overlaps
    assert not report.shadowed_rules
    assert not report.unsatisfiable_rules

    cases = generate_test_cases(spec)
    covered_rule_ids = {case.rule_id for case in cases}
    assert covered_rule_ids == {rule.rule_id for rule in spec.rules}


def test_lapis_mata_dev_skill_frontmatter_content_and_links() -> None:
    assert SKILL_FILE.is_file()
    content = SKILL_FILE.read_text(encoding="utf-8")
    meta, body = _parse_frontmatter(content)

    skill_name = meta.get("name", "")
    assert skill_name == SKILL_DIR.name
    assert _SKILL_NAME_RE.match(skill_name) is not None

    description = meta.get("description", "")
    assert len(description) >= 20
    assert "validate_decision_table" in description
    assert "submit_for_review" in description

    # Exclusive input contract for validate_decision_table promised in PR 4 review
    for required_token in (
        "table_json",
        "table_path",
        "cwd",
        "uv run poe check",
        "inspect_workspace",
        "submit_for_review",
        "Non-Goals",
        "CODEOWNERS",
    ):
        assert required_token in body, f"SKILL.md body missing required token: {required_token}"

    links = _MARKDOWN_LINK_RE.findall(body)
    assert links, "SKILL.md should link to its reference/rule files."
    for target in links:
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean_target = target.split("#", 1)[0]
        resolved = (SKILL_FILE.parent / clean_target).resolve()
        assert resolved.is_file(), f"Broken relative link in SKILL.md: {target!r} -> {resolved}"


def test_pr_template_reference_has_required_sections() -> None:
    assert PR_TEMPLATE_FILE.is_file()
    content = PR_TEMPLATE_FILE.read_text(encoding="utf-8")
    for token in (
        "submit_for_review",
        "Non-Goals",
        "validate_decision_table",
        "uv run poe check",
        "CODEOWNERS",
    ):
        assert token in content


def test_agents_md_retains_core_invariants_in_japanese() -> None:
    assert AGENTS_MD.is_file()
    content = AGENTS_MD.read_text(encoding="utf-8")
    for token in (
        "Phase 3",
        "validate_decision_table",
        "inspect_workspace",
        "submit_for_review",
        "subprocess.run",
        "redact_secrets()",
        "LAPIS_MATA_CHECK_ACTIVE=1",
        "uv run poe check",
        "CODEOWNERS",
        ".github/cheat_guard_allowlist.toml",
    ):
        assert token in content, f"AGENTS.md missing required invariant token: {token}"
