from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTS_MD = REPO_ROOT / "AGENTS.md"


def _extract_section(markdown_text: str, heading: str) -> str:
    pattern = re.compile(rf"(?m)^## {re.escape(heading)}\s*$")
    match = pattern.search(markdown_text)
    assert match is not None, f"Heading `## {heading}` not found in AGENTS.md"
    start = match.end()
    next_heading = re.search(r"(?m)^## ", markdown_text[start:])
    end = start + next_heading.start() if next_heading is not None else len(markdown_text)
    return markdown_text[start:end]


def test_agents_md_declares_phase4_rubedo_as_current_phase() -> None:
    content = AGENTS_MD.read_text(encoding="utf-8")
    scope_section = _extract_section(content, "現在のフェーズとスコープ")

    current_phase_lines = [
        line.strip() for line in scope_section.splitlines() if "現在のフェーズ:" in line
    ]
    assert len(current_phase_lines) == 1, "Expected exactly one `現在のフェーズ:` declaration"
    phase_line = current_phase_lines[0]
    assert "Phase 4" in phase_line
    assert "Rubedo" in phase_line
    assert "Phase 3" not in phase_line
    assert "Citrinitas" not in phase_line


def test_agents_md_defines_phase4_tracks_and_audit_log_contract() -> None:
    content = AGENTS_MD.read_text(encoding="utf-8")
    scope_section = _extract_section(content, "現在のフェーズとスコープ")

    for required_token in (
        "Track A",
        "ReviewProvider",
        "GeminiReviewProvider",
        "GEMINI_API_KEY",
        "<!-- lapis-mata-review: sha=... -->",
        ".github/workflows/reusable-adversarial-review.yml",
        "Track B",
        "Reusable Workflow",
        "Template",
        "Track C",
        "メトリクス計測境界",
        "inspect_workspace",
        "submit_for_review",
        "validate_decision_table",
    ):
        assert required_token in scope_section, (
            f"AGENTS.md Phase 4 scope section missing required token: {required_token}"
        )


def test_agents_md_enforces_phase4_non_goals_and_security_boundaries() -> None:
    content = AGENTS_MD.read_text(encoding="utf-8")
    scope_section = _extract_section(content, "現在のフェーズとスコープ")

    for required_non_goal in (
        "Non-Goals",
        "auto-merge",
        "force-push",
        "pull_request_target",
        "フォーク PR",
        "任意シェルコマンド実行",
        "Template リポジトリへ変換",
    ):
        assert required_non_goal in scope_section, (
            f"AGENTS.md Phase 4 scope section missing required Non-Goal: {required_non_goal}"
        )
