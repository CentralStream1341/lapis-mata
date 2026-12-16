from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTS_MD = REPO_ROOT / "AGENTS.md"
CODEOWNERS_FILE = REPO_ROOT / ".github" / "CODEOWNERS"
FEATURE_SPEC_FORM = REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "feature_spec.yml"


def _extract_section(markdown_text: str, heading: str) -> str:
    pattern = re.compile(rf"(?m)^## {re.escape(heading)}\s*$")
    match = pattern.search(markdown_text)
    assert match is not None, f"Heading `## {heading}` not found in AGENTS.md"
    start = match.end()
    next_heading = re.search(r"(?m)^## ", markdown_text[start:])
    end = start + next_heading.start() if next_heading is not None else len(markdown_text)
    return markdown_text[start:end]


def _extract_top_level_bullet_block(section_text: str, prefix: str) -> str:
    """Extract a top-level `- <prefix>...` bullet and all its indented child lines."""
    lines = section_text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith(f"- {prefix}"):
            block = [line]
            for follow in lines[idx + 1 :]:
                if follow.startswith("- "):
                    break
                block.append(follow)
            return "\n".join(block)
    raise AssertionError(f"Top-level bullet starting with `- {prefix}` not found")


def _extract_sub_bullet_line(block_text: str, marker: str) -> str:
    """Extract a single indented child bullet line containing `marker`."""
    matches = [
        line.strip()
        for line in block_text.splitlines()
        if line.startswith("  - ") and marker in line
    ]
    assert len(matches) == 1, f"Expected exactly 1 sub-bullet for {marker!r}, found {len(matches)}"
    return matches[0]


def test_subblock_extractor_isolates_scope_from_non_goals() -> None:
    """Ensure a token present only in Scope cannot satisfy a Non-Goals assertion."""
    sample = (
        "- スコープ内:\n"
        "  - **Track A**: フォーク PR へのシークレット非露出\n"
        "- Non-Goals（スコープ外・禁止事項）: 禁止:\n"
        "  - 自動マージ\n"
    )
    scope_block = _extract_top_level_bullet_block(sample, "スコープ内:")
    non_goals_block = _extract_top_level_bullet_block(sample, "Non-Goals")

    assert "フォーク PR" in scope_block
    assert "フォーク PR" not in non_goals_block
    assert "自動マージ" in non_goals_block
    assert "自動マージ" not in scope_block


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
    scope_block = _extract_top_level_bullet_block(scope_section, "スコープ内:")

    track_a = _extract_sub_bullet_line(scope_block, "**Track A")
    for token in (
        "fetch_pending_review",
        "post_review_result",
        "LAPIS_MATA_ROLE",
        "GET /app",
        "TOCTOU",
        "ReviewProvider",
        "GeminiReviewProvider",
        "GEMINI_API_KEY",
        "履歴を上書き消去せず追記",
        "<!-- lapis-mata-review: sha=... -->",
        ".github/workflows/reusable-adversarial-review.yml",
        "最小権限",
        "フォーク PR",
        "差分上限",
        "安全な縮退",
        "Branch Protection",
    ):
        assert token in track_a, f"AGENTS.md Track A missing required contract token: {token}"

    track_b = _extract_sub_bullet_line(scope_block, "**Track B")
    for token in (
        "Reusable Workflow",
        "Template",
        "外部参照",
    ):
        assert token in track_b, f"AGENTS.md Track B missing required contract token: {token}"

    track_c = _extract_sub_bullet_line(scope_block, "**Track C")
    for token in (
        "メトリクス計測境界",
        "非公開ソースコード全文",
        "認証情報",
        "fail-open",
    ):
        assert token in track_c, f"AGENTS.md Track C missing required contract token: {token}"

    existing_foundation = _extract_sub_bullet_line(scope_block, "**既存基盤の維持")
    for token in (
        "inspect_workspace",
        "submit_for_review",
        "validate_decision_table",
        ".github/ISSUE_TEMPLATE/",
        ".agents/skills/",
    ):
        assert token in existing_foundation, (
            f"AGENTS.md existing foundation bullet missing required token: {token}"
        )


def test_agents_md_enforces_phase4_non_goals_and_security_boundaries() -> None:
    content = AGENTS_MD.read_text(encoding="utf-8")
    scope_section = _extract_section(content, "現在のフェーズとスコープ")
    non_goals_block = _extract_top_level_bullet_block(scope_section, "Non-Goals")

    for required_non_goal in (
        "auto-merge",
        "force-push",
        "pull_request_target",
        "フォーク PR",
        "任意シェルコマンド実行",
        "任意検証コマンド実行ランナー",
        "汎用 GitHub API 読み書きラッパー",
        "Template リポジトリへ変換",
        "専用ダッシュボード",
    ):
        assert required_non_goal in non_goals_block, (
            f"AGENTS.md Non-Goals block missing required prohibition: {required_non_goal}"
        )


def test_codeowners_protects_governance_guard_tests() -> None:
    content = CODEOWNERS_FILE.read_text(encoding="utf-8")
    protected_paths = {
        line.split()[0]
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required_path in (
        "/AGENTS.md",
        "/tests/test_phase3_templates_and_skill.py",
        "/tests/test_phase4_rubedo_governance.py",
        "/tests/test_review_queue.py",
    ):
        assert required_path in protected_paths, (
            f".github/CODEOWNERS missing governance protection for: {required_path}"
        )


def test_feature_spec_issue_form_avoids_stale_phase3_hardcoding() -> None:
    content = FEATURE_SPEC_FORM.read_text(encoding="utf-8")
    assert "Phase 3:" not in content
    assert "Phase 4 機能（CI 自動レビュー等）の先回り実装" not in content
    assert "スコープ外" in content
