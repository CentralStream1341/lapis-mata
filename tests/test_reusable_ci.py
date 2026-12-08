from __future__ import annotations

import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

from lapis_mata.core import (
    load_decision_table_file,
    load_pytest_cases,
    validate_decision_table_spec,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
REUSABLE_PYTHON_CI = WORKFLOWS_DIR / "reusable-python-ci.yml"
REUSABLE_CHEAT_GUARD = WORKFLOWS_DIR / "reusable-cheat-guard.yml"
CORE_CI_WORKFLOW = WORKFLOWS_DIR / "ci.yml"
CODEOWNERS_FILE = REPO_ROOT / ".github" / "CODEOWNERS"

TEMPLATE_ROOT = REPO_ROOT / "docs" / "template-repo"
TEMPLATE_FILES_ROOT = TEMPLATE_ROOT / "files"
TEMPLATE_CI = TEMPLATE_FILES_ROOT / ".github" / "workflows" / "ci.yml"
TEMPLATE_ADVERSARIAL_REVIEW = (
    TEMPLATE_FILES_ROOT / ".github" / "workflows" / "adversarial-review.yml"
)

AGGREGATOR_SPEC_REL_PATH = "specs/reusable_ci_aggregator_gate.json"
_AGG_ARGNAMES, _AGG_CASES, _AGG_IDS = load_pytest_cases(
    AGGREGATOR_SPEC_REL_PATH,
    cwd=REPO_ROOT,
)

_REUSABLE_USE_RE = re.compile(
    r"uses:\s*CentralStream1341/lapis-mata/(\.github/workflows/[A-Za-z0-9._-]+\.yml)@([^\s]+)"
)


def _extract_run_blocks(yaml_text: str) -> list[str]:
    """Extract all `run:` step command strings (inline and block scalars) from a workflow YAML."""
    lines = yaml_text.splitlines()
    blocks: list[str] = []
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        match = re.match(r"^(\s*)run:\s*(.*)$", line)
        if match:
            indent = len(match.group(1))
            rest = match.group(2).strip()
            if rest in {"|", ">", "|-", ">-"}:
                collected: list[str] = []
                idx += 1
                while idx < len(lines):
                    nxt = lines[idx]
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip(" "))) <= indent:
                        break
                    collected.append(nxt)
                    idx += 1
                blocks.append(textwrap.dedent("\n".join(collected)).strip())
                continue
            blocks.append(rest)
        idx += 1
    return blocks


# ---------------------------------------------------------------------------
# 1. CI Aggregator Decision Table & Real Shell Gate Verification
# ---------------------------------------------------------------------------


def test_ci_aggregator_decision_table_passes_validation() -> None:
    spec = load_decision_table_file(REPO_ROOT, AGGREGATOR_SPEC_REL_PATH)
    report = validate_decision_table_spec(spec)
    assert report.passed is True
    assert not report.gaps
    assert not report.contradictions
    assert not report.redundant_overlaps
    assert not report.shadowed_rules
    assert not report.unsatisfiable_rules
    assert len(_AGG_CASES) == 12


@pytest.mark.parametrize(_AGG_ARGNAMES, _AGG_CASES, ids=_AGG_IDS)
def test_ci_aggregator_shell_gate_matches_decision_table(
    event_type: str,
    quality_gate: str,
    cheat_guard: str,
    expected: dict[str, object],
) -> None:
    core_blocks = _extract_run_blocks(CORE_CI_WORKFLOW.read_text(encoding="utf-8"))
    template_blocks = _extract_run_blocks(TEMPLATE_CI.read_text(encoding="utf-8"))
    assert len(core_blocks) == 1
    assert template_blocks == core_blocks

    mapped_quality = "success" if quality_gate == "success" else "failure"
    mapped_cheat = "failure" if cheat_guard == "failed" else cheat_guard
    env = {
        "PATH": os.environ.get("PATH", ""),
        "EVENT_NAME": event_type,
        "QUALITY_GATE_RESULT": mapped_quality,
        "CHEAT_GUARD_RESULT": mapped_cheat,
    }
    completed = subprocess.run(
        ["bash", "-c", core_blocks[0]],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    assert (completed.returncode == 0) is expected["ci_pass"], (
        f"Unexpected CI gate exit={completed.returncode} for "
        f"({event_type}, {quality_gate}, {cheat_guard}): "
        f"stdout={completed.stdout!r}, stderr={completed.stderr!r}"
    )


# ---------------------------------------------------------------------------
# 2. Reusable Python CI & Cheat-Diff Guard Workflow Security Contracts
# ---------------------------------------------------------------------------


def test_reusable_python_ci_workflow_enforces_fixed_interfaces_and_security() -> None:
    assert REUSABLE_PYTHON_CI.is_file()
    content = REUSABLE_PYTHON_CI.read_text(encoding="utf-8")
    assert "\t" not in content

    assert "workflow_call:" in content
    assert "pull_request_target" not in content
    assert "contents: read" in content
    assert "contents: write" not in content
    assert "pull-requests: write" not in content
    assert "write-all" not in content
    assert "concurrency:" in content
    assert "cancel-in-progress: true" in content
    assert "persist-credentials: false" in content
    assert "timeout-minutes:" in content
    assert 'LAPIS_MATA_CHECK_ACTIVE: "1"' in content

    # Non-Goal: must NOT expose an arbitrary shell command runner input.
    assert "check_command" not in content
    assert "check_interface:" in content

    run_blocks = _extract_run_blocks(content)
    assert len(run_blocks) == 1
    for block in run_blocks:
        assert "${{" not in block, f"Unsafe GitHub expression in run block:\n{block}"


@pytest.mark.parametrize(
    ("python_version", "check_interface", "working_dir", "expected_error"),
    [
        ("3.14; rm -rf /", "poe", ".", "Invalid python_version"),
        ("3.14", "bash -c evil", ".", "check_interface must be"),
        ("3.14", "poe", "/etc", "working_directory must be a safe repo-relative path"),
        ("3.14", "poe", "../outside", "working_directory must be a safe repo-relative path"),
        ("3.14", "poe", "a;id", "working_directory must be a safe repo-relative path"),
        ("3.14", "poe", "nonexistent-subdir", "working_directory does not exist"),
    ],
)
def test_reusable_python_ci_rejects_malicious_inputs_before_running_uv(
    tmp_path: Path,
    python_version: str,
    check_interface: str,
    working_dir: str,
    expected_error: str,
) -> None:
    run_block = _extract_run_blocks(REUSABLE_PYTHON_CI.read_text(encoding="utf-8"))[0]
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHON_VERSION": python_version,
        "CHECK_INTERFACE": check_interface,
        "WORKING_DIR": working_dir,
        "LAPIS_MATA_CHECK_ACTIVE": "1",
    }
    completed = subprocess.run(
        ["bash", "-c", run_block],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    assert completed.returncode == 2
    assert expected_error in completed.stderr


def test_reusable_cheat_guard_workflow_enforces_pinned_core_and_read_only_target() -> None:
    assert REUSABLE_CHEAT_GUARD.is_file()
    content = REUSABLE_CHEAT_GUARD.read_text(encoding="utf-8")
    assert "\t" not in content

    assert "workflow_call:" in content
    assert "pull_request_target" not in content
    assert "contents: read" in content
    assert "contents: write" not in content
    assert "pull-requests: write" not in content
    assert "if: github.event_name == 'pull_request'" in content
    assert "concurrency:" in content
    assert "cancel-in-progress: true" in content
    assert "timeout-minutes:" in content

    # core_ref must be required (no floating main fallback) and target-repo code never executed.
    assert "core_ref:" in content
    assert "required: true" in content
    assert "|| 'main'" not in content
    assert "uv sync" not in content
    assert '--repo-root "$GITHUB_WORKSPACE/target-repo"' in content

    checkout_count = content.count("uses: actions/checkout@")
    assert checkout_count == 2
    assert content.count("persist-credentials: false") == checkout_count

    run_blocks = _extract_run_blocks(content)
    assert len(run_blocks) == 1
    for block in run_blocks:
        assert "${{" not in block, f"Unsafe GitHub expression in run block:\n{block}"


# ---------------------------------------------------------------------------
# 3. Core ci.yml & Thin Template Repository Blueprint Consistency
# ---------------------------------------------------------------------------


def test_core_ci_workflow_calls_reusable_workflows_and_preserves_ci_check_name() -> None:
    content = CORE_CI_WORKFLOW.read_text(encoding="utf-8")
    assert "\t" not in content
    assert "pull_request_target" not in content
    assert "uses: ./.github/workflows/reusable-python-ci.yml" in content
    assert "uses: ./.github/workflows/reusable-cheat-guard.yml" in content
    assert "core_ref: ${{ github.event.pull_request.base.sha || github.sha }}" in content
    assert "name: ci" in content
    assert "if: always()" in content
    for block in _extract_run_blocks(content):
        assert "${{" not in block


def test_thin_template_blueprint_pins_existing_core_reusable_workflows_safely() -> None:
    assert (TEMPLATE_ROOT / "README.md").is_file()
    assert (TEMPLATE_FILES_ROOT / ".github" / "CODEOWNERS").is_file()
    assert (TEMPLATE_FILES_ROOT / "AGENTS.md").is_file()
    assert TEMPLATE_CI.is_file()
    assert TEMPLATE_ADVERSARIAL_REVIEW.is_file()

    readme = (TEMPLATE_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Core リポジトリ" in readme
    assert "Template repository" in readme
    assert "Branch Protection" in readme

    referenced_workflows: set[str] = set()
    for wf_path in (TEMPLATE_CI, TEMPLATE_ADVERSARIAL_REVIEW):
        text = wf_path.read_text(encoding="utf-8")
        assert "\t" not in text
        assert "pull_request_target" not in text
        assert "secrets: inherit" not in text
        for block in _extract_run_blocks(text):
            assert "${{" not in block

        matches = _REUSABLE_USE_RE.findall(text)
        assert matches, f"Expected pinned CentralStream1341/lapis-mata reusable call in {wf_path}"
        for rel_wf, pinned_ref in matches:
            assert pinned_ref == "<LAPIS_MATA_CORE_REF>", (
                f"Template workflow must use explicit pinned placeholder, got @{pinned_ref}"
            )
            assert (REPO_ROOT / rel_wf).is_file(), (
                f"Template references nonexistent Core workflow: {rel_wf}"
            )
            referenced_workflows.add(rel_wf)

    assert referenced_workflows == {
        ".github/workflows/reusable-python-ci.yml",
        ".github/workflows/reusable-cheat-guard.yml",
        ".github/workflows/reusable-adversarial-review.yml",
    }

    # Template adversarial-review.yml must keep fork/draft gate, explicit secret, and pinned ref.
    adv_text = TEMPLATE_ADVERSARIAL_REVIEW.read_text(encoding="utf-8")
    assert 'core_ref: "<LAPIS_MATA_CORE_REF>"' in adv_text
    assert "github.event.pull_request.head.repo.full_name == github.repository" in adv_text
    assert "!github.event.pull_request.draft" in adv_text
    assert "GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}" in adv_text


def test_codeowners_protects_reusable_ci_specs_template_docs_and_tests() -> None:
    content = CODEOWNERS_FILE.read_text(encoding="utf-8")
    protected = {
        line.split()[0]
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in (
        "/.github/",
        "/specs/",
        "/docs/template-repo/",
        "/tests/test_reusable_ci.py",
    ):
        assert required in protected, f".github/CODEOWNERS missing protection for: {required}"
