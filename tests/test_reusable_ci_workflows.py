from __future__ import annotations

import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

from lapis_mata.core import (
    generate_test_cases,
    parse_decision_table_json,
    validate_decision_table_spec,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
REUSABLE_CHEAT_GUARD = REPO_ROOT / ".github" / "workflows" / "reusable-cheat-guard.yml"
REUSABLE_PYTHON_CI = REPO_ROOT / ".github" / "workflows" / "reusable-python-ci.yml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
CI_GATE_SPEC = REPO_ROOT / "specs" / "ci_aggregator_gate_policy.json"
CODEOWNERS_FILE = REPO_ROOT / ".github" / "CODEOWNERS"

VALID_SHA = "0123456789abcdef0123456789abcdef01234567"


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
                blocks.append(textwrap.dedent("\n".join(collected)))
                continue
            blocks.append(rest)
        idx += 1
    return blocks


def _extract_step_run_block(yaml_text: str, step_name: str) -> str:
    """Extract the `run: |` script body for the step matching `name: <step_name>`."""
    lines = yaml_text.splitlines()
    step_pattern = re.compile(rf"^(\s*)- name:\s*{re.escape(step_name)}\s*$")
    for idx, line in enumerate(lines):
        match = step_pattern.match(line)
        if match is None:
            continue
        step_indent = len(match.group(1))
        scan = idx + 1
        while scan < len(lines):
            cur = lines[scan]
            if cur.strip() and (len(cur) - len(cur.lstrip(" "))) <= step_indent:
                break
            run_match = re.match(r"^(\s*)run:\s*\|\s*$", cur)
            if run_match is not None:
                run_indent = len(run_match.group(1))
                body_lines: list[str] = []
                scan += 1
                while scan < len(lines):
                    nxt = lines[scan]
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip(" "))) <= run_indent:
                        break
                    body_lines.append(nxt)
                    scan += 1
                return textwrap.dedent("\n".join(body_lines))
            scan += 1
    raise AssertionError(f"Step `run: |` block not found for step name: {step_name!r}")


def _run_bash_snippet(
    script: str,
    env_vars: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    base_env.update(env_vars)
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script],
        cwd=REPO_ROOT,
        env=base_env,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )


def test_reusable_cheat_guard_workflow_security_and_structure() -> None:
    content = REUSABLE_CHEAT_GUARD.read_text(encoding="utf-8")
    assert "\t" not in content

    # Trigger must be workflow_call only.
    on_match = re.search(r"(?ms)^on\s*:.*?(?=^\S|\Z)", content)
    assert on_match is not None
    on_block = on_match.group(0)
    assert "workflow_call:" in on_block
    assert re.search(r"\bpull_request\b", on_block) is None
    assert re.search(r"\bpush\b", on_block) is None

    # Minimal read-only permissions and zero secrets.
    assert "contents: read" in content
    assert "write" not in content.lower().split("permissions:")[-1].split("jobs:")[0]
    assert "secrets:" not in content
    assert "write-all" not in content
    assert "timeout-minutes: 10" in content
    assert "lapis-mata-cheat-guard-" in content
    assert "cancel-in-progress: true" in content

    # Pinned core_ref required; two-step isolated checkout with no persisted credentials.
    assert "core_ref:" in content
    assert "required: true" in content
    assert "path: target-repo" in content
    assert "fetch-depth: 0" in content
    assert "path: lapis-mata-core" in content
    assert "ref: ${{ steps.validate.outputs.checkout_ref }}" in content
    checkout_count = content.count("uses: actions/checkout@")
    assert checkout_count >= 2
    assert content.count("persist-credentials: false") == checkout_count

    # Must run Core script without uv sync or target repo config interference.
    assert "UV_NO_CONFIG=1 uv python install" in content
    assert "UV_NO_CONFIG=1 uv python find --no-project" in content
    assert "uv sync" not in content
    assert '--repo-root="$GITHUB_WORKSPACE/target-repo"' in content
    assert '--allowlist-path="$GUARD_ALLOWLIST_PATH"' in content
    assert '--monitored-prefixes="$GUARD_MONITORED_PREFIXES"' in content
    assert '--tests-prefix="$GUARD_TESTS_PREFIX"' in content

    # Zero GitHub expression interpolation inside run blocks.
    run_blocks = _extract_run_blocks(content)
    assert len(run_blocks) >= 2
    for block in run_blocks:
        assert "${{" not in block, f"Unsafe GitHub expression in run block:\n{block}"


def test_reusable_python_ci_workflow_security_and_structure() -> None:
    content = REUSABLE_PYTHON_CI.read_text(encoding="utf-8")
    assert "\t" not in content

    on_match = re.search(r"(?ms)^on\s*:.*?(?=^\S|\Z)", content)
    assert on_match is not None
    on_block = on_match.group(0)
    assert "workflow_call:" in on_block
    assert re.search(r"\bpull_request\b", on_block) is None
    assert re.search(r"\bpush\b", on_block) is None

    # Minimal read-only permissions, no secrets, no arbitrary command inputs.
    assert "contents: read" in content
    assert "write" not in content.lower().split("permissions:")[-1].split("jobs:")[0]
    assert "secrets:" not in content
    assert "write-all" not in content
    assert "timeout-minutes: 15" in content
    assert "lapis-mata-python-ci-" in content
    assert "${{ inputs.python_version }}" in content
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in content
    assert "check_command" not in on_block
    assert "check_profile" not in on_block
    assert "command:" not in on_block

    checkout_count = content.count("uses: actions/checkout@")
    assert checkout_count == 1
    assert content.count("persist-credentials: false") == checkout_count

    assert 'uv python install "$PYTHON_VERSION"' in content
    assert 'uv sync --locked --python "$PYTHON_VERSION"' in content
    assert 'uv run --no-sync --python "$PYTHON_VERSION" poe check' in content

    run_blocks = _extract_run_blocks(content)
    assert len(run_blocks) >= 4
    for block in run_blocks:
        assert "${{" not in block, f"Unsafe GitHub expression in run block:\n{block}"


def test_ci_workflow_dogfoods_reusable_workflows_safely() -> None:
    content = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "\t" not in content
    assert "permissions:\n  contents: read" in content
    assert "cancel-in-progress: ${{ github.event_name == 'pull_request' }}" in content
    assert "uses: ./.github/workflows/reusable-python-ci.yml" in content
    assert "uses: ./.github/workflows/reusable-cheat-guard.yml" in content
    assert "core_ref: ${{ github.event.pull_request.base.sha }}" in content
    assert "pull_request.head.sha" not in content

    # Aggregator gate must stay `ci`, always run, have zero permissions, and skip checkout.
    ci_job_match = re.search(r"(?ms)^  ci:\s*$.*\Z", content)
    assert ci_job_match is not None
    ci_job = ci_job_match.group(0)
    assert "name: ci" in ci_job
    assert "needs: [python-ci, cheat-guard]" in ci_job
    assert "if: always()" in ci_job
    assert "permissions: {}" in ci_job
    assert "timeout-minutes: 5" in ci_job
    assert "actions/checkout@" not in ci_job

    run_blocks = _extract_run_blocks(content)
    assert len(run_blocks) == 1
    assert "${{" not in run_blocks[0]


@pytest.mark.parametrize(
    ("core_ref", "expected_checkout_ref"),
    [
        (VALID_SHA, VALID_SHA),
        ("ABCDEF0123456789ABCDEF0123456789ABCDEF01", "ABCDEF0123456789ABCDEF0123456789ABCDEF01"),
        ("v0.1.0", "refs/tags/v0.1.0"),
        ("v1.2.3-rc.1", "refs/tags/v1.2.3-rc.1"),
    ],
)
def test_cheat_guard_validation_script_accepts_pinned_refs(
    tmp_path: Path,
    core_ref: str,
    expected_checkout_ref: str,
) -> None:
    script = _extract_step_run_block(
        REUSABLE_CHEAT_GUARD.read_text(encoding="utf-8"),
        "Validate pinned core_ref and inputs",
    )
    output_file = tmp_path / "github_output"
    output_file.write_text("", encoding="utf-8")

    proc = _run_bash_snippet(
        script,
        {
            "CORE_REF": core_ref,
            "CORE_REPOSITORY": "CentralStream1341/lapis-mata",
            "PYTHON_VERSION": "3.14",
            "GITHUB_OUTPUT": str(output_file),
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert output_file.read_text(encoding="utf-8").strip() == (
        f"checkout_ref={expected_checkout_ref}"
    )


@pytest.mark.parametrize(
    ("core_ref", "core_repo", "py_ver"),
    [
        # Invalid core_ref (floating branches, malformed SemVer, newline injection).
        ("", "CentralStream1341/lapis-mata", "3.14"),
        ("main", "CentralStream1341/lapis-mata", "3.14"),
        ("develop", "CentralStream1341/lapis-mata", "3.14"),
        ("HEAD", "CentralStream1341/lapis-mata", "3.14"),
        ("v1.0.0\nmain", "CentralStream1341/lapis-mata", "3.14"),
        ("v1.0.0\rmain", "CentralStream1341/lapis-mata", "3.14"),
        ("v1.0.0..main", "CentralStream1341/lapis-mata", "3.14"),
        ("v1.0.0.-", "CentralStream1341/lapis-mata", "3.14"),
        # Invalid core_repository.
        (VALID_SHA, "../..", "3.14"),
        (VALID_SHA, "./.", "3.14"),
        (VALID_SHA, "-evil/repo", "3.14"),
        (VALID_SHA, "owner/..", "3.14"),
        (VALID_SHA, "owner/repo.git", "3.14"),
        (VALID_SHA, "owner/repo/extra", "3.14"),
        (VALID_SHA, "CentralStream1341/lapis-mata\nevil", "3.14"),
        # Invalid python_version (below 3.11 or injection).
        (VALID_SHA, "CentralStream1341/lapis-mata", ""),
        (VALID_SHA, "CentralStream1341/lapis-mata", "2.7"),
        (VALID_SHA, "CentralStream1341/lapis-mata", "3.10"),
        (VALID_SHA, "CentralStream1341/lapis-mata", "3.14\nfoo"),
        (VALID_SHA, "CentralStream1341/lapis-mata", "--help"),
    ],
)
def test_cheat_guard_validation_script_rejects_invalid_inputs(
    tmp_path: Path,
    core_ref: str,
    core_repo: str,
    py_ver: str,
) -> None:
    script = _extract_step_run_block(
        REUSABLE_CHEAT_GUARD.read_text(encoding="utf-8"),
        "Validate pinned core_ref and inputs",
    )
    output_file = tmp_path / "github_output"
    output_file.write_text("", encoding="utf-8")

    proc = _run_bash_snippet(
        script,
        {
            "CORE_REF": core_ref,
            "CORE_REPOSITORY": core_repo,
            "PYTHON_VERSION": py_ver,
            "GITHUB_OUTPUT": str(output_file),
        },
    )
    assert proc.returncode == 2
    assert "ERROR:" in proc.stderr
    assert output_file.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize(
    ("py_ver", "expected_rc"),
    [
        ("3.14", 0),
        ("3.12.1", 0),
        ("", 2),
        ("2.7", 2),
        ("3.14\nfoo", 2),
        ("3.14\rfoo", 2),
        ("--version", 2),
    ],
)
def test_python_ci_validation_script_executes_fail_closed(
    py_ver: str,
    expected_rc: int,
) -> None:
    script = _extract_step_run_block(
        REUSABLE_PYTHON_CI.read_text(encoding="utf-8"),
        "Validate inputs",
    )
    proc = _run_bash_snippet(script, {"PYTHON_VERSION": py_ver})
    assert proc.returncode == expected_rc
    if expected_rc != 0:
        assert "ERROR:" in proc.stderr


def test_ci_aggregator_gate_matches_decision_table_all_cases() -> None:
    spec = parse_decision_table_json(CI_GATE_SPEC.read_text(encoding="utf-8"))
    validation = validate_decision_table_spec(spec)
    assert validation.passed
    assert validation.gaps == ()
    assert validation.contradictions == ()

    cases = generate_test_cases(
        spec,
        max_cases_per_rule=20,
        max_total_cases=200,
        prevalidated_report=validation,
    )
    assert len(cases) == 32

    script = _extract_step_run_block(
        CI_WORKFLOW.read_text(encoding="utf-8"),
        "Enforce required CI gate",
    )
    for case in cases:
        event_name = str(case.inputs["event_name"])
        python_ci_result = str(case.inputs["python_ci_result"])
        cheat_guard_result = str(case.inputs["cheat_guard_result"])
        assert isinstance(case.expected, dict)
        expected_pass = case.expected["ci_exit"] == "pass"

        proc = _run_bash_snippet(
            script,
            {
                "EVENT_NAME": event_name,
                "PYTHON_CI_RESULT": python_ci_result,
                "CHEAT_GUARD_RESULT": cheat_guard_result,
            },
        )
        if expected_pass:
            assert proc.returncode == 0, f"Expected pass for {case.inputs}: {proc.stderr}"
        else:
            assert proc.returncode == 1, f"Expected fail for {case.inputs}: {proc.stdout}"
            assert "ERROR:" in proc.stderr

    # Unknown events must fail closed even when upstream jobs look green/skipped.
    for unknown_event in ("workflow_dispatch", "merge_group", ""):
        proc = _run_bash_snippet(
            script,
            {
                "EVENT_NAME": unknown_event,
                "PYTHON_CI_RESULT": "success",
                "CHEAT_GUARD_RESULT": "skipped",
            },
        )
        assert proc.returncode == 1
        assert "unsupported event" in proc.stderr


def test_codeowners_protects_reusable_ci_guard_test_and_spec() -> None:
    content = CODEOWNERS_FILE.read_text(encoding="utf-8")
    protected = {
        line.split()[0]
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert "/.github/" in protected
    assert "/specs/" in protected
    assert "/tests/test_reusable_ci_workflows.py" in protected
