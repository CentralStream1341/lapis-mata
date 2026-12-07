import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK_CONFIG_PATH = REPO_ROOT / ".agents" / "hooks.json"
HOOK_SCRIPT_PATH = REPO_ROOT / ".agents" / "scripts" / "block_raw_git.py"


def _invoke_hook(raw_stdin: str) -> tuple[int, dict[str, object]]:
    completed = subprocess.run(
        [sys.executable, str(HOOK_SCRIPT_PATH)],
        cwd=HOOK_CONFIG_PATH.parent,
        input=raw_stdin,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    payload = json.loads(completed.stdout)
    assert isinstance(payload, dict)
    return completed.returncode, payload


def _make_payload(command_line: str) -> str:
    return json.dumps(
        {
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "toolu_test",
                "name": "run_command",
                "args": {"CommandLine": command_line},
            },
        }
    )


def test_hooks_json_references_block_raw_git_script() -> None:
    config = json.loads(HOOK_CONFIG_PATH.read_text(encoding="utf-8"))
    assert "block-raw-git" in config
    hook_spec = config["block-raw-git"]
    assert hook_spec.get("enabled", True) is True
    pre_tool = hook_spec["PreToolUse"]
    assert pre_tool[0]["matcher"] == "run_command"
    hook_cmd = pre_tool[0]["hooks"][0]["command"]
    assert "block_raw_git.py" in hook_cmd
    assert HOOK_SCRIPT_PATH.is_file()

    # Smoke-test executing the exact hooks.json command via `sh -c` from hooks.json's parent dir.
    deny_proc = subprocess.run(
        ["sh", "-c", hook_cmd],
        cwd=HOOK_CONFIG_PATH.parent,
        input=_make_payload("git status"),
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    assert deny_proc.returncode == 0
    assert json.loads(deny_proc.stdout)["decision"] == "deny"

    allow_proc = subprocess.run(
        ["sh", "-c", hook_cmd],
        cwd=HOOK_CONFIG_PATH.parent,
        input=_make_payload("uv run poe check"),
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    assert allow_proc.returncode == 0
    assert json.loads(allow_proc.stdout)["decision"] == "allow"


@pytest.mark.parametrize(
    "blocked_cmd",
    [
        "git status",
        "git diff",
        "git add .",
        "git commit -m 'msg'",
        "git push origin phase/albedo",
        "git>/dev/null status",
        "git< /dev/null push",
        "git>out status",
        "gh>out pr list",
        "/usr/bin/git status",
        "./git push",
        r"\git status",
        '"git" commit -m x',
        "'git' log -n 1",
        "gh pr create --title x",
        "/usr/local/bin/gh api repos/o/r",
        "echo ok && git add .",
        "echo ok; /usr/bin/git push",
        "false || git status",
        "ls | git hash-object --stdin",
        "FOO=1 BAR=2 git commit -m x",
        "FOO=1 env -i git commit -m x",
        "env -S 'git status'",
        'env -S"git status"',
        'env --split-string="git status"',
        'env -iS "git status"',
        'env -iS"git status"',
        "command git status",
        "exec /usr/bin/git push",
        "timeout 10 git log",
        "timeout -s KILL 5 git status",
        "sudo -u root git push",
        "xargs -n 1 git add",
        "xargs --max-args 1 git add",
        "xargs --max-procs 2 git status",
        'echo "$(git rev-parse HEAD)"',
        'echo "$(echo "$(git status)")"',
        "echo `git status`",
        "diff <(git show HEAD:a) <(cat a)",
        'bash -c "echo hi && git push"',
        'bash -c -- "git push"',
        'bash -c -e "git push"',
        'bash -O extglob -c "git push"',
        'bash --rcfile /dev/null -c "git push"',
        'bash --init-file /dev/null -c "git push"',
        'bash <<< "git status"',
        'sh <<< "git push"',
        'bash<<<"git status"',
        'sh -lc "git status"',
        'eval "git commit -m hi"',
        "! git diff --quiet",
        "coproc git status",
        "if git status; then echo ok; fi",
        "find . -name '*.py' -exec git add {} +",
        "watch -n 1 git status",
    ],
)
def test_hook_denies_raw_git_and_gh_invocations(blocked_cmd: str) -> None:
    rc, decision = _invoke_hook(_make_payload(blocked_cmd))
    assert rc == 0
    assert decision["decision"] == "deny", f"Expected deny for {blocked_cmd!r}, got {decision}"
    assert "submit_for_review" in str(decision.get("reason", ""))


@pytest.mark.parametrize(
    "allowed_cmd",
    [
        "uv run poe check",
        "uv run pytest -k git",
        'pytest -k "a or git"',
        'rg "foo|git" src tests',
        'rg "foo>git" src tests',
        'rg "git push" .agents/docs',
        'echo "do not run git"',
        "echo 'do not run $(git status)'",
        "echo 'single quoted `git push` is literal'",
        "uv run poe check 2>&1 | tail -n 20",
        "python3 -c 'print(\"hello\")'",
        "ls -la /workspaces/lapis-mata",
        "echo ok # git status in comment",
    ],
)
def test_hook_allows_legitimate_non_git_commands(allowed_cmd: str) -> None:
    rc, decision = _invoke_hook(_make_payload(allowed_cmd))
    assert rc == 0
    assert decision["decision"] == "allow", f"Expected allow for {allowed_cmd!r}, got {decision}"


@pytest.mark.parametrize(
    "malformed_input",
    [
        "",
        "   ",
        "{not valid json",
        json.dumps([]),
        json.dumps({"toolCall": {}}),
        json.dumps({"toolCall": {"args": {}}}),
        _make_payload(""),
        _make_payload('echo "unclosed quote'),
        _make_payload("echo 'unclosed single"),
        _make_payload("echo $(unclosed subst"),
        _make_payload("echo `unclosed backtick"),
        _make_payload("echo trailing\\"),
        # Non-string CommandLine values must fail closed.
        json.dumps({"toolCall": {"args": {"CommandLine": 123}}}),
        json.dumps({"toolCall": {"args": {"CommandLine": ["git", "status"]}}}),
        json.dumps({"toolCall": {"args": {"CommandLine": None}}}),
        # Exceeding MAX_RECURSION_DEPTH must fail closed with exit 0 + deny.
        _make_payload("echo " + "$(" * 12 + "echo ok" + ")" * 12),
    ],
)
def test_hook_fails_closed_with_exit_zero_on_errors(malformed_input: str) -> None:
    rc, decision = _invoke_hook(malformed_input)
    assert rc == 0, "Workspace hooks must exit 0 to enforce deny instead of failing open"
    assert decision["decision"] == "deny"
    assert decision.get("reason")
