import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import cast

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from lapis_mata.core import submit as submit_module
from lapis_mata.core.github_api import GitHubAPIClient, GitHubAPIError, PullRequestInfo
from lapis_mata.core.redaction import MAX_OUTPUT_CHARS, TAIL_TRUNCATION_MARKER
from lapis_mata.core.submit import (
    CHECK_ACTIVE_ENV_VAR,
    parse_github_origin_url,
    submit_for_review,
)
from lapis_mata.core.workspace import CheckInterfaceChoice


def _git(cwd: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=True,
    )
    return completed.stdout.strip()


class _FakeGitHubClient(GitHubAPIClient):
    def __init__(
        self,
        *,
        token: str = "ghs_test_install_token_abcdef123456",
        fail_create_pr: bool = False,
    ) -> None:
        super().__init__()
        self.token = token
        self.fail_create_pr = fail_create_pr
        self.open_prs: list[PullRequestInfo] = []
        self.create_calls: int = 0
        self.update_calls: int = 0

    def create_installation_token(
        self,
        *,
        jwt_token: str,
        installation_id: str,
        repo_name: str,
        extra_secrets: object = (),
    ) -> str:
        _ = jwt_token, installation_id, repo_name, extra_secrets
        return self.token

    def find_open_pull_request(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        head_branch: str,
        base_branch: str,
    ) -> PullRequestInfo | None:
        _ = owner, repo, head_branch, base_branch
        assert token == self.token
        return self.open_prs[0] if self.open_prs else None

    def create_pull_request(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        title: str,
        body: str,
        head_branch: str,
        base_branch: str,
        draft: bool = False,
    ) -> PullRequestInfo:
        _ = head_branch, base_branch
        assert token == self.token
        self.create_calls += 1
        if self.fail_create_pr:
            raise GitHubAPIError(
                f"GitHub API POST /pulls failed with HTTP 500: transient failure token={token}",
                status_code=500,
            )
        pr = PullRequestInfo(
            number=42,
            html_url=f"https://github.com/{owner}/{repo}/pull/42",
            title=title,
            body=body,
            state="open",
            draft=draft,
        )
        self.open_prs = [pr]
        return pr

    def update_pull_request(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        pull_number: int,
        title: str,
        body: str,
    ) -> PullRequestInfo:
        assert token == self.token
        self.update_calls += 1
        pr = PullRequestInfo(
            number=pull_number,
            html_url=f"https://github.com/{owner}/{repo}/pull/{pull_number}",
            title=title,
            body=body,
            state="open",
            draft=False,
        )
        self.open_prs = [pr]
        return pr


def _setup_workspace_and_remote(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    fake_make_script: str = "import sys\nsys.exit(0)\n",
    branch_name: str = "feature/demo",
) -> tuple[Path, Path, Path]:
    # 1. Create bare remote repo with initial develop commit.
    bare_remote = tmp_path / "remote.git"
    bare_remote.mkdir(parents=True, exist_ok=True)
    _git(bare_remote, "init", "--bare", "-b", "develop")

    work_repo = tmp_path / "work"
    work_repo.mkdir()
    _git(work_repo, "init", "-b", "develop")
    _git(work_repo, "config", "user.name", "Test User")
    _git(work_repo, "config", "user.email", "test@example.com")
    _git(work_repo, "remote", "add", "origin", "git@github.com:owner/demo.git")
    (work_repo / "Makefile").write_text("check:\n\t@true\n", encoding="utf-8")
    (work_repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(work_repo, "add", ".")
    _git(work_repo, "commit", "-m", "initial commit")
    _git(work_repo, "push", str(bare_remote), "HEAD:refs/heads/develop")

    if branch_name != "develop":
        _git(work_repo, "checkout", "-b", branch_name)

    # 2. Create strict 0600 GitHub App credentials outside the repo.
    cred_dir = tmp_path / "creds"
    cred_dir.mkdir(mode=0o700)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    key_path = cred_dir / "private-key.pem"
    key_path.write_text(pem, encoding="utf-8")
    key_path.chmod(0o600)
    cfg_path = cred_dir / "github-app.json"
    cfg_path.write_text(
        json.dumps(
            {
                "app_id": "12345",
                "installation_id": "67890",
                "private_key_path": str(key_path),
                "allowed_repositories": ["owner/demo"],
            }
        ),
        encoding="utf-8",
    )
    cfg_path.chmod(0o600)
    monkeypatch.setenv("LAPIS_MATA_CREDENTIALS_DIR", str(cred_dir))
    # Clear any inherited recursion guard so dogfooding submit_for_review on lapis-mata works.
    monkeypatch.delenv(CHECK_ACTIVE_ENV_VAR, raising=False)

    # 3. Install a fast stub `make` on PATH so verification tests run real subprocesses.
    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    fake_make = fake_bin / "make"
    fake_make.write_text(
        f"#!{sys.executable}\n{fake_make_script}",
        encoding="utf-8",
    )
    fake_make.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}")

    # Route push URL to local bare_remote while keeping .git/config SSH origin untouched.
    def _resolve_local_bare(repo_root: Path) -> tuple[str, str, str] | None:
        raw_origin = _git(repo_root, "remote", "get-url", "origin")
        parsed = parse_github_origin_url(raw_origin)
        assert parsed is not None
        owner, repo, _https_url = parsed
        return owner, repo, str(bare_remote)

    monkeypatch.setattr(submit_module, "_resolve_push_target", _resolve_local_bare)
    return work_repo, bare_remote, cred_dir


def test_parse_github_origin_url_variants() -> None:
    assert parse_github_origin_url("git@github.com:CentralStream1341/lapis-mata.git") == (
        "CentralStream1341",
        "lapis-mata",
        "https://github.com/CentralStream1341/lapis-mata.git",
    )
    assert parse_github_origin_url("ssh://git@github.com/owner/repo.git") == (
        "owner",
        "repo",
        "https://github.com/owner/repo.git",
    )
    assert parse_github_origin_url("https://github.com/owner/repo") == (
        "owner",
        "repo",
        "https://github.com/owner/repo.git",
    )
    assert parse_github_origin_url("https://gitlab.com/owner/repo.git") is None


def test_rejects_protected_branches_detached_subdirectory_and_recursion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_repo, _, _ = _setup_workspace_and_remote(tmp_path, monkeypatch, branch_name="develop")
    client = _FakeGitHubClient()

    # Protected branch `develop`
    res_dev = submit_for_review(str(work_repo), ["app.py"], "msg", "title", api_client=client)
    assert res_dev.startswith("ERROR:")
    assert "protected branch" in res_dev
    assert "Next step:" in res_dev

    # Detached HEAD
    _git(work_repo, "checkout", "--detach", "HEAD")
    res_det = submit_for_review(str(work_repo), [], "msg", "title", api_client=client)
    assert res_det.startswith("ERROR:")
    assert "detached HEAD" in res_det

    # Feature branch but subdirectory cwd
    _git(work_repo, "checkout", "-b", "feature/sub")
    sub = work_repo / "nested"
    sub.mkdir()
    res_sub = submit_for_review(str(sub), [], "msg", "title", api_client=client)
    assert res_sub.startswith("ERROR:")
    assert "repository root" in res_sub

    # current_branch == base_branch
    res_same = submit_for_review(
        str(work_repo),
        [],
        "msg",
        "title",
        base_branch="feature/sub",
        api_client=client,
    )
    assert res_same.startswith("ERROR:")
    assert "cannot match base_branch" in res_same

    # Recursion guard
    monkeypatch.setenv(CHECK_ACTIVE_ENV_VAR, "1")
    res_rec = submit_for_review(str(work_repo), [], "msg", "title", api_client=client)
    assert res_rec.startswith("ERROR:")
    assert "Recursive" in res_rec


def test_rejects_path_mismatch_secrets_and_post_check_tree_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_repo, _, _ = _setup_workspace_and_remote(tmp_path, monkeypatch)
    client = _FakeGitHubClient()

    (work_repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    (work_repo / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8")

    # Partial paths (missing extra.py) MUST fail.
    res_partial = submit_for_review(str(work_repo), ["app.py"], "msg", "title", api_client=client)
    assert res_partial.startswith("ERROR:")
    assert "extra.py" in res_partial

    # Secret files (.env.local, api_token.txt, secrets.json) MUST fail, while normal Python
    # source/test files named token_manager.py or test_secret_redaction.py MUST NOT false-positive.
    (work_repo / "extra.py").unlink()
    for secret_name in (".env.local", "api_token.txt", "secrets.json"):
        (work_repo / secret_name).write_text("SECRET=1\n", encoding="utf-8")
        res_secret = submit_for_review(
            str(work_repo), ["app.py", secret_name], "msg", "title", api_client=client
        )
        assert res_secret.startswith("ERROR:")
        assert "secret file" in res_secret
        (work_repo / secret_name).unlink()

    (work_repo / "token_manager.py").write_text("TOKEN_TTL = 60\n", encoding="utf-8")
    norm_ok, norm_err = submit_module._normalize_and_validate_paths(
        ["token_manager.py", "tests/test_secret_redaction.py"],
        work_repo,
    )
    assert norm_err is None
    assert norm_ok == ["token_manager.py", "tests/test_secret_redaction.py"]
    (work_repo / "token_manager.py").unlink()

    # Path traversal MUST fail.
    res_trav = submit_for_review(
        str(work_repo), ["../outside.py"], "msg", "title", api_client=client
    )
    assert res_trav.startswith("ERROR:")
    assert "traversal" in res_trav

    # Content mutation of an existing declared file DURING verification MUST fail (SHA-256 check).
    mutating_repo, _, _ = _setup_workspace_and_remote(
        tmp_path / "mutate_case",
        monkeypatch,
        fake_make_script=(
            "from pathlib import Path\n"
            "Path('app.py').write_text('VALUE = 999\\n', encoding='utf-8')\n"
        ),
    )
    (mutating_repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    before_head = _git(mutating_repo, "rev-parse", "HEAD")
    res_mutated = submit_for_review(
        str(mutating_repo), ["app.py"], "msg", "title", api_client=client
    )
    assert res_mutated.startswith("ERROR:")
    assert "Working tree changed during verification" in res_mutated
    assert "app.py" in res_mutated
    assert _git(mutating_repo, "rev-parse", "HEAD") == before_head


def test_verification_failure_keeps_tail_does_not_commit_and_scrubs_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_dump_path = tmp_path / "check_env_dump.json"
    work_repo, _, _ = _setup_workspace_and_remote(
        tmp_path,
        monkeypatch,
        fake_make_script=(
            "import json, os, sys\n"
            f"open({str(env_dump_path)!r}, 'w').write(json.dumps(dict(os.environ)))\n"
            "sys.stdout.write(('noise line\\n' * 1200) + 'FINAL_FAIL_SUMMARY: assert 1 == 2\\n')\n"
            "sys.exit(1)\n"
        ),
    )
    (work_repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    before_head = _git(work_repo, "rev-parse", "HEAD")

    monkeypatch.setenv("GH_TOKEN", "ghp_host_token_should_not_leak")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_other_token_should_not_leak")
    monkeypatch.setenv("LAPIS_MATA_SECRET_FOO", "secret_val")
    monkeypatch.setenv("GIT_ASKPASS", "/tmp/bad_askpass")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "http.extraHeader")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "Authorization: Bearer leaked")

    client = _FakeGitHubClient()

    res = submit_for_review(str(work_repo), ["app.py"], "msg", "title", api_client=client)

    assert len(res) <= MAX_OUTPUT_CHARS
    assert res.startswith("ERROR:")
    assert TAIL_TRUNCATION_MARKER in res
    assert "FINAL_FAIL_SUMMARY: assert 1 == 2" in res
    assert "Next step:" in res
    assert _git(work_repo, "rev-parse", "HEAD") == before_head

    dumped_env = json.loads(env_dump_path.read_text(encoding="utf-8"))
    assert dumped_env.get(CHECK_ACTIVE_ENV_VAR) == "1"
    assert "LAPIS_MATA_CREDENTIALS_DIR" not in dumped_env
    assert "LAPIS_MATA_SECRET_FOO" not in dumped_env
    assert "GH_TOKEN" not in dumped_env
    assert "GITHUB_TOKEN" not in dumped_env
    assert "GIT_ASKPASS" not in dumped_env
    assert "GIT_CONFIG_COUNT" not in dumped_env
    assert "GIT_CONFIG_KEY_0" not in dumped_env


def test_full_lifecycle_idempotent_update_partial_recovery_and_non_mutation_of_git_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_repo, bare_remote, _ = _setup_workspace_and_remote(tmp_path, monkeypatch)
    git_config_before = (work_repo / ".git" / "config").read_text(encoding="utf-8")
    client = _FakeGitHubClient()

    # 1. Zero commits ahead of develop MUST fail before push.
    res_zero = submit_for_review(str(work_repo), [], "", "PR title", api_client=client)
    assert res_zero.startswith("ERROR:")
    assert "0 commits ahead" in res_zero

    # 2. Spy on REAL subprocess.run calls during submit_for_review to verify ls-remote & push
    #    env isolation and absence of force-push flags end-to-end.
    monkeypatch.setenv("GIT_ASKPASS", "/tmp/host_askpass")
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'credential.helper=store'")
    monkeypatch.setenv("GH_TOKEN", "ghp_host_should_be_scrubbed")
    observed_remote_calls: list[tuple[list[str], dict[str, str]]] = []
    real_subprocess_run = subprocess.run

    def _spy_subprocess_run(
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        capture_output: bool = False,
        text: bool = False,
        timeout: float | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        if any(tok in {"ls-remote", "push"} for tok in cmd):
            assert env is not None
            observed_remote_calls.append((list(cmd), dict(env)))
        return real_subprocess_run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=capture_output,
            text=text,
            timeout=timeout,
            check=check,
        )

    monkeypatch.setattr(subprocess, "run", _spy_subprocess_run)

    (work_repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    res_create = submit_for_review(
        str(work_repo),
        ["app.py"],
        "feat: update VALUE to 2",
        "Update VALUE",
        pr_body="Initial body",
        api_client=client,
    )
    assert "Status: CREATED" in res_create
    assert "Push: pushed" in res_create
    assert "PR: #42 https://github.com/owner/demo/pull/42" in res_create
    assert client.create_calls == 1
    assert client.token not in res_create

    # Assert real ls-remote AND push calls received hardened env and never force-pushed.
    assert any("ls-remote" in cmd for cmd, _ in observed_remote_calls)
    assert any("push" in cmd for cmd, _ in observed_remote_calls)
    expected_b64 = base64.b64encode(f"x-access-token:{client.token}".encode()).decode("ascii")
    for cmd, env in observed_remote_calls:
        assert "--force" not in cmd
        assert "--force-with-lease" not in cmd
        assert "-f" not in cmd
        assert "GIT_ASKPASS" not in env
        assert "GIT_CONFIG_PARAMETERS" not in env
        assert "GH_TOKEN" not in env
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_CONFIG_COUNT"] == "2"
        assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraHeader"
        assert env["GIT_CONFIG_VALUE_0"] == f"Authorization: Basic {expected_b64}"
        assert env["GIT_CONFIG_KEY_1"] == "credential.helper"
        assert env["GIT_CONFIG_VALUE_1"] == ""

    # Verify .git/config was NEVER mutated (SSH origin preserved byte-for-byte).
    assert (work_repo / ".git" / "config").read_text(encoding="utf-8") == git_config_before
    # Verify bare_remote received the commit.
    local_sha_1 = _git(work_repo, "rev-parse", "HEAD")
    assert _git(bare_remote, "rev-parse", "refs/heads/feature/demo") == local_sha_1

    # 3. Second submission with additional edit updates existing open PR without duplicate PR.
    (work_repo / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
    res_update = submit_for_review(
        str(work_repo),
        ["app.py"],
        "fix: update VALUE to 3",
        "Update VALUE v2",
        pr_body="Updated body",
        api_client=client,
    )
    assert "Status: UPDATED" in res_update
    assert "Push: pushed" in res_update
    assert client.create_calls == 1
    assert client.update_calls == 1

    # 4. Clean re-run skips both Commit and Push via ls-remote match.
    res_noop = submit_for_review(
        str(work_repo),
        [],
        "",
        "Update VALUE v2",
        pr_body="Updated body",
        api_client=client,
    )
    assert "Status: NO_CHANGES_PR_EXISTS" in res_noop
    assert "Push: skipped (remote already up-to-date)" in res_noop
    assert "existing HEAD reused" in res_noop


def test_partial_failure_recovery_and_non_fast_forward_and_secret_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work_repo, bare_remote, _ = _setup_workspace_and_remote(tmp_path, monkeypatch)

    # Case 1: Commit + Push succeed, PR creation fails with secret in error -> retry resumes PR.
    failing_client = _FakeGitHubClient(fail_create_pr=True)
    (work_repo / "app.py").write_text("VALUE = 10\n", encoding="utf-8")
    res_pr_fail = submit_for_review(
        str(work_repo),
        ["app.py"],
        "feat: set VALUE=10",
        "Set VALUE 10",
        api_client=failing_client,
    )
    assert res_pr_fail.startswith("ERROR:")
    assert failing_client.token not in res_pr_fail
    assert "paths=[]" in res_pr_fail

    # Retry after transient API error clears: skips Commit & Push, completes PR creation.
    failing_client.fail_create_pr = False
    res_recovered = submit_for_review(
        str(work_repo),
        [],
        "",
        "Set VALUE 10",
        api_client=failing_client,
    )
    assert "Status: CREATED" in res_recovered
    assert "Push: skipped (remote already up-to-date)" in res_recovered
    assert "existing HEAD reused" in res_recovered

    # Case 2: Non-fast-forward remote divergence is rejected (never force-pushed).
    other_clone = tmp_path / "other_clone"
    _git(tmp_path, "clone", str(bare_remote), str(other_clone))
    _git(other_clone, "config", "user.name", "Other User")
    _git(other_clone, "config", "user.email", "other@example.com")
    _git(other_clone, "checkout", "feature/demo")
    (other_clone / "conflict.txt").write_text("remote ahead\n", encoding="utf-8")
    _git(other_clone, "add", ".")
    _git(other_clone, "commit", "-m", "remote commit")
    _git(other_clone, "push", "origin", "HEAD:refs/heads/feature/demo")
    remote_sha_before = _git(bare_remote, "rev-parse", "refs/heads/feature/demo")

    (work_repo / "app.py").write_text("VALUE = 20\n", encoding="utf-8")
    res_nff = submit_for_review(
        str(work_repo),
        ["app.py"],
        "feat: diverged local commit",
        "Set VALUE 10",
        api_client=failing_client,
    )
    assert res_nff.startswith("ERROR:")
    assert "force-push is forbidden" in res_nff
    assert failing_client.token not in res_nff
    # Remote branch MUST remain untouched (proving no force-push occurred).
    assert _git(bare_remote, "rev-parse", "refs/heads/feature/demo") == remote_sha_before

    # Case 3: Commit succeeded, Push failed with raw Base64 & token in stderr -> exercises REAL
    # production _run_git redaction path at subprocess.run boundary, then retries cleanly.
    repo_push_fail, bare_push_fail, _ = _setup_workspace_and_remote(
        tmp_path / "push_fail_case",
        monkeypatch,
    )
    push_client = _FakeGitHubClient(token="ghs_push_failure_secret_987654")
    b64_cred = base64.b64encode(f"x-access-token:{push_client.token}".encode()).decode("ascii")
    real_sub_run = subprocess.run
    fail_once = {"push": True}

    def _fail_push_subprocess_once(
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str] | None = None,
        capture_output: bool = False,
        text: bool = False,
        timeout: float | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        if len(cmd) >= 2 and cmd[0] == "git" and cmd[1] == "push" and fail_once["push"]:
            fail_once["push"] = False
            # Leak BOTH raw base64 credential (without Authorization prefix) and raw token.
            return subprocess.CompletedProcess(
                cmd,
                128,
                stdout="",
                stderr=f"fatal: remote rejected cred={b64_cred} tok={push_client.token}",
            )
        return real_sub_run(
            cmd,
            cwd=cwd,
            env=env,
            capture_output=capture_output,
            text=text,
            timeout=timeout,
            check=check,
        )

    monkeypatch.setattr(subprocess, "run", _fail_push_subprocess_once)
    (repo_push_fail / "app.py").write_text("VALUE = 77\n", encoding="utf-8")
    res_push_fail = submit_for_review(
        str(repo_push_fail),
        ["app.py"],
        "feat: set VALUE=77",
        "Set VALUE 77",
        api_client=push_client,
    )
    assert res_push_fail.startswith("ERROR:")
    assert push_client.token not in res_push_fail
    assert b64_cred not in res_push_fail
    assert "[REDACTED]" in res_push_fail
    committed_sha = _git(repo_push_fail, "rev-parse", "HEAD")

    # Retry with paths=[] skips Commit, pushes preserved commit, and creates PR.
    res_push_ok = submit_for_review(
        str(repo_push_fail),
        [],
        "",
        "Set VALUE 77",
        api_client=push_client,
    )
    assert "Status: CREATED" in res_push_ok
    assert "Push: pushed" in res_push_ok
    assert "existing HEAD reused" in res_push_ok
    assert _git(repo_push_fail, "rev-parse", "HEAD") == committed_sha
    assert _git(bare_push_fail, "rev-parse", "refs/heads/feature/demo") == committed_sha


def test_rejects_all_protected_branches_unborn_head_and_staging_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeGitHubClient()

    # Protected branches main & master.
    for protected in ("main", "master"):
        repo, _, _ = _setup_workspace_and_remote(
            tmp_path / f"prot_{protected}",
            monkeypatch,
            branch_name=protected,
        )
        res = submit_for_review(str(repo), [], "msg", "title", api_client=client)
        assert res.startswith("ERROR:")
        assert "protected branch" in res

    # Unborn HEAD (no commits yet).
    unborn = tmp_path / "unborn_repo"
    unborn.mkdir()
    _git(unborn, "init", "-b", "feature/unborn")
    res_unborn = submit_for_review(str(unborn), [], "msg", "title", api_client=client)
    assert res_unborn.startswith("ERROR:")
    assert "unborn HEAD" in res_unborn

    # Staging / paths edge cases.
    work_repo, _, _ = _setup_workspace_and_remote(tmp_path / "staging", monkeypatch)

    # Clean tree with non-empty paths rejected.
    res_clean_extra = submit_for_review(
        str(work_repo), ["app.py"], "msg", "title", api_client=client
    )
    assert res_clean_extra.startswith("ERROR:")
    assert "Working tree is clean" in res_clean_extra

    # Pre-staged file omitted from paths rejected.
    (work_repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    (work_repo / "staged_only.py").write_text("STAGED = 1\n", encoding="utf-8")
    _git(work_repo, "add", "staged_only.py")
    res_prestaged = submit_for_review(str(work_repo), ["app.py"], "msg", "title", api_client=client)
    assert res_prestaged.startswith("ERROR:")
    assert "staged_only.py" in res_prestaged

    # Clean surplus file in paths rejected.
    res_surplus = submit_for_review(
        str(work_repo),
        ["app.py", "staged_only.py", "Makefile"],
        "msg",
        "title",
        api_client=client,
    )
    assert res_surplus.startswith("ERROR:")
    assert "Makefile" in res_surplus

    # Blank commit_message on dirty tree rejected.
    res_blank_msg = submit_for_review(
        str(work_repo), ["app.py", "staged_only.py"], "   ", "title", api_client=client
    )
    assert res_blank_msg.startswith("ERROR:")
    assert "commit_message" in res_blank_msg


def test_post_check_detects_new_file_symlink_escape_and_symlink_retarget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeGitHubClient()

    # 1. Symlink pointing outside repository root is rejected.
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("outside\n", encoding="utf-8")
    sym_repo, _, _ = _setup_workspace_and_remote(tmp_path / "sym_escape", monkeypatch)
    (sym_repo / "escape_link.txt").symlink_to(outside_file)
    res_escape = submit_for_review(
        str(sym_repo), ["escape_link.txt"], "msg", "title", api_client=client
    )
    assert res_escape.startswith("ERROR:")
    assert "Symlink target escapes repository root" in res_escape

    # 2. New untracked file created DURING verification check fails post-check invariance.
    newfile_repo, _, _ = _setup_workspace_and_remote(
        tmp_path / "newfile_check",
        monkeypatch,
        fake_make_script=(
            "from pathlib import Path\n"
            "Path('generated_during_check.txt').write_text('oops\\n', encoding='utf-8')\n"
        ),
    )
    (newfile_repo / "app.py").write_text("VALUE = 5\n", encoding="utf-8")
    before_head = _git(newfile_repo, "rev-parse", "HEAD")
    res_newfile = submit_for_review(
        str(newfile_repo), ["app.py"], "msg", "title", api_client=client
    )
    assert res_newfile.startswith("ERROR:")
    assert "Working tree changed during verification" in res_newfile
    assert "generated_during_check.txt" in res_newfile
    assert _git(newfile_repo, "rev-parse", "HEAD") == before_head

    # 3. Retargeting an in-repo symlink DURING verification check fails post-check invariance.
    retarget_repo, _, _ = _setup_workspace_and_remote(
        tmp_path / "retarget_sym",
        monkeypatch,
        fake_make_script=(
            "from pathlib import Path\n"
            "p = Path('in_repo_link')\n"
            "p.unlink()\n"
            "p.symlink_to('Makefile')\n"
        ),
    )
    (retarget_repo / "in_repo_link").symlink_to("app.py")
    res_retarget = submit_for_review(
        str(retarget_repo), ["in_repo_link"], "msg", "title", api_client=client
    )
    assert res_retarget.startswith("ERROR:")
    assert "Working tree changed during verification" in res_retarget
    assert "in_repo_link" in res_retarget

    # 4. Moving Git HEAD during verification (even with a clean working tree) is rejected.
    head_move_repo, _, _ = _setup_workspace_and_remote(
        tmp_path / "head_move_check",
        monkeypatch,
        fake_make_script=(
            "import subprocess\n"
            "subprocess.run(['git', 'commit', '--allow-empty', '-m', 'sneaky'], check=True)\n"
        ),
    )
    res_head_move = submit_for_review(str(head_move_repo), [], "", "Head moved", api_client=client)
    assert res_head_move.startswith("ERROR:")
    assert "Git HEAD changed during verification" in res_head_move


def test_check_interface_resolution_poe_priority_and_remote_base_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record_file = tmp_path / "invoked_tool.txt"
    work_repo, bare_remote, _ = _setup_workspace_and_remote(
        tmp_path / "poe_prio",
        monkeypatch,
        fake_make_script=(
            f"from pathlib import Path\nPath({str(record_file)!r}).write_text('make')\n"
        ),
    )
    # Add stub `uv` to fakebin AND add pyproject.toml [tool.poe.tasks].check.
    fake_bin = tmp_path / "poe_prio" / "fakebin"
    fake_uv = fake_bin / "uv"
    fake_uv.write_text(
        f"#!{sys.executable}\n"
        "from pathlib import Path\n"
        f"Path({str(record_file)!r}).write_text('poe')\n",
        encoding="utf-8",
    )
    fake_uv.chmod(0o755)
    (work_repo / "pyproject.toml").write_text(
        '[tool.poe.tasks]\ncheck = ["pytest"]\n',
        encoding="utf-8",
    )
    client = _FakeGitHubClient()

    # auto prefers poe when both pyproject.toml and Makefile exist.
    res_auto = submit_for_review(
        str(work_repo),
        ["pyproject.toml"],
        "chore: add poe check",
        "Add poe",
        check_interface="auto",
        api_client=client,
    )
    assert "Status: CREATED" in res_auto
    assert "Check: PASSED (poe: uv run poe check)" in res_auto
    assert record_file.read_text(encoding="utf-8") == "poe"

    # Explicit check_interface="make" overrides to make.
    (work_repo / "app.py").write_text("VALUE = 99\n", encoding="utf-8")
    res_make = submit_for_review(
        str(work_repo),
        ["app.py"],
        "chore: update app",
        "Add poe",
        check_interface="make",
        api_client=client,
    )
    assert "Status: UPDATED" in res_make
    assert "Check: PASSED (make: make check)" in res_make
    assert record_file.read_text(encoding="utf-8") == "make"

    # Explicit check_interface="poe" works and runs uv run poe check.
    (work_repo / "app.py").write_text("VALUE = 100\n", encoding="utf-8")
    res_poe = submit_for_review(
        str(work_repo),
        ["app.py"],
        "chore: update app via poe",
        "Add poe",
        check_interface="poe",
        api_client=client,
    )
    assert "Status: UPDATED" in res_poe
    assert "Check: PASSED (poe: uv run poe check)" in res_poe
    assert record_file.read_text(encoding="utf-8") == "poe"

    # Invalid check_interface is rejected cleanly without crashing.
    res_invalid_iface = submit_for_review(
        str(work_repo),
        [],
        "",
        "Add poe",
        check_interface=cast(CheckInterfaceChoice, "arbitrary_cmd"),
        api_client=client,
    )
    assert res_invalid_iface.startswith("ERROR:")
    assert "Invalid check_interface" in res_invalid_iface

    # Missing remote base_branch fails cleanly.
    res_no_base = submit_for_review(
        str(work_repo),
        [],
        "",
        "Add poe",
        base_branch="does-not-exist",
        api_client=client,
    )
    assert res_no_base.startswith("ERROR:")
    assert "does not exist on remote" in res_no_base

    # Remote base_branch ahead of local HEAD (HEAD is strict ancestor of remote base -> 0 ahead).
    ahead_repo, ahead_bare, _ = _setup_workspace_and_remote(
        tmp_path / "base_ahead",
        monkeypatch,
    )
    # Advance develop by 1 commit and push develop to bare remote, while feature/demo stays behind.
    _git(ahead_repo, "checkout", "develop")
    (ahead_repo / "base_only.txt").write_text("ahead\n", encoding="utf-8")
    _git(ahead_repo, "add", "base_only.txt")
    _git(ahead_repo, "commit", "-m", "advance develop")
    _git(ahead_repo, "push", str(ahead_bare), "HEAD:refs/heads/develop")
    _git(ahead_repo, "checkout", "feature/demo")

    res_ancestor = submit_for_review(str(ahead_repo), [], "", "Behind base", api_client=client)
    assert res_ancestor.startswith("ERROR:")
    assert "0 commits ahead" in res_ancestor
    # Verify nothing was pushed to feature/demo on remote.
    assert _git(ahead_bare, "ls-remote", str(ahead_bare), "refs/heads/feature/demo") == ""


def test_setup_workspace_clears_inherited_check_active_env_for_dogfooding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Simulate running pytest inside an outer submit_for_review verification subprocess.
    monkeypatch.setenv(CHECK_ACTIVE_ENV_VAR, "1")
    work_repo, _, _ = _setup_workspace_and_remote(tmp_path, monkeypatch)
    assert CHECK_ACTIVE_ENV_VAR not in os.environ

    client = _FakeGitHubClient()
    (work_repo / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
    res_ok = submit_for_review(
        str(work_repo),
        ["app.py"],
        "feat: set VALUE=42",
        "Dogfood test",
        api_client=client,
    )
    assert "Status: CREATED" in res_ok

    # Explicit recursion inside a test must still be blocked.
    monkeypatch.setenv(CHECK_ACTIVE_ENV_VAR, "1")
    res_rec = submit_for_review(str(work_repo), [], "", "Dogfood test", api_client=client)
    assert res_rec.startswith("ERROR:")
    assert "Recursive" in res_rec
