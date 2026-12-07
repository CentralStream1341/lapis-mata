import subprocess
from pathlib import Path

import pytest

from lapis_mata.core.workspace import (
    GIT_TIMEOUT_SECONDS,
    MAX_OUTPUT_CHARS,
    TRUNCATION_MARKER,
    inspect_workspace,
)


def _git(repo_dir: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )


def _create_committed_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "Test User")
    _git(repo_dir, "config", "user.email", "test@example.com")
    (repo_dir / "pyproject.toml").write_text(
        '[tool.poe.tasks]\ncheck = ["pytest"]\n',
        encoding="utf-8",
    )
    (repo_dir / "Makefile").write_text("check:\n\techo ok\n", encoding="utf-8")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "initial")


def _assert_safe_subprocess_call(
    cmd: list[str],
    kwargs: dict[str, object],
    expected_cwd: Path,
) -> None:
    assert cmd[:2] == ["git", "--no-optional-locks"]
    assert kwargs.get("cwd") == expected_cwd.resolve()
    assert kwargs.get("timeout") == GIT_TIMEOUT_SECONDS
    assert kwargs.get("capture_output") is True
    assert kwargs.get("shell", False) is False


def test_inspect_workspace_clean_repo_detects_branch_and_check_interfaces(tmp_path: Path) -> None:
    repo_dir = tmp_path / "clean-repo"
    _create_committed_repo(repo_dir)

    result = inspect_workspace(str(repo_dir))

    assert f"Workspace: {repo_dir.resolve()}" in result
    assert "Git branch: main" in result
    assert "Working tree: clean (0 changes)" in result
    assert "pyproject.toml ([tool.poe.tasks].check)" in result
    assert "Makefile (check target)" in result


def test_inspect_workspace_dirty_repo_lists_modified_and_untracked_changes(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "dirty-repo"
    _create_committed_repo(repo_dir)
    (repo_dir / "Makefile").write_text("check:\n\techo changed\n", encoding="utf-8")
    (repo_dir / "untracked.txt").write_text("hello\n", encoding="utf-8")

    result = inspect_workspace(str(repo_dir))

    assert "Working tree: dirty (2 changed paths)" in result
    assert "   M Makefile" in result
    assert "  ?? untracked.txt" in result


def test_inspect_workspace_subdirectory_uses_cwd_for_check_interface_lookup(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "subdir-repo"
    _create_committed_repo(repo_dir)
    sub_dir = repo_dir / "nested"
    sub_dir.mkdir()

    result = inspect_workspace(str(sub_dir))

    assert f"Workspace: {sub_dir.resolve()}" in result
    assert "Git branch: main" in result
    assert "Check interfaces: none detected" in result


def test_inspect_workspace_detached_head_and_unborn_head(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detached_repo = tmp_path / "detached-repo"
    _create_committed_repo(detached_repo)
    _git(detached_repo, "checkout", "--detach", "HEAD")

    detached_result = inspect_workspace(str(detached_repo))
    assert "Git branch: HEAD (detached at " in detached_result

    unborn_repo = tmp_path / "unborn-repo"
    unborn_repo.mkdir()
    _git(unborn_repo, "init", "-b", "main")
    unborn_result = inspect_workspace(str(unborn_repo))
    assert "Git branch: main" in unborn_result

    # Also test the fallback when both symbolic-ref and rev-parse fail.
    observed_calls: list[tuple[list[str], dict[str, object]]] = []

    def _fake_unborn_fallback(
        cmd: list[str], *_args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        observed_calls.append((list(cmd), dict(kwargs)))
        if "--is-inside-work-tree" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
        if "symbolic-ref" in cmd or "--short" in cmd:
            return subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: unborn")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_unborn_fallback)
    fallback_result = inspect_workspace(str(unborn_repo))
    assert "Git branch: HEAD (unborn)" in fallback_result
    assert observed_calls
    for cmd, kw in observed_calls:
        _assert_safe_subprocess_call(cmd, kw, unborn_repo)


def test_inspect_workspace_check_interface_variants(tmp_path: Path) -> None:
    bad_toml_repo = tmp_path / "bad-toml-repo"
    bad_toml_repo.mkdir()
    _git(bad_toml_repo, "init", "-b", "main")
    (bad_toml_repo / "pyproject.toml").write_text("[broken\n", encoding="utf-8")
    (bad_toml_repo / "Makefile").write_text("check:=foo\nbuild:\n\techo hi\n", encoding="utf-8")

    bad_toml_result = inspect_workspace(str(bad_toml_repo))
    assert "pyproject.toml (unparseable TOML)" in bad_toml_result
    assert "Makefile (no check target)" in bad_toml_result

    spaced_make_repo = tmp_path / "spaced-make-repo"
    spaced_make_repo.mkdir()
    _git(spaced_make_repo, "init", "-b", "main")
    (spaced_make_repo / "Makefile").write_text("check : deps\n\techo ok\n", encoding="utf-8")

    spaced_make_result = inspect_workspace(str(spaced_make_repo))
    assert "Makefile (check target)" in spaced_make_result

    non_utf8_repo = tmp_path / "non-utf8-repo"
    non_utf8_repo.mkdir()
    _git(non_utf8_repo, "init", "-b", "main")
    (non_utf8_repo / "pyproject.toml").write_bytes(b"\xff\xfe\x00invalid")
    (non_utf8_repo / "Makefile").write_bytes(b"\x80\x81invalid")

    non_utf8_result = inspect_workspace(str(non_utf8_repo))
    assert "pyproject.toml (unreadable or invalid UTF-8)" in non_utf8_result
    assert "Makefile (unreadable or invalid UTF-8)" in non_utf8_result

    no_poe_repo = tmp_path / "no-poe-repo"
    no_poe_repo.mkdir()
    _git(no_poe_repo, "init", "-b", "main")
    (no_poe_repo / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")

    no_poe_result = inspect_workspace(str(no_poe_repo))
    assert "pyproject.toml (no poe check task)" in no_poe_result

    empty_repo = tmp_path / "empty-repo"
    empty_repo.mkdir()
    _git(empty_repo, "init", "-b", "main")

    empty_result = inspect_workspace(str(empty_repo))
    assert "Check interfaces: none detected" in empty_result


def test_inspect_workspace_rejects_empty_missing_file_invalid_and_non_git(tmp_path: Path) -> None:
    empty_res = inspect_workspace("   ")
    assert empty_res.startswith("ERROR:")
    assert "Next step:" in empty_res

    missing_res = inspect_workspace(str(tmp_path / "missing"))
    assert missing_res.startswith("ERROR:")
    assert "Next step:" in missing_res

    nul_res = inspect_workspace(f"{tmp_path}/bad\x00path")
    assert nul_res.startswith("ERROR:")
    assert "Next step:" in nul_res

    huge_missing = inspect_workspace(f"{tmp_path}/" + ("a" * (MAX_OUTPUT_CHARS + 2000)))
    assert len(huge_missing) <= MAX_OUTPUT_CHARS
    assert huge_missing.startswith("ERROR:")
    assert "Next step:" in huge_missing

    file_path = tmp_path / "plain.txt"
    file_path.write_text("x", encoding="utf-8")
    file_res = inspect_workspace(str(file_path))
    assert file_res.startswith("ERROR:")
    assert "Next step:" in file_res

    non_git = tmp_path / "not-a-repo"
    non_git.mkdir()
    non_git_res = inspect_workspace(str(non_git))
    assert non_git_res.startswith("ERROR:")
    assert "Next step:" in non_git_res


def test_inspect_workspace_handles_timeout_missing_git_oserror_and_status_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "error-repo"
    repo_dir.mkdir()

    recorded: list[tuple[list[str], dict[str, object]]] = []

    def _raise_timeout(
        cmd: list[str], *_args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        recorded.append((list(cmd), dict(kwargs)))
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=GIT_TIMEOUT_SECONDS)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    timeout_res = inspect_workspace(str(repo_dir))
    assert timeout_res.startswith("ERROR:")
    assert "timed out" in timeout_res
    assert "Next step:" in timeout_res
    _assert_safe_subprocess_call(recorded[-1][0], recorded[-1][1], repo_dir)

    def _raise_missing(
        cmd: list[str], *_args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        recorded.append((list(cmd), dict(kwargs)))
        raise FileNotFoundError("git")

    monkeypatch.setattr(subprocess, "run", _raise_missing)
    missing_git_res = inspect_workspace(str(repo_dir))
    assert missing_git_res.startswith("ERROR:")
    assert "git executable was not found" in missing_git_res
    assert "Next step:" in missing_git_res
    _assert_safe_subprocess_call(recorded[-1][0], recorded[-1][1], repo_dir)

    def _raise_permission(
        cmd: list[str], *_args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        recorded.append((list(cmd), dict(kwargs)))
        raise PermissionError("permission denied")

    monkeypatch.setattr(subprocess, "run", _raise_permission)
    os_err_res = inspect_workspace(str(repo_dir))
    assert os_err_res.startswith("ERROR:")
    assert "Failed to execute git" in os_err_res
    assert "Next step:" in os_err_res
    _assert_safe_subprocess_call(recorded[-1][0], recorded[-1][1], repo_dir)

    huge_git_stderr = "fatal: corrupt index " + ("x" * (MAX_OUTPUT_CHARS + 5000))

    def _fail_status(
        cmd: list[str], *_args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        recorded.append((list(cmd), dict(kwargs)))
        if "--is-inside-work-tree" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
        if "symbolic-ref" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
        return subprocess.CompletedProcess(cmd, 128, stdout="", stderr=huge_git_stderr)

    monkeypatch.setattr(subprocess, "run", _fail_status)
    status_err_res = inspect_workspace(str(repo_dir))
    assert len(status_err_res) <= MAX_OUTPUT_CHARS
    assert status_err_res.startswith("ERROR: Failed to read Git status")
    assert "corrupt index" in status_err_res
    assert TRUNCATION_MARKER in status_err_res
    assert "Next step:" in status_err_res
    for cmd, kw in recorded:
        _assert_safe_subprocess_call(cmd, kw, repo_dir)


def test_inspect_workspace_truncates_large_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "huge-repo"
    repo_dir.mkdir()
    huge_status = "\n".join(f"?? file_{idx:05d}.txt" for idx in range(1000))
    observed_calls: list[tuple[list[str], dict[str, object]]] = []

    def _fake_run(
        cmd: list[str], *_args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        observed_calls.append((list(cmd), dict(kwargs)))
        if "--is-inside-work-tree" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
        if "symbolic-ref" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=huge_status, stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    result = inspect_workspace(str(repo_dir))
    assert len(result) <= MAX_OUTPUT_CHARS
    assert result.endswith(TRUNCATION_MARKER)
    assert observed_calls
    for cmd, kw in observed_calls:
        _assert_safe_subprocess_call(cmd, kw, repo_dir)
