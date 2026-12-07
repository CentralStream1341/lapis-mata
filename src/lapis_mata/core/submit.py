import base64
import fnmatch
import hashlib
import os
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from lapis_mata.core.github_api import GitHubAPIClient, GitHubAPIError
from lapis_mata.core.github_auth import (
    GitHubAuthError,
    load_github_app_config,
    mint_installation_token,
)
from lapis_mata.core.redaction import (
    MAX_OUTPUT_CHARS,
    format_error,
    redact_secrets,
    truncate_output,
)
from lapis_mata.core.workspace import CheckInterfaceChoice, resolve_check_command

CHECK_ACTIVE_ENV_VAR: str = "LAPIS_MATA_CHECK_ACTIVE"
CHECK_TIMEOUT_SECONDS: float = 300.0
LOCAL_GIT_TIMEOUT_SECONDS: float = 30.0
REMOTE_GIT_TIMEOUT_SECONDS: float = 60.0

PROTECTED_BRANCHES: frozenset[str] = frozenset({"main", "master", "develop"})

_SCRUBBED_ENV_EXACT: frozenset[str] = frozenset(
    {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GH_HOST",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
    }
)
_SCRUBBED_ENV_PREFIXES: tuple[str, ...] = (
    "LAPIS_MATA_",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
)

_FORBIDDEN_FILE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "id_rsa*",
    "id_ed25519*",
    "*credentials*.json",
    "*secret*.json",
    "*secret*.yaml",
    "*secret*.yml",
    "*secret*.toml",
    "*secret*.txt",
    "*secret*.env",
    "*token*.json",
    "*token*.yaml",
    "*token*.yml",
    "*token*.toml",
    "*token*.txt",
    "secret",
    "secrets",
    "token",
    "tokens",
)

_BRANCH_NAME_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_SSH_ORIGIN_RE = re.compile(
    r"^(?:git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$"
)
_HTTPS_ORIGIN_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$"
)


@dataclass(frozen=True)
class _FileDigest:
    status_xy: str
    kind: str
    digest: str


def _scrub_env(*, set_check_active: bool = False) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in os.environ.items():
        if key in _SCRUBBED_ENV_EXACT:
            continue
        if any(key.startswith(prefix) for prefix in _SCRUBBED_ENV_PREFIXES):
            continue
        cleaned[key] = value
    if set_check_active:
        cleaned[CHECK_ACTIVE_ENV_VAR] = "1"
    return cleaned


def _build_remote_git_env(token: str) -> dict[str, str]:
    env = _scrub_env(set_check_active=False)
    basic_b64 = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_COUNT"] = "2"
    env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraHeader"
    env["GIT_CONFIG_VALUE_0"] = f"Authorization: Basic {basic_b64}"
    env["GIT_CONFIG_KEY_1"] = "credential.helper"
    env["GIT_CONFIG_VALUE_1"] = ""
    return env


def _run_git(
    args: list[str],
    cwd: Path,
    *,
    readonly: bool,
    timeout: float = LOCAL_GIT_TIMEOUT_SECONDS,
    env: dict[str, str] | None = None,
    secrets: Iterable[str] = (),
) -> tuple[bool, str, str]:
    cmd = ["git", "--no-optional-locks", *args] if readonly else ["git", *args]
    run_env = env if env is not None else _scrub_env(set_check_active=False)
    try:
        completed = subprocess.run(
            cmd,
            cwd=cwd,
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return False, "", "git executable was not found in PATH."
    except subprocess.TimeoutExpired:
        return False, "", f"git {args[0]} timed out after {timeout:.0f}s."
    except OSError as exc:
        return False, "", redact_secrets(f"Failed to execute git: {exc}", secrets)

    stdout = redact_secrets(completed.stdout, secrets)
    stderr = redact_secrets(completed.stderr, secrets)
    if completed.returncode != 0:
        detail = (stderr or stdout).strip() or f"git exited with code {completed.returncode}"
        return False, stdout, detail
    return True, stdout, stderr


def parse_github_origin_url(origin_url: str) -> tuple[str, str, str] | None:
    """Parse SSH or HTTPS GitHub origin URL into ``(owner, repo, https_push_url)``."""
    cleaned = origin_url.strip()
    for pattern in (_SSH_ORIGIN_RE, _HTTPS_ORIGIN_RE):
        match = pattern.match(cleaned)
        if match:
            owner, repo = match.group(1), match.group(2)
            return owner, repo, f"https://github.com/{owner}/{repo}.git"
    return None


def _resolve_push_target(repo_root: Path) -> tuple[str, str, str] | None:
    ok, stdout, _ = _run_git(["remote", "get-url", "origin"], repo_root, readonly=True)
    if not ok:
        return None
    return parse_github_origin_url(stdout)


def _is_valid_branch_name(name: str) -> bool:
    if not name or name != name.strip():
        return False
    if name.startswith("-") or name.startswith("/") or name.endswith("/"):
        return False
    if name.startswith("refs/") or ".." in name or "//" in name or "@{" in name:
        return False
    if name.endswith(".lock"):
        return False
    return _BRANCH_NAME_RE.match(name) is not None


def _parse_porcelain_v1_z(raw_stdout: str) -> dict[str, str]:
    """Parse ``git status --porcelain=v1 -z --untracked-files=all`` into ``{path: XY}``."""
    dirty: dict[str, str] = {}
    entries = raw_stdout.split("\0")
    idx = 0
    while idx < len(entries):
        entry = entries[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4 or entry[2] != " ":
            continue
        xy = entry[:2]
        path = entry[3:]
        dirty[path] = xy
        # In porcelain v1 -z, renames/copies emit a second NUL-terminated source path.
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            if idx < len(entries) and entries[idx]:
                old_path = entries[idx]
                dirty[old_path] = xy
            idx += 1
    return dirty


def _normalize_and_validate_paths(
    raw_paths: list[str],
    repo_root: Path,
) -> tuple[list[str] | None, str | None]:
    normalized: list[str] = []
    seen: set[str] = set()
    resolved_root = repo_root.resolve()

    for raw in raw_paths:
        if not isinstance(raw, str) or not raw.strip():
            return None, "Each entry in `paths` must be a non-empty relative path."
        if "\x00" in raw or "\n" in raw or "\r" in raw:
            return None, f"Invalid control character in path: {raw!r}"
        cleaned = raw.strip()
        if cleaned.startswith("-") or cleaned.startswith("/") or cleaned.startswith("~"):
            return None, f"Path must be repository-relative without leading '-' or '/': {raw!r}"
        p = Path(cleaned)
        if ".." in p.parts:
            return None, f"Path traversal ('..') is forbidden: {raw!r}"
        if ".git" in p.parts:
            return None, f"Modifying .git metadata paths is forbidden: {raw!r}"

        posix_rel = p.as_posix()
        if posix_rel in {"", "."}:
            return None, f"Explicit file paths are required (got {raw!r})."

        # Check forbidden secret filenames on basename (avoiding false positives on .py code).
        lowered_name = p.name.lower()
        for pattern in _FORBIDDEN_FILE_PATTERNS:
            if fnmatch.fnmatch(lowered_name, pattern):
                return (
                    None,
                    f"Refused potential secret file `{posix_rel}` (matched pattern `{pattern}`).",
                )

        # Verify path (including symlink targets and parent directories) stays within repo root.
        candidate = resolved_root / posix_rel
        try:
            parent_dir = candidate.parent
            if parent_dir.exists() and not parent_dir.resolve().is_relative_to(resolved_root):
                return None, f"Path parent escapes repository root: {posix_rel!r}"
            if candidate.is_symlink():
                if not candidate.resolve(strict=False).is_relative_to(resolved_root):
                    return None, f"Symlink target escapes repository root: {posix_rel!r}"
            elif candidate.exists():
                if not candidate.resolve().is_relative_to(resolved_root):
                    return None, f"Path escapes repository root: {posix_rel!r}"
        except OSError as exc:
            return None, f"Inaccessible path `{posix_rel}`: {exc}"

        if posix_rel not in seen:
            seen.add(posix_rel)
            normalized.append(posix_rel)

    return normalized, None


def _snapshot_dirty_tree(repo_root: Path, dirty_map: dict[str, str]) -> dict[str, _FileDigest]:
    snapshot: dict[str, _FileDigest] = {}
    for rel_path, xy in sorted(dirty_map.items()):
        full_path = repo_root / rel_path
        if full_path.is_symlink():
            target = os.readlink(full_path)
            digest = hashlib.sha256(target.encode("utf-8", errors="surrogateescape")).hexdigest()
            snapshot[rel_path] = _FileDigest(status_xy=xy, kind="symlink", digest=digest)
        elif full_path.is_file():
            digest = hashlib.sha256(full_path.read_bytes()).hexdigest()
            snapshot[rel_path] = _FileDigest(status_xy=xy, kind="file", digest=digest)
        elif not full_path.exists():
            snapshot[rel_path] = _FileDigest(status_xy=xy, kind="missing", digest="")
        else:
            snapshot[rel_path] = _FileDigest(status_xy=xy, kind="other", digest="")
    return snapshot


def _parse_ls_remote_heads(
    raw_stdout: str,
    branch: str,
    base_branch: str,
) -> tuple[str | None, str | None]:
    head_ref = f"refs/heads/{branch}"
    base_ref = f"refs/heads/{base_branch}"
    remote_head_sha: str | None = None
    remote_base_sha: str | None = None
    for line in raw_stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        sha, ref = parts[0].strip(), parts[1].strip()
        if ref == head_ref:
            remote_head_sha = sha
        elif ref == base_ref:
            remote_base_sha = sha
    return remote_head_sha, remote_base_sha


def _run_verification_check(
    repo_root: Path,
    argv: list[str],
    secrets: Iterable[str],
) -> tuple[bool, str]:
    check_env = _scrub_env(set_check_active=True)
    try:
        completed = subprocess.run(
            argv,
            cwd=repo_root,
            env=check_env,
            capture_output=True,
            text=True,
            timeout=CHECK_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        return False, f"Check executable not found in PATH: {argv[0]}"
    except subprocess.TimeoutExpired:
        return (
            False,
            f"Verification command `{' '.join(argv)}` timed out "
            f"after {CHECK_TIMEOUT_SECONDS:.0f}s.",
        )
    except OSError as exc:
        return False, redact_secrets(f"Failed to run verification command: {exc}", secrets)

    combined = "\n".join(
        part for part in (completed.stdout.strip(), completed.stderr.strip()) if part
    )
    redacted = redact_secrets(combined, secrets)
    if completed.returncode != 0:
        return False, redacted or f"Command exited with code {completed.returncode}"
    return True, redacted


def submit_for_review(
    cwd: str,
    paths: list[str],
    commit_message: str,
    pr_title: str,
    pr_body: str = "",
    base_branch: str = "develop",
    check_interface: CheckInterfaceChoice = "auto",
    draft: bool = False,
    *,
    api_client: GitHubAPIClient | None = None,
) -> str:
    """Run the repository check gate and, only on exit 0, commit, push, and create/update a PR."""
    if os.environ.get(CHECK_ACTIVE_ENV_VAR) == "1":
        return format_error(
            "Recursive submit_for_review invocation detected inside an active verification check.",
            "Do not call submit_for_review from inside tests or check hooks.",
        )

    if not cwd.strip():
        return format_error(
            "cwd must be a non-empty repository root directory path.",
            "Pass the target Git repository root directory path.",
        )
    if not pr_title.strip():
        return format_error(
            "pr_title must be a non-empty string.",
            "Provide a clear pull request title and retry.",
        )
    if not _is_valid_branch_name(base_branch):
        return format_error(
            f"Invalid base_branch name: {base_branch!r}",
            "Pass a valid Git branch name (e.g. 'develop' or 'main').",
        )
    if check_interface not in ("auto", "poe", "make"):
        return format_error(
            f"Invalid check_interface: {check_interface!r}",
            "Use one of 'auto', 'poe', or 'make'.",
        )

    try:
        target = Path(cwd).expanduser()
        if not target.exists() or not target.is_dir():
            return format_error(
                f"Workspace directory does not exist or is not a directory: {target}",
                "Pass an existing Git repository root directory.",
            )
        resolved_cwd = target.resolve()
    except (ValueError, OSError) as exc:
        return format_error(
            f"Invalid workspace path: {cwd}",
            "Verify the directory path and permissions, then retry.",
            detail=str(exc),
        )

    ok_top, top_out, top_err = _run_git(
        ["rev-parse", "--show-toplevel"],
        resolved_cwd,
        readonly=True,
    )
    if not ok_top or not top_out.strip():
        return format_error(
            f"Target directory is not a Git repository: {resolved_cwd}",
            "Pass a valid Git repository root directory.",
            detail=top_err,
        )
    repo_root = Path(top_out.strip()).resolve()
    if resolved_cwd != repo_root:
        return format_error(
            f"cwd must be the Git repository root ({repo_root}), "
            f"not a subdirectory ({resolved_cwd}).",
            f"Call submit_for_review with cwd='{repo_root}' and repo-root-relative paths.",
        )

    # Reject detached HEAD, unborn HEAD, protected branches, and current == base.
    ok_sym, sym_out, _ = _run_git(["symbolic-ref", "--short", "HEAD"], repo_root, readonly=True)
    if not ok_sym or not sym_out.strip():
        return format_error(
            "Cannot submit from a detached HEAD.",
            "Ask the human to check out a dedicated feature branch before submitting.",
        )
    current_branch = sym_out.strip()
    if current_branch in PROTECTED_BRANCHES:
        return format_error(
            f"Direct submission from protected branch '{current_branch}' is forbidden.",
            "Work on a non-protected feature branch (branched from develop) before calling "
            "submit_for_review.",
        )
    if current_branch == base_branch:
        return format_error(
            f"Current branch '{current_branch}' cannot match base_branch '{base_branch}'.",
            "Specify a different target base_branch or switch to a feature branch.",
        )

    ok_head, pre_head_out, _ = _run_git(["rev-parse", "--verify", "HEAD"], repo_root, readonly=True)
    if not ok_head or not pre_head_out.strip():
        return format_error(
            f"Branch '{current_branch}' has no initial commit (unborn HEAD).",
            "Ensure the branch is created from an existing commit before submitting.",
        )
    pre_check_head_sha = pre_head_out.strip()

    # Parse origin remote without mutating .git/config.
    push_target = _resolve_push_target(repo_root)
    if push_target is None:
        return format_error(
            "Could not parse a GitHub SSH or HTTPS URL from remote 'origin'.",
            "Verify `origin` points to a github.com repository (SSH or HTTPS).",
        )
    owner, repo, push_url = push_target
    repo_full_name = f"{owner}/{repo}"

    # Validate GitHub App config early (before running slow checks).
    try:
        app_config = load_github_app_config(repo_root, repo_full_name)
    except GitHubAuthError as exc:
        return format_error(exc.message, exc.next_step)

    # Resolve fixed verification interface early.
    resolved_check = resolve_check_command(repo_root, check_interface)
    if resolved_check is None:
        return format_error(
            f"No supported check interface found in {repo_root} for mode '{check_interface}'.",
            "Ensure pyproject.toml defines [tool.poe.tasks].check "
            "or Makefile defines a `check:` target.",
        )
    interface_name, check_argv = resolved_check

    # Inspect complete dirty working tree (staged + unstaged + all untracked files).
    ok_status, status_out, status_err = _run_git(
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        repo_root,
        readonly=True,
    )
    if not ok_status:
        return format_error(
            "Failed to read Git working tree status.",
            "Verify repository health and permissions, then retry.",
            detail=status_err,
        )
    dirty_map = _parse_porcelain_v1_z(status_out)
    dirty_paths = set(dirty_map.keys())

    normalized_paths, path_err = _normalize_and_validate_paths(paths, repo_root)
    if path_err is not None or normalized_paths is None:
        return format_error(
            path_err or "Invalid paths argument.",
            "Pass only repository-relative non-secret file paths matching all dirty changes.",
        )

    if dirty_paths:
        if not commit_message.strip():
            return format_error(
                "commit_message must be non-empty when uncommitted changes exist.",
                "Provide a concise commit message and retry.",
            )
        declared_set = set(normalized_paths)
        if declared_set != dirty_paths:
            missing_from_paths = sorted(dirty_paths - declared_set)
            extra_in_paths = sorted(declared_set - dirty_paths)
            mismatch_parts: list[str] = []
            if missing_from_paths:
                mismatch_parts.append(f"Undeclared dirty paths: {', '.join(missing_from_paths)}")
            if extra_in_paths:
                mismatch_parts.append(f"Clean/unknown paths listed: {', '.join(extra_in_paths)}")
            return format_error(
                "Declared `paths` must match the exact set of dirty paths in the workspace "
                "so the verified tree equals the committed tree.",
                "Update `paths` to match all dirty files "
                "(or clean/ignore unrelated files) and retry.",
                detail="; ".join(mismatch_parts),
            )
    else:
        if normalized_paths:
            return format_error(
                "Working tree is clean, but non-empty `paths` were passed.",
                "Pass `paths=[]` to resume pushing existing commits / creating the PR.",
                detail=f"Unexpected paths: {', '.join(normalized_paths)}",
            )

    pre_check_snapshot = _snapshot_dirty_tree(repo_root, dirty_map)

    # Run deterministic verification gate before ANY Git write mutation.
    check_ok, check_output = _run_verification_check(repo_root, check_argv, secrets=())
    if not check_ok:
        return format_error(
            f"Verification gate failed (`{' '.join(check_argv)}`). No Git changes were committed.",
            "Fix the reported errors and call submit_for_review again.",
            detail=check_output,
            keep_tail=True,
        )

    # Verify byte-for-byte working tree AND HEAD SHA invariance after running the check command.
    ok_post_head, post_head_out, post_head_err = _run_git(
        ["rev-parse", "--verify", "HEAD"],
        repo_root,
        readonly=True,
    )
    if not ok_post_head or post_head_out.strip() != pre_check_head_sha:
        return format_error(
            "Git HEAD changed during verification check; "
            "refusing to continue with unverified history.",
            "Inspect repository commit history and re-run submit_for_review.",
            detail=post_head_err
            or f"HEAD moved from {pre_check_head_sha[:12]} to {post_head_out.strip()[:12]}",
        )

    ok_post_status, post_status_out, post_status_err = _run_git(
        ["status", "--porcelain=v1", "-z", "--untracked-files=all"],
        repo_root,
        readonly=True,
    )
    if not ok_post_status:
        return format_error(
            "Failed to re-verify Git working tree status after check passed.",
            "Inspect repository state and retry submit_for_review.",
            detail=post_status_err,
        )
    post_dirty_map = _parse_porcelain_v1_z(post_status_out)
    post_check_snapshot = _snapshot_dirty_tree(repo_root, post_dirty_map)
    if post_check_snapshot != pre_check_snapshot:
        changed_during_check = sorted(
            path
            for path in (set(pre_check_snapshot) | set(post_check_snapshot))
            if pre_check_snapshot.get(path) != post_check_snapshot.get(path)
        )
        return format_error(
            "Working tree changed during verification check; "
            "refusing to commit unverified contents.",
            "Review the modified files and re-run submit_for_review "
            "so final contents are verified.",
            detail=f"Mutated during check: {', '.join(changed_during_check)}",
        )

    # Stage & Commit only when dirty changes exist (idempotent skip when clean).
    commit_created = False
    if normalized_paths:
        ok_add, _, add_err = _run_git(
            ["add", "-A", "--", *sorted(normalized_paths)],
            repo_root,
            readonly=False,
        )
        if not ok_add:
            return format_error(
                "Failed to stage verified files.",
                "Inspect workspace state and retry submit_for_review.",
                detail=add_err,
            )
        ok_commit, _, commit_err = _run_git(
            ["commit", "-m", commit_message.strip()],
            repo_root,
            readonly=False,
        )
        if not ok_commit:
            return format_error(
                "Failed to create Git commit.",
                "Verify Git user.name/user.email configuration and repository state, then retry.",
                detail=commit_err,
            )
        commit_created = True

    ok_rev, head_sha_out, rev_err = _run_git(["rev-parse", "HEAD"], repo_root, readonly=True)
    if not ok_rev or not head_sha_out.strip():
        return format_error(
            "Failed to resolve local HEAD commit SHA.",
            "Check Git repository health and retry.",
            detail=rev_err,
        )
    local_head_sha = head_sha_out.strip()

    # Mint short-lived, single-repo installation token.
    client = api_client if api_client is not None else GitHubAPIClient()
    try:
        token = mint_installation_token(app_config, repo, client)
    except GitHubAuthError as exc:
        commit_note = (
            f"Local commit {local_head_sha[:12]} was created and preserved. "
            if commit_created
            else ""
        )
        return format_error(
            f"{commit_note}{exc.message}",
            f"{exc.next_step} Then re-run submit_for_review with paths=[] to resume push/PR.",
        )

    secrets_list = [token]
    remote_env = _build_remote_git_env(token)

    # Query remote refs directly via authenticated ls-remote (never relying on refs/remotes/origin).
    ok_ls, ls_out, ls_err = _run_git(
        ["ls-remote", push_url, f"refs/heads/{current_branch}", f"refs/heads/{base_branch}"],
        repo_root,
        readonly=True,
        timeout=LOCAL_GIT_TIMEOUT_SECONDS,
        env=remote_env,
        secrets=secrets_list,
    )
    if not ok_ls:
        return format_error(
            f"Failed to inspect remote refs on {repo_full_name}. "
            f"(Local HEAD {local_head_sha[:12]} is preserved.)",
            "Verify network connectivity and GitHub App repository permissions, then re-run "
            "submit_for_review with paths=[] to resume.",
            detail=ls_err,
            secrets=secrets_list,
        )

    remote_head_sha, remote_base_sha = _parse_ls_remote_heads(ls_out, current_branch, base_branch)
    if remote_base_sha is None:
        return format_error(
            f"Base branch '{base_branch}' does not exist on remote {repo_full_name}.",
            "Specify an existing remote base_branch and re-run submit_for_review with paths=[].",
            secrets=secrets_list,
        )

    # Detect 0 commits ahead of base_branch before pushing.
    if local_head_sha == remote_base_sha:
        return format_error(
            f"Branch '{current_branch}' has 0 commits ahead of remote '{base_branch}'.",
            "Make and verify code changes on the feature branch before calling submit_for_review.",
            secrets=secrets_list,
        )
    ok_anc, _, _ = _run_git(
        ["merge-base", "--is-ancestor", local_head_sha, remote_base_sha],
        repo_root,
        readonly=True,
    )
    if ok_anc:
        return format_error(
            f"Local HEAD ({local_head_sha[:12]}) is already contained in remote '{base_branch}' "
            "(0 commits ahead).",
            "Add new changes on the feature branch before calling submit_for_review.",
            secrets=secrets_list,
        )

    # Push if remote branch is missing or differs from local HEAD (never force-push).
    if remote_head_sha == local_head_sha:
        push_status = "skipped (remote already up-to-date)"
    else:
        ok_push, _, push_err = _run_git(
            ["push", push_url, f"HEAD:refs/heads/{current_branch}"],
            repo_root,
            readonly=False,
            timeout=REMOTE_GIT_TIMEOUT_SECONDS,
            env=remote_env,
            secrets=secrets_list,
        )
        if not ok_push:
            return format_error(
                f"Failed to push '{current_branch}' to {repo_full_name} "
                f"(local HEAD {local_head_sha[:12]} is preserved; force-push is forbidden).",
                "If the remote branch diverged (non-fast-forward), ask the human to reconcile "
                "the branch; for transient errors, re-run submit_for_review with paths=[].",
                detail=push_err,
                secrets=secrets_list,
                keep_tail=True,
            )
        push_status = "pushed"

    # Idempotent PR lookup -> update existing open PR or create new PR.
    try:
        existing_pr = client.find_open_pull_request(
            token=token,
            owner=owner,
            repo=repo,
            head_branch=current_branch,
            base_branch=base_branch,
        )
        if existing_pr is not None:
            new_title = pr_title.strip()
            new_body = pr_body if pr_body else existing_pr.body
            if new_title != existing_pr.title or new_body != existing_pr.body:
                pr = client.update_pull_request(
                    token=token,
                    owner=owner,
                    repo=repo,
                    pull_number=existing_pr.number,
                    title=new_title,
                    body=new_body,
                )
            else:
                pr = existing_pr
            pr_action = (
                "UPDATED"
                if (commit_created or push_status == "pushed" or pr != existing_pr)
                else "NO_CHANGES_PR_EXISTS"
            )
        else:
            pr = client.create_pull_request(
                token=token,
                owner=owner,
                repo=repo,
                title=pr_title.strip(),
                body=pr_body,
                head_branch=current_branch,
                base_branch=base_branch,
                draft=draft,
            )
            pr_action = "CREATED"
    except GitHubAPIError as exc:
        return format_error(
            f"Commit ({local_head_sha[:12]}) and Push to '{current_branch}' succeeded, "
            f"but PR operation failed: {exc}",
            "Resolve the GitHub API error and re-run submit_for_review with paths=[] to resume "
            "PR creation without duplicating commits or pushes.",
            secrets=secrets_list,
        )

    lines = [
        f"Status: {pr_action}",
        f"Workspace: {repo_root}",
        f"Repository: {repo_full_name}",
        f"Branch: {current_branch} -> {base_branch}",
        f"Check: PASSED ({interface_name}: {' '.join(check_argv)})",
        f"Commit: {local_head_sha} ({'created' if commit_created else 'existing HEAD reused'})",
        f"Push: {push_status}",
        f"PR: #{pr.number} {pr.html_url}",
    ]
    return truncate_output(redact_secrets("\n".join(lines), secrets_list), MAX_OUTPUT_CHARS)
