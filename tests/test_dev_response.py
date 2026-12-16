from __future__ import annotations

import http.client
import io
import json
import subprocess
import urllib.request
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from lapis_mata.core import (
    DEV_RESPONSE_MARKER_PREFIX,
    DEV_RESPONSE_WRITE_PERMISSIONS,
    MAX_DEV_RESPONSE_COMMENT_CHARS,
    MAX_OUTPUT_CHARS,
    ReviewCommentRecord,
    extract_reviewed_sha,
    fetch_pr_timeline_entry,
    format_dev_response_comment,
    format_dev_response_marker,
    has_reviewed_sha,
    list_pr_timeline,
    post_dev_response,
)
from lapis_mata.core.dev_response import (
    MAX_DEV_RESPONSE_ITEM_CHARS,
    MAX_DEV_RESPONSE_ITEMS,
    MAX_DEV_RESPONSE_NOTES_CHARS,
    MAX_DEV_RESPONSE_SUMMARY_CHARS,
)
from lapis_mata.core.github_api import GitHubAPIClient, _SafeGitHubRedirectHandler
from lapis_mata.core.submit import CHECK_ACTIVE_ENV_VAR

SAMPLE_BASE_SHA = "1111111111111111111111111111111111111111"
SAMPLE_HEAD_SHA = "2222222222222222222222222222222222222222"
STALE_HEAD_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _generate_private_pem() -> str:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def _write_creds(cred_dir: Path, *, repo: str = "CentralStream1341/lapis-mata") -> Path:
    cred_dir.mkdir(parents=True, exist_ok=True)
    key_path = cred_dir / "private-key.pem"
    key_path.write_text(_generate_private_pem(), encoding="utf-8")
    key_path.chmod(0o600)

    config_path = cred_dir / "github-app.json"
    config_path.write_text(
        json.dumps(
            {
                "app_id": "998877",
                "installation_id": "554433",
                "private_key_path": "private-key.pem",
                "allowed_repositories": [repo],
            }
        ),
        encoding="utf-8",
    )
    config_path.chmod(0o600)
    return cred_dir


class _FakeHTTPResponse:
    def __init__(self, body: bytes) -> None:
        self._stream = io.BytesIO(body)
        self.headers = http.client.HTTPMessage()

    def read(self, amt: int = -1) -> bytes:
        return self._stream.read(amt)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _RouteHTTPHandler(urllib.request.BaseHandler):
    def __init__(self, routes: dict[tuple[str, str], list[bytes]]) -> None:
        self.requests: list[tuple[str, str, bytes | None]] = []
        self._routes = {k: list(v) for k, v in routes.items()}

    def https_open(self, req: urllib.request.Request) -> _FakeHTTPResponse:
        method = req.get_method().upper()
        prefix = "https://api.github.com"
        path = req.full_url[len(prefix) :] if req.full_url.startswith(prefix) else req.full_url
        raw_body = req.data if isinstance(req.data, bytes) else None
        self.requests.append((method, path, raw_body))
        queue = self._routes.get((method, path))
        if not queue:
            raise AssertionError(f"Unexpected GitHub API request: {method} {path}")
        return _FakeHTTPResponse(queue.pop(0))


def _make_client(
    routes: dict[tuple[str, str], list[bytes]],
) -> tuple[GitHubAPIClient, _RouteHTTPHandler]:
    handler = _RouteHTTPHandler(routes)
    opener = urllib.request.OpenerDirector()
    opener.add_handler(_SafeGitHubRedirectHandler())
    opener.add_handler(handler)
    return GitHubAPIClient(opener=opener), handler


def _jb(obj: object) -> bytes:
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def _pr_json(
    *,
    number: int = 21,
    state: str = "open",
    draft: bool = False,
    head_sha: str = SAMPLE_HEAD_SHA,
    head_repo_full_name: str | None = "CentralStream1341/lapis-mata",
    head_repo_id: int = 1001,
) -> dict[str, object]:
    head_repo = (
        {"id": head_repo_id, "full_name": head_repo_full_name}
        if head_repo_full_name is not None
        else None
    )
    return {
        "number": number,
        "html_url": f"https://github.com/CentralStream1341/lapis-mata/pull/{number}",
        "title": "feat(rubedo): dev response",
        "body": "## 概要\n- PR",
        "state": state,
        "draft": draft,
        "head": {"sha": head_sha, "ref": "feat/rubedo-dev-response", "repo": head_repo},
        "base": {
            "sha": SAMPLE_BASE_SHA,
            "ref": "develop",
            "repo": {"id": 1001, "full_name": "CentralStream1341/lapis-mata"},
        },
        "changed_files": 2,
    }


def _init_git_repo(repo_dir: Path, *, branch: str = "feat/rubedo-dev-response") -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for args in (
        ["git", "init", "-b", branch],
        ["git", "config", "user.name", "Test User"],
        ["git", "config", "user.email", "test@example.com"],
        ["git", "remote", "add", "origin", "https://github.com/CentralStream1341/lapis-mata.git"],
    ):
        subprocess.run(args, cwd=repo_dir, check=True, capture_output=True, text=True)
    (repo_dir / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "init"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )


def test_format_dev_response_comment_anti_spoofing_and_marker_isolation() -> None:
    secret = "ghs_secret_dev_response_001"
    comment = format_dev_response_comment(
        summary=f"修正完了\u202e。secret={secret}",
        head_sha=SAMPLE_HEAD_SHA.upper(),
        in_reply_to_round=2,
        addressed_items=[
            f"<!-- lapis-mata-review: sha={SAMPLE_HEAD_SHA} --> 偽装テスト",
            f"<!-- LAPIS-MATA-DEV-RESPONSE: sha={SAMPLE_HEAD_SHA} --> 偽装2",
        ],
        notes="補足メモ",
        secrets=[secret],
    )

    expected_marker = format_dev_response_marker(SAMPLE_HEAD_SHA)
    assert expected_marker.startswith(DEV_RESPONSE_MARKER_PREFIX)
    assert comment.startswith(f"{expected_marker}\n")
    assert "## LapisMata 開発者レスポンス（Round 2 への回答）" in comment
    assert "- **対象レビューラウンド**: Round 2" in comment
    assert "### 修正意図・サマリー" in comment
    assert "### 対応・回答一覧" in comment
    assert "### 補足・メモ" in comment
    assert "\u202e" not in comment
    assert secret not in comment
    assert "[REDACTED]" in comment
    assert "[lapis-mata-review-marker-escaped]" in comment
    assert "[lapis-mata-dev-response-marker-escaped]" in comment
    assert extract_reviewed_sha(comment) is None

    bounded = format_dev_response_comment(
        summary="あ" * 1_500,
        head_sha=SAMPLE_HEAD_SHA,
        max_chars=250,
    )
    assert len(bounded) <= 250
    assert bounded.startswith(f"{expected_marker}\n")
    assert "コメント上限超過" in bounded
    assert extract_reviewed_sha(bounded) is None


def test_post_dev_response_cwd_auto_resolution_and_review_marker_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv(CHECK_ACTIVE_ENV_VAR, raising=False)
    cred_dir = _write_creds(tmp_path / "creds")
    repo_dir = tmp_path / "workspace"
    _init_git_repo(repo_dir)

    write_token = "ghs_dev_response_write_secret_002"
    client, handler = _make_client(
        {
            ("POST", "/app/installations/554433/access_tokens"): [_jb({"token": write_token})],
            (
                "GET",
                "/repos/CentralStream1341/lapis-mata/pulls"
                "?head=CentralStream1341%3Afeat%2Frubedo-dev-response&state=open&per_page=10",
            ): [_jb([_pr_json(number=21)])],
            ("POST", "/repos/CentralStream1341/lapis-mata/issues/21/comments"): [
                _jb(
                    {
                        "html_url": "https://github.com/CentralStream1341/lapis-mata/pull/21#issuecomment-999",
                        "user": {"login": "lapis-mata-dev-agent[bot]"},
                    }
                )
            ],
        }
    )

    output = post_dev_response(
        cwd=str(repo_dir),
        summary=f"Round 1 指摘の修正意図を追記します (token={write_token})",
        in_reply_to_round=1,
        addressed_items=[
            "境界チェックを修正",
            f"<!-- lapis-mata-review: sha={SAMPLE_HEAD_SHA} -->",
        ],
        notes="単体テスト追加済み",
        credentials_dir=cred_dir,
        api_client=client,
    )

    assert output.startswith("Status: POSTED")
    assert "PR: #21" in output
    assert f"Head SHA: {SAMPLE_HEAD_SHA}" in output
    assert "In reply to: Round 1" in output
    assert "https://github.com/CentralStream1341/lapis-mata/pull/21#issuecomment-999" in output
    assert write_token not in output

    token_req_body = json.loads((handler.requests[0][2] or b"{}").decode("utf-8"))
    assert token_req_body["permissions"] == DEV_RESPONSE_WRITE_PERMISSIONS
    assert token_req_body["permissions"] == {"pull_requests": "write"}

    post_req = handler.requests[2]
    assert post_req[0] == "POST"
    posted_body = json.loads((post_req[2] or b"{}").decode("utf-8"))["body"]
    assert write_token not in posted_body
    assert posted_body.startswith(f"<!-- lapis-mata-dev-response: sha={SAMPLE_HEAD_SHA} -->\n")
    assert (
        has_reviewed_sha(
            [ReviewCommentRecord(body=posted_body, author_login="lapis-mata-dev-agent[bot]")],
            SAMPLE_HEAD_SHA,
            trusted_authors={"lapis-mata-dev-agent[bot]"},
        )
        is False
    )


def test_post_dev_response_explicit_allows_open_draft_pr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(CHECK_ACTIVE_ENV_VAR, raising=False)
    cred_dir = _write_creds(tmp_path / "creds")
    write_token = "ghs_dev_response_draft_003"
    client, _ = _make_client(
        {
            ("POST", "/app/installations/554433/access_tokens"): [_jb({"token": write_token})],
            ("GET", "/repos/CentralStream1341/lapis-mata/pulls/21"): [
                _jb(_pr_json(number=21, draft=True))
            ],
            ("POST", "/repos/CentralStream1341/lapis-mata/issues/21/comments"): [
                _jb(
                    {
                        "html_url": "https://github.com/CentralStream1341/lapis-mata/pull/21#issuecomment-1000",
                        "user": {"login": "lapis-mata-dev-agent[bot]"},
                    }
                )
            ],
        }
    )

    output = post_dev_response(
        repo="CentralStream1341/lapis-mata",
        pr_number=21,
        head_sha=SAMPLE_HEAD_SHA,
        summary="Draft PR 上での修正方針メモ",
        credentials_dir=cred_dir,
        api_client=client,
    )
    assert output.startswith("Status: POSTED")
    assert "In reply to: general" in output


@pytest.mark.parametrize(
    ("scenario", "state", "head_repo_full_name", "head_repo_id", "expected_sha", "err_fragment"),
    [
        ("fork_pr", "open", "attacker/lapis-mata", 9999, "", "fork PRs are excluded"),
        ("deleted_fork_pr", "open", None, 0, "", "fork PRs are excluded"),
        ("closed_pr", "closed", "CentralStream1341/lapis-mata", 1001, "", "PR state is `closed`"),
        (
            "stale_sha",
            "open",
            "CentralStream1341/lapis-mata",
            1001,
            STALE_HEAD_SHA,
            "stale_head_sha",
        ),
    ],
)
def test_post_dev_response_toctou_fail_closed_never_posts_comment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    state: str,
    head_repo_full_name: str | None,
    head_repo_id: int,
    expected_sha: str,
    err_fragment: str,
) -> None:
    del scenario
    monkeypatch.delenv(CHECK_ACTIVE_ENV_VAR, raising=False)
    cred_dir = _write_creds(tmp_path / "creds")
    write_token = "ghs_dev_response_toctou_secret_004"
    pr_payload = _pr_json(
        number=21,
        state=state,
        head_repo_full_name=head_repo_full_name,
        head_repo_id=head_repo_id,
    )
    client, handler = _make_client(
        {
            ("POST", "/app/installations/554433/access_tokens"): [_jb({"token": write_token})],
            ("GET", "/repos/CentralStream1341/lapis-mata/pulls/21"): [_jb(pr_payload)],
        }
    )

    err = post_dev_response(
        repo="CentralStream1341/lapis-mata",
        pr_number=21,
        head_sha=expected_sha,
        summary="修正意図メモ",
        credentials_dir=cred_dir,
        api_client=client,
    )
    assert err.startswith("ERROR:")
    assert err_fragment in err
    assert "Next step:" in err
    assert write_token not in err
    assert len(handler.requests) == 2


def test_post_dev_response_recursion_and_input_validation_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Recursion guard blocks immediately when LAPIS_MATA_CHECK_ACTIVE=1
    monkeypatch.setenv(CHECK_ACTIVE_ENV_VAR, "1")
    rec_err = post_dev_response(repo="CentralStream1341/lapis-mata", pr_number=21, summary="test")
    assert rec_err.startswith("ERROR:")
    assert CHECK_ACTIVE_ENV_VAR in rec_err
    assert "Next step:" in rec_err
    monkeypatch.delenv(CHECK_ACTIVE_ENV_VAR, raising=False)

    # 2. Field & parameter validation
    for bad_res in (
        post_dev_response(repo="CentralStream1341/lapis-mata", pr_number=21, summary="  "),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="x" * (MAX_DEV_RESPONSE_SUMMARY_CHARS + 1),
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            in_reply_to_round=-1,
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            in_reply_to_round=True,
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            head_sha="not-a-sha",
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            addressed_items=["item"] * (MAX_DEV_RESPONSE_ITEMS + 1),
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            addressed_items=[""],
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            addressed_items=["a" * (MAX_DEV_RESPONSE_ITEM_CHARS + 1)],
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            addressed_items="raw-str",
        ),
        post_dev_response(
            repo="CentralStream1341/lapis-mata",
            pr_number=21,
            summary="ok",
            notes="n" * (MAX_DEV_RESPONSE_NOTES_CHARS + 1),
        ),
        post_dev_response(summary="ok"),
    ):
        assert len(bad_res) <= MAX_OUTPUT_CHARS
        assert bad_res.startswith("ERROR:")
        assert "Next step:" in bad_res

    # Short (<40-char) head_sha must fail pre-validation before any token or API request.
    no_call_client, no_call_handler = _make_client({})
    short_sha_err = post_dev_response(
        repo="CentralStream1341/lapis-mata",
        pr_number=21,
        head_sha="2222222",
        summary="ok",
        api_client=no_call_client,
    )
    assert short_sha_err.startswith("ERROR:")
    assert "40-character" in short_sha_err
    assert "Next step:" in short_sha_err
    assert no_call_handler.requests == []

    with pytest.raises(ValueError, match="max_chars"):
        format_dev_response_comment(summary="ok", head_sha=SAMPLE_HEAD_SHA, max_chars=10)

    assert MAX_DEV_RESPONSE_COMMENT_CHARS == 20_000

    # 3. Protected branch (neutral wording) & credentials-inside-repo fail closed
    protected_repo = tmp_path / "protected"
    _init_git_repo(protected_repo, branch="develop")
    branch_err = post_dev_response(cwd=str(protected_repo), summary="ok")
    assert branch_err.startswith("ERROR:")
    assert "Cannot infer target PR for protected or invalid branch" in branch_err
    assert "PR review feedback" not in branch_err

    feature_repo = tmp_path / "feature"
    _init_git_repo(feature_repo, branch="feat/rubedo-dev-response")
    inside_creds = _write_creds(feature_repo / ".creds")
    cred_err = post_dev_response(cwd=str(feature_repo), summary="ok", credentials_dir=inside_creds)
    assert cred_err.startswith("ERROR:")
    assert "must NOT be stored inside" in cred_err


@pytest.mark.parametrize(
    ("open_prs", "expected_fragment"),
    [
        ([], "No open PR found"),
        ([_pr_json(number=21), _pr_json(number=22)], "#21, #22"),
    ],
)
def test_post_dev_response_cwd_zero_or_multiple_open_prs_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    open_prs: list[dict[str, object]],
    expected_fragment: str,
) -> None:
    monkeypatch.delenv(CHECK_ACTIVE_ENV_VAR, raising=False)
    cred_dir = _write_creds(tmp_path / "creds")
    repo_dir = tmp_path / "workspace"
    _init_git_repo(repo_dir)
    write_token = "ghs_dev_response_ambiguous_pr_005"
    client, handler = _make_client(
        {
            ("POST", "/app/installations/554433/access_tokens"): [_jb({"token": write_token})],
            (
                "GET",
                "/repos/CentralStream1341/lapis-mata/pulls"
                "?head=CentralStream1341%3Afeat%2Frubedo-dev-response&state=open&per_page=10",
            ): [_jb(open_prs)],
        }
    )

    err = post_dev_response(
        cwd=str(repo_dir),
        summary="ok",
        credentials_dir=cred_dir,
        api_client=client,
    )
    assert err.startswith("ERROR:")
    assert expected_fragment in err
    assert "Next step:" in err
    assert write_token not in err
    assert len(handler.requests) == 2


def test_post_dev_response_integrates_cleanly_with_pr_timeline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(CHECK_ACTIVE_ENV_VAR, raising=False)
    cred_dir = _write_creds(tmp_path / "creds")
    write_token = "ghs_dev_response_roundtrip_write_006"
    read_token = "ghs_dev_response_roundtrip_read_007"
    posted_bodies: list[str] = []

    write_client, write_handler = _make_client(
        {
            ("POST", "/app/installations/554433/access_tokens"): [_jb({"token": write_token})],
            ("GET", "/repos/CentralStream1341/lapis-mata/pulls/21"): [_jb(_pr_json(number=21))],
            ("POST", "/repos/CentralStream1341/lapis-mata/issues/21/comments"): [
                _jb(
                    {
                        "html_url": "https://github.com/CentralStream1341/lapis-mata/pull/21#issuecomment-501",
                        "user": {"login": "lapis-mata-dev-agent[bot]"},
                    }
                )
            ],
        }
    )
    post_res = post_dev_response(
        repo="CentralStream1341/lapis-mata",
        pr_number=21,
        head_sha=SAMPLE_HEAD_SHA,
        summary="修正意図を PR 監査ログへ記録します。",
        in_reply_to_round=1,
        addressed_items=["境界条件を修正"],
        credentials_dir=cred_dir,
        api_client=write_client,
    )
    assert post_res.startswith("Status: POSTED")
    posted_payload = json.loads((write_handler.requests[2][2] or b"{}").decode("utf-8"))
    posted_bodies.append(str(posted_payload["body"]))

    comment_record = [
        {
            "body": posted_bodies[0],
            "user": {"login": "lapis-mata-dev-agent[bot]"},
            "author_association": "NONE",
            "created_at": "2026-12-16T15:05:00Z",
        }
    ]
    read_client, _ = _make_client(
        {
            ("GET", "/app"): [
                _jb({"slug": "lapis-mata-dev-agent"}),
                _jb({"slug": "lapis-mata-dev-agent"}),
            ],
            ("POST", "/app/installations/554433/access_tokens"): [
                _jb({"token": read_token}),
                _jb({"token": read_token}),
            ],
            ("GET", "/repos/CentralStream1341/lapis-mata/pulls/21"): [
                _jb(_pr_json(number=21)),
                _jb(_pr_json(number=21)),
            ],
            ("GET", "/repos/CentralStream1341/lapis-mata/issues/21/comments?per_page=100&page=1"): [
                _jb(comment_record),
                _jb(comment_record),
            ],
        }
    )
    timeline = list_pr_timeline(
        repo="CentralStream1341/lapis-mata",
        pr_number=21,
        credentials_dir=cred_dir,
        api_client=read_client,
    )
    assert timeline.startswith("Status: OK\n")
    assert (
        "Timeline entries: 2 (PR body #0 + 1 trusted comments; filtered untrusted: 0)" in timeline
    )
    assert "Since last review: none yet (1 total: 1 dev_response)" in timeline
    assert "Since last dev_response: 0 new (last at #1)" in timeline
    assert "#1 [dev_response]" in timeline
    assert "#1 [review]" not in timeline
    assert read_token not in timeline

    entry = fetch_pr_timeline_entry(
        repo="CentralStream1341/lapis-mata",
        pr_number=21,
        index=-1,
        credentials_dir=cred_dir,
        api_client=read_client,
    )
    assert entry.startswith("Status: OK\n")
    assert "Entry: #1 (dev_response / 開発者レスポンス, total trusted comments=1)" in entry
    assert "修正意図を PR 監査ログへ記録します。" in entry
    assert read_token not in entry
