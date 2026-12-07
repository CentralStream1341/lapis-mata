import http.client
import io
import json
import urllib.error
import urllib.request
import urllib.response
from http.client import HTTPMessage
from pathlib import Path
from typing import IO

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from lapis_mata.core.github_api import (
    MAX_API_RESPONSE_BYTES,
    GitHubAPIClient,
    GitHubAPIError,
    _SafeGitHubRedirectHandler,
)
from lapis_mata.core.github_auth import (
    GitHubAuthError,
    generate_app_jwt,
    load_github_app_config,
    mint_installation_token,
)


def _generate_rsa_keypair() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return private_pem, public_pem


def _write_credentials(
    cred_dir: Path,
    *,
    private_pem: str,
    allowed_repos: list[str],
    config_mode: int = 0o600,
    key_mode: int = 0o600,
    key_path_override: Path | None = None,
) -> tuple[Path, Path]:
    cred_dir.mkdir(parents=True, exist_ok=True)
    key_path = key_path_override if key_path_override is not None else cred_dir / "private-key.pem"
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(private_pem, encoding="utf-8")
    key_path.chmod(key_mode)

    config_path = cred_dir / "github-app.json"
    config_path.write_text(
        json.dumps(
            {
                "app_id": "123456",
                "installation_id": "78901234",
                "private_key_path": str(key_path),
                "allowed_repositories": allowed_repos,
            }
        ),
        encoding="utf-8",
    )
    config_path.chmod(config_mode)
    return config_path, key_path


def test_load_github_app_config_validates_permissions_location_and_allowlist(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    cred_dir = tmp_path / "creds"
    private_pem, public_pem = _generate_rsa_keypair()

    _write_credentials(cred_dir, private_pem=private_pem, allowed_repos=["owner/repo"])
    config = load_github_app_config(repo_root, "owner/repo", credentials_dir=cred_dir)
    assert config.app_id == "123456"
    assert config.installation_id == "78901234"

    # Verify RS256 JWT generation with the ephemeral RSA keypair.
    jwt_token, loaded_pem = generate_app_jwt(config, now=1_700_000_000)
    assert loaded_pem == private_pem
    decoded = jwt.decode(
        jwt_token,
        public_pem,
        algorithms=["RS256"],
        options={"verify_exp": False},
    )
    assert decoded["iss"] == "123456"
    assert decoded["iat"] == 1_700_000_000 - 60
    assert decoded["exp"] == 1_700_000_000 + 540

    # Reject unauthorized repository.
    with pytest.raises(GitHubAuthError, match="not authorized"):
        load_github_app_config(repo_root, "other/repo", credentials_dir=cred_dir)

    # Reject overly permissive permissions (0644) on config or private key.
    _write_credentials(
        cred_dir,
        private_pem=private_pem,
        allowed_repos=["owner/repo"],
        config_mode=0o644,
    )
    with pytest.raises(GitHubAuthError, match="overly permissive"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=cred_dir)

    _write_credentials(
        cred_dir,
        private_pem=private_pem,
        allowed_repos=["owner/repo"],
        key_mode=0o640,
    )
    with pytest.raises(GitHubAuthError, match="overly permissive"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=cred_dir)

    # Reject private key placed inside the target repository.
    in_repo_key = repo_root / "private-key.pem"
    _write_credentials(
        cred_dir,
        private_pem=private_pem,
        allowed_repos=["owner/repo"],
        key_path_override=in_repo_key,
    )
    with pytest.raises(GitHubAuthError, match="must NOT be stored inside"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=cred_dir)

    # Reject wildcards in allowed_repositories.
    _write_credentials(cred_dir, private_pem=private_pem, allowed_repos=["owner/*"])
    with pytest.raises(GitHubAuthError, match="Wildcards are forbidden"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=cred_dir)


def test_redirect_handler_blocks_mutating_and_off_host_redirects() -> None:
    # Default GitHubAPIClient() opener must wire _SafeGitHubRedirectHandler.
    default_client = GitHubAPIClient()
    opener_handlers = getattr(default_client._opener, "handlers", [])
    assert isinstance(opener_handlers, list)
    assert any(isinstance(h, _SafeGitHubRedirectHandler) for h in opener_handlers)

    handler = _SafeGitHubRedirectHandler()
    headers = HTTPMessage()
    fp: IO[bytes] = io.BytesIO(b"")

    for method in ("POST", "PATCH"):
        mut_req = urllib.request.Request(
            "https://api.github.com/repos/o/r/pulls",
            data=b"{}",
            method=method,
        )
        with pytest.raises(GitHubAPIError, match="mutating request"):
            handler.redirect_request(
                mut_req,
                fp,
                307,
                "Temporary Redirect",
                headers,
                "https://api.github.com/repos/o/r/pulls",
            )

    get_req = urllib.request.Request("https://api.github.com/repos/o/r/pulls", method="GET")
    with pytest.raises(GitHubAPIError, match="disallowed host"):
        handler.redirect_request(
            get_req,
            fp,
            302,
            "Found",
            headers,
            "https://evil.example.com/steal-auth",
        )

    with pytest.raises(GitHubAPIError, match="disallowed host"):
        handler.redirect_request(
            get_req,
            fp,
            302,
            "Found",
            headers,
            "http://api.github.com/repos/o/r/pulls",
        )

    for bad_redirect in (
        "https://api.github.com:8443/repos/o/r/pulls",
        "https://user:pass@api.github.com/repos/o/r/pulls",
    ):
        with pytest.raises(GitHubAPIError, match="disallowed host"):
            handler.redirect_request(get_req, fp, 302, "Found", headers, bad_redirect)

    # Positive control: GET redirect staying on https://api.github.com is allowed.
    redirected = handler.redirect_request(
        get_req,
        fp,
        302,
        "Found",
        headers,
        "https://api.github.com/repositories/12345/pulls",
    )
    assert redirected is not None
    assert redirected.full_url == "https://api.github.com/repositories/12345/pulls"


def test_load_github_app_config_boundary_cases(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    cred_dir = tmp_path / "creds"
    cred_dir.mkdir(mode=0o700)
    private_pem, _ = _generate_rsa_keypair()

    # 1. Relative private_key_path resolves relative to github-app.json's parent directory.
    rel_key = cred_dir / "private-key.pem"
    rel_key.write_text(private_pem, encoding="utf-8")
    rel_key.chmod(0o600)
    rel_cfg = cred_dir / "github-app.json"
    rel_cfg.write_text(
        json.dumps(
            {
                "app_id": "123456",
                "installation_id": "78901234",
                "private_key_path": "private-key.pem",
                "allowed_repositories": ["owner/repo"],
            }
        ),
        encoding="utf-8",
    )
    rel_cfg.chmod(0o600)
    loaded = load_github_app_config(repo_root, "owner/repo", credentials_dir=cred_dir)
    assert loaded.private_key_path == rel_key.resolve()

    # 2. Symlink in cred_dir pointing to a private key stored inside repo_root is rejected.
    in_repo_key = repo_root / "secret.pem"
    in_repo_key.write_text(private_pem, encoding="utf-8")
    in_repo_key.chmod(0o600)
    symlink_key = cred_dir / "link-key.pem"
    symlink_key.symlink_to(in_repo_key)
    rel_cfg.write_text(
        json.dumps(
            {
                "app_id": "123456",
                "installation_id": "78901234",
                "private_key_path": str(symlink_key),
                "allowed_repositories": ["owner/repo"],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(GitHubAuthError, match="must NOT be stored inside"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=cred_dir)

    # 3. github-app.json stored inside repo_root (directly or via symlink) is rejected.
    in_repo_cfg = repo_root / "github-app.json"
    in_repo_cfg.write_text(rel_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    in_repo_cfg.chmod(0o600)
    with pytest.raises(GitHubAuthError, match="must NOT be stored inside"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=repo_root)

    sym_cred_dir = tmp_path / "sym-creds"
    sym_cred_dir.mkdir(mode=0o700)
    (sym_cred_dir / "github-app.json").symlink_to(in_repo_cfg)
    with pytest.raises(GitHubAuthError, match="must NOT be stored inside"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=sym_cred_dir)

    # 4. Corrupted PEM failing generate_app_jwt must NOT leak raw PEM content.
    corrupt_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "SUPER_SECRET_CORRUPT_KEY_BODY_12345\n"
        "-----END RSA PRIVATE KEY-----"
    )
    bad_cred_dir = tmp_path / "bad-pem"
    _write_credentials(bad_cred_dir, private_pem=corrupt_pem, allowed_repos=["owner/repo"])
    bad_cfg = load_github_app_config(repo_root, "owner/repo", credentials_dir=bad_cred_dir)
    with pytest.raises(GitHubAuthError) as exc_info:
        generate_app_jwt(bad_cfg)
    assert "SUPER_SECRET_CORRUPT_KEY_BODY_12345" not in exc_info.value.message

    # 5. JSON booleans for app_id / installation_id must be rejected.
    bool_cred_dir = tmp_path / "bool-ids"
    bool_cred_dir.mkdir(mode=0o700)
    bool_key = bool_cred_dir / "private-key.pem"
    bool_key.write_text(private_pem, encoding="utf-8")
    bool_key.chmod(0o600)
    bool_cfg = bool_cred_dir / "github-app.json"
    bool_cfg.write_text(
        json.dumps(
            {
                "app_id": True,
                "installation_id": False,
                "private_key_path": str(bool_key),
                "allowed_repositories": ["owner/repo"],
            }
        ),
        encoding="utf-8",
    )
    bool_cfg.chmod(0o600)
    with pytest.raises(GitHubAuthError, match="app_id"):
        load_github_app_config(repo_root, "owner/repo", credentials_dir=bool_cred_dir)


def test_github_api_client_pr_methods_and_error_redaction() -> None:
    token = "ghs_pr_client_secret_token_999999"
    observed: list[tuple[str, str, dict[str, object] | None]] = []

    class _ScriptedHTTPSHandler(urllib.request.BaseHandler):
        def __init__(self, responses: list[object]) -> None:
            self._responses = list(responses)

        def https_open(self, req: urllib.request.Request) -> urllib.response.addinfourl:
            payload = json.loads(req.data.decode("utf-8")) if isinstance(req.data, bytes) else None
            observed.append((req.get_method(), req.full_url, payload))
            nxt = self._responses.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            assert isinstance(nxt, bytes)
            return urllib.response.addinfourl(io.BytesIO(nxt), HTTPMessage(), req.full_url, 200)

    def _make_client(responses: list[object]) -> GitHubAPIClient:
        opener = urllib.request.OpenerDirector()
        opener.add_handler(_ScriptedHTTPSHandler(responses))
        return GitHubAPIClient(opener=opener)

    # 1. find_open_pull_request (empty + non-empty + slash branch URL encoding), create, update.
    pr_obj = {
        "number": 42,
        "html_url": "https://github.com/owner/demo/pull/42",
        "title": "My PR",
        "body": "Body",
        "state": "open",
        "draft": True,
    }
    updated_obj = {**pr_obj, "title": "Updated PR", "body": "New body"}
    client = _make_client(
        [
            json.dumps([]).encode("utf-8"),
            json.dumps([pr_obj]).encode("utf-8"),
            json.dumps(pr_obj).encode("utf-8"),
            json.dumps(updated_obj).encode("utf-8"),
        ]
    )

    none_pr = client.find_open_pull_request(
        token=token,
        owner="owner",
        repo="demo",
        head_branch="feature/a/b",
        base_branch="develop",
    )
    assert none_pr is None
    assert "head=owner%3Afeature%2Fa%2Fb" in observed[0][1]

    found_pr = client.find_open_pull_request(
        token=token,
        owner="owner",
        repo="demo",
        head_branch="feature/a/b",
        base_branch="develop",
    )
    assert found_pr is not None and found_pr.number == 42

    created_pr = client.create_pull_request(
        token=token,
        owner="owner",
        repo="demo",
        title="My PR",
        body="Body",
        head_branch="feature/a/b",
        base_branch="develop",
        draft=True,
    )
    assert created_pr.number == 42 and created_pr.draft is True
    assert observed[2][0] == "POST"
    assert observed[2][2] == {
        "title": "My PR",
        "body": "Body",
        "head": "feature/a/b",
        "base": "develop",
        "draft": True,
    }

    updated_pr = client.update_pull_request(
        token=token,
        owner="owner",
        repo="demo",
        pull_number=42,
        title="Updated PR",
        body="New body",
    )
    assert updated_pr.title == "Updated PR"
    assert observed[3][0] == "PATCH"
    assert observed[3][1].endswith("/repos/owner/demo/pulls/42")

    # 2. HTTP 401/403/404/422 error redaction.
    for status_code in (401, 403, 404, 422):
        http_err = urllib.error.HTTPError(
            "https://api.github.com/repos/owner/demo/pulls",
            status_code,
            "Err",
            HTTPMessage(),
            io.BytesIO(f"failure with {token} and Authorization: Bearer {token}".encode()),
        )
        err_client = _make_client([http_err])
        with pytest.raises(GitHubAPIError) as exc_info:
            err_client.find_open_pull_request(
                token=token,
                owner="owner",
                repo="demo",
                head_branch="feature/x",
                base_branch="develop",
            )
        assert exc_info.value.status_code == status_code
        assert token not in str(exc_info.value)
        assert "[REDACTED]" in str(exc_info.value)

    # 3. URLError redaction, TimeoutError handling, and MAX_API_RESPONSE_BYTES enforcement.
    url_err_client = _make_client([urllib.error.URLError(f"proxy failed {token}")])
    with pytest.raises(GitHubAPIError) as url_exc:
        url_err_client.find_open_pull_request(
            token=token,
            owner="owner",
            repo="demo",
            head_branch="feature/x",
            base_branch="develop",
        )
    assert token not in str(url_exc.value)
    assert "[REDACTED]" in str(url_exc.value)

    http_exc_client = _make_client([http.client.RemoteDisconnected(f"remote closed with {token}")])
    with pytest.raises(GitHubAPIError) as http_proto_exc:
        http_exc_client.find_open_pull_request(
            token=token,
            owner="owner",
            repo="demo",
            head_branch="feature/x",
            base_branch="develop",
        )
    assert "HTTP protocol error" in str(http_proto_exc.value)
    assert token not in str(http_proto_exc.value)
    assert "[REDACTED]" in str(http_proto_exc.value)

    timeout_client = _make_client([TimeoutError("timed out")])
    with pytest.raises(GitHubAPIError, match="timed out"):
        timeout_client.find_open_pull_request(
            token=token,
            owner="owner",
            repo="demo",
            head_branch="feature/x",
            base_branch="develop",
        )

    oversized_client = _make_client([b"x" * (MAX_API_RESPONSE_BYTES + 10)])
    with pytest.raises(GitHubAPIError, match="exceeded maximum allowed size"):
        oversized_client.find_open_pull_request(
            token=token,
            owner="owner",
            repo="demo",
            head_branch="feature/x",
            base_branch="develop",
        )


def test_mint_installation_token_sends_single_repo_minimal_permissions_and_redacts_errors(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    cred_dir = tmp_path / "creds"
    private_pem, _ = _generate_rsa_keypair()
    _write_credentials(cred_dir, private_pem=private_pem, allowed_repos=["owner/demo"])
    config = load_github_app_config(repo_root, "owner/demo", credentials_dir=cred_dir)

    observed_requests: list[tuple[str, str, dict[str, object]]] = []

    class _FakeHTTPSHandler(urllib.request.BaseHandler):
        def __init__(self, *, fail_with_secret: bool = False) -> None:
            self._fail = fail_with_secret

        def https_open(self, req: urllib.request.Request) -> urllib.response.addinfourl:
            body_raw = req.data
            assert isinstance(body_raw, bytes)
            parsed_body = json.loads(body_raw.decode("utf-8"))
            observed_requests.append((req.get_method(), req.full_url, parsed_body))
            if self._fail:
                auth_header = req.get_header("Authorization") or ""
                err_payload = f"denied for {auth_header} ghs_leaked_token_999999".encode()
                raise urllib.error.HTTPError(
                    req.full_url,
                    403,
                    "Forbidden",
                    HTTPMessage(),
                    io.BytesIO(err_payload),
                )
            return urllib.response.addinfourl(
                io.BytesIO(json.dumps({"token": "ghs_minted_install_token_12345"}).encode()),
                HTTPMessage(),
                req.full_url,
                200,
            )

    def _build_fake_opener(*, fail_with_secret: bool) -> urllib.request.OpenerDirector:
        opener = urllib.request.OpenerDirector()
        opener.add_handler(_FakeHTTPSHandler(fail_with_secret=fail_with_secret))
        return opener

    ok_client = GitHubAPIClient(opener=_build_fake_opener(fail_with_secret=False))
    token = mint_installation_token(config, "demo", ok_client)
    assert token == "ghs_minted_install_token_12345"
    assert len(observed_requests) == 1
    method, url, body = observed_requests[0]
    assert method == "POST"
    assert url == "https://api.github.com/app/installations/78901234/access_tokens"
    assert body == {
        "repositories": ["demo"],
        "permissions": {"contents": "write", "pull_requests": "write"},
    }

    fail_client = GitHubAPIClient(opener=_build_fake_opener(fail_with_secret=True))
    with pytest.raises(GitHubAuthError) as exc_info:
        mint_installation_token(config, "demo", fail_client)
    err_msg = exc_info.value.message
    assert "403" in err_msg
    assert "ghs_leaked_token_999999" not in err_msg
    assert "eyJ" not in err_msg
    assert "[REDACTED]" in err_msg
