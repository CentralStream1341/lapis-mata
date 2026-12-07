import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from http.client import HTTPMessage
from typing import IO

from lapis_mata.core.redaction import redact_secrets

GITHUB_API_BASE_URL: str = "https://api.github.com"
GITHUB_API_HOST: str = "api.github.com"
GITHUB_API_VERSION: str = "2022-11-28"
GITHUB_API_TIMEOUT_SECONDS: float = 30.0
MAX_API_RESPONSE_BYTES: int = 1_048_576
USER_AGENT: str = "lapis-mata"


class GitHubAPIError(RuntimeError):
    """Raised when a GitHub REST API call fails or violates transport safety rules."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class PullRequestInfo:
    number: int
    html_url: str
    title: str
    body: str
    state: str
    draft: bool


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject mutating redirects and any redirect leaving https://api.github.com."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        method = req.get_method().upper()
        if method not in {"GET", "HEAD"}:
            raise GitHubAPIError(
                f"Refused HTTP {code} redirect for mutating request ({method}).",
                status_code=code,
            )
        parsed = urllib.parse.urlparse(newurl)
        if (
            parsed.scheme.lower() != "https"
            or (parsed.hostname or "").lower() != GITHUB_API_HOST
            or parsed.port not in (None, 443)
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise GitHubAPIError(
                f"Refused HTTP {code} redirect to disallowed host, port, userinfo, or scheme: "
                f"{parsed.scheme}://{parsed.hostname}",
                status_code=code,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_bounded_body(stream: IO[bytes], max_bytes: int = MAX_API_RESPONSE_BYTES) -> str:
    raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise GitHubAPIError(
            f"GitHub API response exceeded maximum allowed size ({max_bytes} bytes)."
        )
    return raw.decode("utf-8", errors="replace")


def _parse_pr_info(payload: object) -> PullRequestInfo:
    if not isinstance(payload, dict):
        raise GitHubAPIError("Unexpected GitHub PR response payload (expected JSON object).")
    number = payload.get("number")
    html_url = payload.get("html_url")
    title = payload.get("title", "")
    body = payload.get("body")
    state = payload.get("state", "open")
    draft = payload.get("draft", False)
    if not isinstance(number, int) or not isinstance(html_url, str):
        raise GitHubAPIError("GitHub PR response missing required `number` or `html_url`.")
    return PullRequestInfo(
        number=number,
        html_url=html_url,
        title=title if isinstance(title, str) else "",
        body=body if isinstance(body, str) else "",
        state=state if isinstance(state, str) else "open",
        draft=bool(draft),
    )


class GitHubAPIClient:
    """Minimal stdlib urllib.request GitHub REST API client with strict safety guards."""

    def __init__(
        self,
        *,
        base_url: str = GITHUB_API_BASE_URL,
        timeout: float = GITHUB_API_TIMEOUT_SECONDS,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._opener = opener or urllib.request.build_opener(_SafeGitHubRedirectHandler())

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        authorization: str,
        payload: dict[str, object] | None = None,
        secrets: Iterable[str] = (),
    ) -> object:
        url = f"{self._base_url}{path}"
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": authorization,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": USER_AGENT,
        }
        if body_bytes is not None:
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            url=url,
            data=body_bytes,
            headers=headers,
            method=method.upper(),
        )
        secret_list = list(secrets)
        secret_list.append(authorization)

        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                text = _read_bounded_body(response)
        except GitHubAPIError:
            raise
        except urllib.error.HTTPError as exc:
            try:
                err_body = _read_bounded_body(exc, max_bytes=16_384)
            except Exception:
                err_body = ""
            safe_detail = redact_secrets(err_body or str(exc.reason), secret_list).strip()
            raise GitHubAPIError(
                f"GitHub API {method.upper()} {path} failed with HTTP {exc.code}: {safe_detail}",
                status_code=exc.code,
            ) from None
        except urllib.error.URLError as exc:
            safe_reason = redact_secrets(str(exc.reason), secret_list).strip()
            raise GitHubAPIError(
                f"GitHub API network error during {method.upper()} {path}: {safe_reason}"
            ) from None
        except http.client.HTTPException as exc:
            safe_reason = redact_secrets(str(exc), secret_list).strip()
            raise GitHubAPIError(
                f"GitHub API HTTP protocol error during {method.upper()} {path}: {safe_reason}"
            ) from None
        except TimeoutError:
            raise GitHubAPIError(
                f"GitHub API {method.upper()} {path} timed out after {self._timeout:.0f}s."
            ) from None

        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            safe_msg = redact_secrets(str(exc), secret_list)
            raise GitHubAPIError(
                f"GitHub API returned invalid JSON for {method.upper()} {path}: {safe_msg}"
            ) from None

    def create_installation_token(
        self,
        *,
        jwt_token: str,
        installation_id: str,
        repo_name: str,
        extra_secrets: Iterable[str] = (),
    ) -> str:
        encoded_id = urllib.parse.quote(installation_id, safe="")
        data = self._request_json(
            "POST",
            f"/app/installations/{encoded_id}/access_tokens",
            authorization=f"Bearer {jwt_token}",
            payload={
                "repositories": [repo_name],
                "permissions": {
                    "contents": "write",
                    "pull_requests": "write",
                },
            },
            secrets=[jwt_token, *extra_secrets],
        )
        if not isinstance(data, dict):
            raise GitHubAPIError("GitHub installation token response missing `token` field.")
        token = data.get("token")
        if not isinstance(token, str) or not token.strip():
            raise GitHubAPIError("GitHub installation token response returned an invalid token.")
        return token

    def find_open_pull_request(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        head_branch: str,
        base_branch: str,
    ) -> PullRequestInfo | None:
        query = urllib.parse.urlencode(
            {
                "head": f"{owner}:{head_branch}",
                "base": base_branch,
                "state": "open",
                "per_page": "10",
            }
        )
        path = (
            f"/repos/{urllib.parse.quote(owner, safe='')}/"
            f"{urllib.parse.quote(repo, safe='')}/pulls?{query}"
        )
        data = self._request_json(
            "GET",
            path,
            authorization=f"Bearer {token}",
            secrets=[token],
        )
        if not isinstance(data, list):
            raise GitHubAPIError("Unexpected GitHub PR list response (expected JSON array).")
        if not data:
            return None
        return _parse_pr_info(data[0])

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
        path = (
            f"/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(repo, safe='')}/pulls"
        )
        data = self._request_json(
            "POST",
            path,
            authorization=f"Bearer {token}",
            payload={
                "title": title,
                "body": body,
                "head": head_branch,
                "base": base_branch,
                "draft": draft,
            },
            secrets=[token],
        )
        return _parse_pr_info(data)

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
        path = (
            f"/repos/{urllib.parse.quote(owner, safe='')}/"
            f"{urllib.parse.quote(repo, safe='')}/pulls/{pull_number}"
        )
        data = self._request_json(
            "PATCH",
            path,
            authorization=f"Bearer {token}",
            payload={
                "title": title,
                "body": body,
            },
            secrets=[token],
        )
        return _parse_pr_info(data)
