import base64
import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from http.client import HTTPMessage
from typing import IO

from lapis_mata.core.redaction import redact_secrets
from lapis_mata.core.review_policy import ReviewCommentRecord, normalize_commit_sha

GITHUB_API_BASE_URL: str = "https://api.github.com"
GITHUB_API_HOST: str = "api.github.com"
GITHUB_API_VERSION: str = "2022-11-28"
GITHUB_API_TIMEOUT_SECONDS: float = 30.0
MAX_API_RESPONSE_BYTES: int = 2_097_152
MAX_COMPARE_FILES_LIMIT: int = 300
COMMENTS_PER_PAGE: int = 100
PULLS_PER_PAGE: int = 100
USER_AGENT: str = "lapis-mata"

_LINK_NEXT_RE = re.compile(r'<[^>]+>\s*;\s*rel="next"', re.IGNORECASE)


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


@dataclass(frozen=True)
class PullRequestDetail:
    number: int
    html_url: str
    title: str
    body: str
    state: str
    draft: bool
    head_sha: str
    base_sha: str
    head_ref: str
    base_ref: str
    is_fork: bool
    changed_files_count: int | None = None
    author_login: str = ""
    created_at: str = ""


@dataclass(frozen=True)
class CompareFileDiff:
    filename: str
    status: str
    additions: int
    deletions: int
    diff_section: str
    patch_omitted: bool = False


@dataclass(frozen=True)
class CompareDiffResult:
    diff: str
    changed_files: tuple[str, ...]
    truncated: bool
    truncation_reason: str | None = None
    file_diffs: tuple[CompareFileDiff, ...] = ()


@dataclass(frozen=True)
class PostedCommentResult:
    html_url: str
    author_login: str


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
    if isinstance(number, bool) or not isinstance(number, int) or not isinstance(html_url, str):
        raise GitHubAPIError("GitHub PR response missing required `number` or `html_url`.")
    return PullRequestInfo(
        number=number,
        html_url=html_url,
        title=title if isinstance(title, str) else "",
        body=body if isinstance(body, str) else "",
        state=state if isinstance(state, str) else "open",
        draft=bool(draft),
    )


def _is_fork_pr_payload(head: dict[str, object], base: dict[str, object]) -> bool:
    head_repo = head.get("repo")
    base_repo = base.get("repo")
    if not isinstance(head_repo, dict) or not isinstance(base_repo, dict):
        return True
    head_name = head_repo.get("full_name")
    base_name = base_repo.get("full_name")
    if not isinstance(head_name, str) or not isinstance(base_name, str):
        return True
    if head_name.strip().lower() != base_name.strip().lower():
        return True
    head_id = head_repo.get("id")
    base_id = base_repo.get("id")
    if (
        not isinstance(head_id, bool)
        and not isinstance(base_id, bool)
        and isinstance(head_id, int)
        and isinstance(base_id, int)
        and head_id != base_id
    ):
        return True
    return False


def _parse_pr_detail(payload: object) -> PullRequestDetail:
    if not isinstance(payload, dict):
        raise GitHubAPIError("Unexpected GitHub PR response payload (expected JSON object).")
    number = payload.get("number")
    html_url = payload.get("html_url")
    if isinstance(number, bool) or not isinstance(number, int) or not isinstance(html_url, str):
        raise GitHubAPIError("GitHub PR response missing required `number` or `html_url`.")

    head = payload.get("head")
    base = payload.get("base")
    if not isinstance(head, dict) or not isinstance(base, dict):
        raise GitHubAPIError(f"GitHub PR #{number} response missing `head` or `base`.")

    raw_head_sha = head.get("sha")
    raw_base_sha = base.get("sha")
    if not isinstance(raw_head_sha, str) or not isinstance(raw_base_sha, str):
        raise GitHubAPIError(f"GitHub PR #{number} response missing `head.sha` or `base.sha`.")
    try:
        head_sha = normalize_commit_sha(raw_head_sha)
        base_sha = normalize_commit_sha(raw_base_sha)
    except ValueError as exc:
        raise GitHubAPIError(f"GitHub PR #{number} returned invalid commit SHA: {exc}") from None

    raw_head_ref = head.get("ref")
    raw_base_ref = base.get("ref")
    raw_title = payload.get("title")
    raw_body = payload.get("body")
    raw_state = payload.get("state")
    raw_changed_files = payload.get("changed_files")
    changed_files_count = (
        raw_changed_files
        if isinstance(raw_changed_files, int) and not isinstance(raw_changed_files, bool)
        else None
    )
    user = payload.get("user")
    author_login = user.get("login", "") if isinstance(user, dict) else ""
    raw_created_at = payload.get("created_at")

    return PullRequestDetail(
        number=number,
        html_url=html_url,
        title=raw_title if isinstance(raw_title, str) else "",
        body=raw_body if isinstance(raw_body, str) else "",
        state=raw_state if isinstance(raw_state, str) else "open",
        draft=bool(payload.get("draft", False)),
        head_sha=head_sha,
        base_sha=base_sha,
        head_ref=raw_head_ref if isinstance(raw_head_ref, str) else "",
        base_ref=raw_base_ref if isinstance(raw_base_ref, str) else "",
        is_fork=_is_fork_pr_payload(head, base),
        changed_files_count=changed_files_count,
        author_login=author_login if isinstance(author_login, str) else "",
        created_at=raw_created_at if isinstance(raw_created_at, str) else "",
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

    def _request_json_with_headers(
        self,
        method: str,
        path: str,
        *,
        authorization: str,
        payload: dict[str, object] | None = None,
        secrets: Iterable[str] = (),
    ) -> tuple[object, str]:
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
                resp_headers = response.headers
                link_header = str(resp_headers.get("Link", "")) if resp_headers is not None else ""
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
        except OSError as exc:
            safe_reason = redact_secrets(str(exc), secret_list).strip()
            raise GitHubAPIError(
                f"GitHub API I/O error during {method.upper()} {path}: {safe_reason}"
            ) from None

        try:
            return json.loads(text), link_header
        except json.JSONDecodeError as exc:
            safe_msg = redact_secrets(str(exc), secret_list)
            raise GitHubAPIError(
                f"GitHub API returned invalid JSON for {method.upper()} {path}: {safe_msg}"
            ) from None

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        authorization: str,
        payload: dict[str, object] | None = None,
        secrets: Iterable[str] = (),
    ) -> object:
        data, _ = self._request_json_with_headers(
            method,
            path,
            authorization=authorization,
            payload=payload,
            secrets=secrets,
        )
        return data

    def _request_installation_token(
        self,
        *,
        jwt_token: str,
        installation_id: str,
        repo_name: str,
        permissions: dict[str, str],
        extra_secrets: Iterable[str] = (),
    ) -> str:
        encoded_id = urllib.parse.quote(installation_id, safe="")
        data = self._request_json(
            "POST",
            f"/app/installations/{encoded_id}/access_tokens",
            authorization=f"Bearer {jwt_token}",
            payload={
                "repositories": [repo_name],
                "permissions": dict(permissions),
            },
            secrets=[jwt_token, *extra_secrets],
        )
        if not isinstance(data, dict):
            raise GitHubAPIError("GitHub installation token response missing `token` field.")
        token = data.get("token")
        if not isinstance(token, str) or not token.strip():
            raise GitHubAPIError("GitHub installation token response returned an invalid token.")
        return token

    def create_installation_token(
        self,
        *,
        jwt_token: str,
        installation_id: str,
        repo_name: str,
        extra_secrets: Iterable[str] = (),
    ) -> str:
        return self._request_installation_token(
            jwt_token=jwt_token,
            installation_id=installation_id,
            repo_name=repo_name,
            permissions={
                "contents": "write",
                "pull_requests": "write",
            },
            extra_secrets=extra_secrets,
        )

    def create_scoped_installation_token(
        self,
        *,
        jwt_token: str,
        installation_id: str,
        repo_name: str,
        permissions: dict[str, str],
        extra_secrets: Iterable[str] = (),
    ) -> str:
        return self._request_installation_token(
            jwt_token=jwt_token,
            installation_id=installation_id,
            repo_name=repo_name,
            permissions=permissions,
            extra_secrets=extra_secrets,
        )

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

    def find_open_pull_requests_by_head(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        head_branch: str,
    ) -> list[PullRequestDetail]:
        query = urllib.parse.urlencode(
            {
                "head": f"{owner}:{head_branch}",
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
        return [_parse_pr_detail(item) for item in data]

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

    def get_app_slug(
        self,
        *,
        jwt_token: str,
        extra_secrets: Iterable[str] = (),
    ) -> str:
        data = self._request_json(
            "GET",
            "/app",
            authorization=f"Bearer {jwt_token}",
            secrets=[jwt_token, *extra_secrets],
        )
        if not isinstance(data, dict):
            raise GitHubAPIError("Unexpected GitHub /app response (expected JSON object).")
        slug = data.get("slug")
        if not isinstance(slug, str) or not slug.strip():
            raise GitHubAPIError("GitHub /app response missing valid `slug` field.")
        return slug.strip()

    def list_open_pull_requests(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        max_pages: int = 5,
    ) -> list[PullRequestDetail]:
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")
        results: list[PullRequestDetail] = []

        for page in range(1, max_pages + 1):
            query = urllib.parse.urlencode(
                {
                    "state": "open",
                    "sort": "updated",
                    "direction": "asc",
                    "per_page": str(PULLS_PER_PAGE),
                    "page": str(page),
                }
            )
            path = f"/repos/{encoded_owner}/{encoded_repo}/pulls?{query}"
            data = self._request_json(
                "GET",
                path,
                authorization=f"Bearer {token}",
                secrets=[token],
            )
            if not isinstance(data, list):
                raise GitHubAPIError("Unexpected GitHub PR list response (expected JSON array).")
            for item in data:
                results.append(_parse_pr_detail(item))
            if len(data) < PULLS_PER_PAGE:
                break
        return results

    def get_pull_request(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        pull_number: int,
    ) -> PullRequestDetail:
        path = (
            f"/repos/{urllib.parse.quote(owner, safe='')}/"
            f"{urllib.parse.quote(repo, safe='')}/pulls/{pull_number}"
        )
        data = self._request_json(
            "GET",
            path,
            authorization=f"Bearer {token}",
            secrets=[token],
        )
        return _parse_pr_detail(data)

    def list_pr_comments(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        pull_number: int,
        max_pages: int = 10,
    ) -> list[ReviewCommentRecord]:
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")
        records: list[ReviewCommentRecord] = []

        for page in range(1, max_pages + 1):
            path = (
                f"/repos/{encoded_owner}/{encoded_repo}/issues/{pull_number}/comments"
                f"?per_page={COMMENTS_PER_PAGE}&page={page}"
            )
            data, link_header = self._request_json_with_headers(
                "GET",
                path,
                authorization=f"Bearer {token}",
                secrets=[token],
            )
            if not isinstance(data, list):
                raise GitHubAPIError("Unexpected GitHub comments payload (expected JSON array).")
            for item in data:
                if not isinstance(item, dict):
                    continue
                body = item.get("body")
                user = item.get("user")
                login = user.get("login", "") if isinstance(user, dict) else ""
                association = item.get("author_association", "")
                created_at = item.get("created_at", "")
                if isinstance(body, str):
                    records.append(
                        ReviewCommentRecord(
                            body=body,
                            author_login=login if isinstance(login, str) else "",
                            author_association=association if isinstance(association, str) else "",
                            created_at=created_at if isinstance(created_at, str) else "",
                        )
                    )
            has_next = bool(_LINK_NEXT_RE.search(link_header))
            if len(data) < COMMENTS_PER_PAGE and not has_next:
                break
            if page == max_pages and (has_next or len(data) >= COMMENTS_PER_PAGE):
                raise GitHubAPIError(
                    f"PR comment count exceeded pagination limit "
                    f"({max_pages * COMMENTS_PER_PAGE} comments); aborting to prevent "
                    "duplicate review posting."
                )
        return records

    def post_pr_comment(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        pull_number: int,
        body: str,
    ) -> PostedCommentResult:
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")
        path = f"/repos/{encoded_owner}/{encoded_repo}/issues/{pull_number}/comments"
        data = self._request_json(
            "POST",
            path,
            authorization=f"Bearer {token}",
            payload={"body": body},
            secrets=[token],
        )
        if not isinstance(data, dict):
            raise GitHubAPIError(
                "Unexpected GitHub comment creation payload (expected JSON object)."
            )
        html_url = data.get("html_url")
        user = data.get("user")
        login = user.get("login", "") if isinstance(user, dict) else ""
        return PostedCommentResult(
            html_url=html_url if isinstance(html_url, str) else "",
            author_login=login if isinstance(login, str) else "",
        )

    def compare_commits_diff(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        base_sha: str,
        head_sha: str,
    ) -> CompareDiffResult:
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")
        encoded_base = urllib.parse.quote(base_sha, safe="")
        encoded_head = urllib.parse.quote(head_sha, safe="")
        path = f"/repos/{encoded_owner}/{encoded_repo}/compare/{encoded_base}...{encoded_head}"
        try:
            data = self._request_json(
                "GET",
                path,
                authorization=f"Bearer {token}",
                secrets=[token],
            )
        except GitHubAPIError as exc:
            if exc.status_code == 406:
                return CompareDiffResult(
                    diff="",
                    changed_files=(),
                    truncated=True,
                    truncation_reason="GitHub compare API diff limit exceeded (HTTP 406)",
                )
            raise

        if not isinstance(data, dict):
            raise GitHubAPIError("Unexpected GitHub compare response (expected JSON object).")
        raw_files = data.get("files", [])
        if not isinstance(raw_files, list):
            raise GitHubAPIError("GitHub compare response `files` must be a JSON array.")

        changed_files: list[str] = []
        diff_sections: list[str] = []
        file_diffs: list[CompareFileDiff] = []
        omitted_patch = False

        for entry in raw_files:
            if not isinstance(entry, dict):
                continue
            filename = entry.get("filename")
            if not isinstance(filename, str) or not filename.strip():
                continue
            clean_name = filename.strip()
            changed_files.append(clean_name)
            status = entry.get("status")
            status_label = status if isinstance(status, str) else "modified"
            additions = entry.get("additions")
            deletions = entry.get("deletions")
            add_count = (
                additions if isinstance(additions, int) and not isinstance(additions, bool) else 0
            )
            del_count = (
                deletions if isinstance(deletions, int) and not isinstance(deletions, bool) else 0
            )
            patch = entry.get("patch")
            header = (
                f"diff --git a/{clean_name} b/{clean_name} "
                f"({status_label}, +{add_count}/-{del_count})"
            )
            is_patch_omitted = not isinstance(patch, str)
            if isinstance(patch, str):
                section = f"{header}\n{patch}"
            else:
                omitted_patch = True
                section = f"{header}\n... [patch omitted by GitHub API]"
            diff_sections.append(section)
            file_diffs.append(
                CompareFileDiff(
                    filename=clean_name,
                    status=status_label,
                    additions=add_count,
                    deletions=del_count,
                    diff_section=section,
                    patch_omitted=is_patch_omitted,
                )
            )

        hit_file_limit = len(raw_files) >= MAX_COMPARE_FILES_LIMIT
        truncated = omitted_patch or hit_file_limit
        reasons: list[str] = []
        if hit_file_limit:
            reasons.append(f"GitHub compare API returned >= {MAX_COMPARE_FILES_LIMIT} files")
        if omitted_patch:
            reasons.append("one or more files omitted `patch` (binary or oversized)")

        return CompareDiffResult(
            diff="\n\n".join(diff_sections),
            changed_files=tuple(changed_files),
            truncated=truncated,
            truncation_reason="; ".join(reasons) if reasons else None,
            file_diffs=tuple(file_diffs),
        )

    def get_base_file_text(
        self,
        *,
        token: str,
        owner: str,
        repo: str,
        path: str,
        ref: str,
        max_bytes: int = 102_400,
    ) -> str:
        encoded_owner = urllib.parse.quote(owner, safe="")
        encoded_repo = urllib.parse.quote(repo, safe="")
        encoded_path = "/".join(urllib.parse.quote(part, safe="") for part in path.split("/"))
        encoded_ref = urllib.parse.quote(ref, safe="")
        api_path = (
            f"/repos/{encoded_owner}/{encoded_repo}/contents/{encoded_path}?ref={encoded_ref}"
        )
        try:
            data = self._request_json(
                "GET",
                api_path,
                authorization=f"Bearer {token}",
                secrets=[token],
            )
        except GitHubAPIError as exc:
            if exc.status_code == 404:
                return ""
            raise

        if not isinstance(data, dict):
            return ""
        if data.get("type") != "file" or data.get("encoding") != "base64":
            return ""
        size = data.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0 or size > max_bytes:
            return ""
        raw_content = data.get("content")
        if not isinstance(raw_content, str):
            return ""
        try:
            decoded = base64.b64decode(raw_content.encode("ascii"), validate=False)
        except ValueError, UnicodeEncodeError:
            return ""
        if len(decoded) > max_bytes:
            return ""
        return decoded.decode("utf-8", errors="replace")
