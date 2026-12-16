import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

import jwt

from lapis_mata.core.github_api import GitHubAPIClient, GitHubAPIError
from lapis_mata.core.redaction import redact_secrets

CREDENTIALS_DIR_ENV_VAR: str = "LAPIS_MATA_CREDENTIALS_DIR"
APP_CONFIG_FILENAME: str = "github-app.json"
JWT_EXPIRY_SECONDS: int = 540
JWT_CLOCK_SKEW_SECONDS: int = 60


class GitHubAuthError(RuntimeError):
    """Raised when GitHub App credentials fail validation or token minting."""

    def __init__(self, message: str, next_step: str) -> None:
        super().__init__(message)
        self.message = message
        self.next_step = next_step


@dataclass(frozen=True)
class GitHubAppConfig:
    app_id: str
    installation_id: str
    private_key_path: Path
    allowed_repositories: frozenset[str]
    bot_login: str | None = None


def resolve_credentials_dir() -> Path:
    override = os.environ.get(CREDENTIALS_DIR_ENV_VAR, "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "lapis-mata"


def _resolve_credential_path(path: Path, repo_root: Path | None, label: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise GitHubAuthError(
            f"{label} does not exist or is inaccessible: {path} ({exc})",
            "Place github-app.json and private-key.pem in ~/.config/lapis-mata/ "
            "with chmod 600 (mounted read-only in DevContainer).",
        ) from None

    if repo_root is not None:
        resolved_repo = repo_root.resolve()
        if resolved.is_relative_to(resolved_repo):
            raise GitHubAuthError(
                f"{label} must NOT be stored inside the target Git repository: {resolved}",
                "Move credentials outside the repository (e.g. ~/.config/lapis-mata/) "
                "and never commit secrets into the workspace.",
            )
    return resolved


def _ensure_strict_file_permissions(path: Path, label: str) -> None:
    if not path.is_file():
        raise GitHubAuthError(
            f"{label} is not a regular file: {path}",
            f"Ensure {label} points to a regular file with chmod 600.",
        )
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077 != 0:
        raise GitHubAuthError(
            f"{label} has overly permissive permissions ({oct(mode)}): {path}",
            f"Run `chmod 600 {path}` on the host so group/other users have no access.",
        )


def _load_and_validate_config_file(
    config_path: Path,
    *,
    repo_root: Path | None,
    expected_repo_full_name: str | None,
) -> GitHubAppConfig:
    resolved_config = _resolve_credential_path(config_path, repo_root, "GitHub App config")
    _ensure_strict_file_permissions(resolved_config, "GitHub App config")

    try:
        raw_data = json.loads(resolved_config.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GitHubAuthError(
            f"Failed to read or parse {resolved_config}: {exc}",
            f"Verify {resolved_config} is valid UTF-8 JSON with required GitHub App fields.",
        ) from None

    if not isinstance(raw_data, dict):
        raise GitHubAuthError(
            f"{resolved_config} must contain a JSON object.",
            "Provide app_id, installation_id, private_key_path, and allowed_repositories.",
        )

    raw_app_id = raw_data.get("app_id")
    raw_inst_id = raw_data.get("installation_id")
    raw_key_path = raw_data.get("private_key_path")
    raw_allowed = raw_data.get("allowed_repositories")

    app_id = (
        str(raw_app_id).strip()
        if isinstance(raw_app_id, (str, int)) and not isinstance(raw_app_id, bool)
        else ""
    )
    inst_id = (
        str(raw_inst_id).strip()
        if isinstance(raw_inst_id, (str, int)) and not isinstance(raw_inst_id, bool)
        else ""
    )
    if not app_id or not inst_id:
        raise GitHubAuthError(
            f"{resolved_config} must specify non-empty `app_id` and `installation_id`.",
            "Populate `app_id` and `installation_id` from your GitHub App installation settings.",
        )

    if not isinstance(raw_key_path, str) or not raw_key_path.strip():
        raise GitHubAuthError(
            f"{resolved_config} must specify a non-empty `private_key_path`.",
            "Set `private_key_path` to your chmod 600 PEM file outside the repository.",
        )

    key_candidate = Path(raw_key_path).expanduser()
    if not key_candidate.is_absolute():
        key_candidate = resolved_config.parent / key_candidate
    resolved_key = _resolve_credential_path(key_candidate, repo_root, "GitHub App private key")
    _ensure_strict_file_permissions(resolved_key, "GitHub App private key")

    bot_login: str | None = None
    if "bot_login" in raw_data and raw_data["bot_login"] is not None:
        raw_bot_login = raw_data["bot_login"]
        if not isinstance(raw_bot_login, str) or not raw_bot_login.strip():
            raise GitHubAuthError(
                f"{resolved_config} `bot_login` must be a non-empty string when specified.",
                'Set `bot_login` to "<app-slug>[bot]" or omit it for automatic /app resolution.',
            )
        bot_login = raw_bot_login.strip()

    if not isinstance(raw_allowed, list) or not raw_allowed:
        target_hint = expected_repo_full_name or "owner/repo"
        raise GitHubAuthError(
            f"{resolved_config} must specify a non-empty `allowed_repositories` allowlist.",
            f'Add "{target_hint}" to `allowed_repositories` in {resolved_config}.',
        )

    allowed_repos: set[str] = set()
    for entry in raw_allowed:
        if not isinstance(entry, str) or "/" not in entry.strip():
            raise GitHubAuthError(
                f"Invalid repository entry in `allowed_repositories`: {entry!r}",
                'Use explicit "owner/repo" entries (no wildcards) in `allowed_repositories`.',
            )
        cleaned = entry.strip()
        if any(ch in cleaned for ch in ("*", "?", "[")):
            raise GitHubAuthError(
                f"Wildcards are forbidden in `allowed_repositories`: {cleaned!r}",
                'List exact "owner/repo" identifiers in `allowed_repositories`.',
            )
        allowed_repos.add(cleaned)

    if expected_repo_full_name is not None:
        if expected_repo_full_name.lower() not in {r.lower() for r in allowed_repos}:
            raise GitHubAuthError(
                f"Repository `{expected_repo_full_name}` is not authorized in "
                "`allowed_repositories`.",
                f'Verify the target repo or add "{expected_repo_full_name}" to {resolved_config}.',
            )

    return GitHubAppConfig(
        app_id=app_id,
        installation_id=inst_id,
        private_key_path=resolved_key,
        allowed_repositories=frozenset(allowed_repos),
        bot_login=bot_login,
    )


def load_github_app_config(
    repo_root: Path,
    expected_repo_full_name: str,
    *,
    credentials_dir: Path | None = None,
) -> GitHubAppConfig:
    """Load and strictly validate GitHub App config and private key location/permissions."""
    cred_dir = credentials_dir if credentials_dir is not None else resolve_credentials_dir()
    return _load_and_validate_config_file(
        cred_dir / APP_CONFIG_FILENAME,
        repo_root=repo_root,
        expected_repo_full_name=expected_repo_full_name,
    )


def load_github_app_config_for_review(
    *,
    expected_repo_full_name: str | None = None,
    credentials_dir: Path | None = None,
) -> GitHubAppConfig:
    """Load and validate GitHub App config for API-only review queue operations."""
    cred_dir = credentials_dir if credentials_dir is not None else resolve_credentials_dir()
    return _load_and_validate_config_file(
        cred_dir / APP_CONFIG_FILENAME,
        repo_root=None,
        expected_repo_full_name=expected_repo_full_name,
    )


def generate_app_jwt(
    config: GitHubAppConfig,
    *,
    now: int | None = None,
) -> tuple[str, str]:
    """Generate a short-lived RS256 GitHub App JWT. Returns ``(jwt_token, private_key_pem)``."""
    try:
        private_key_pem = config.private_key_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise GitHubAuthError(
            f"Failed to read GitHub App private key: {exc}",
            f"Verify {config.private_key_path} exists and is readable.",
        ) from None

    issued_at = int(time.time()) if now is None else now
    claims = {
        "iat": issued_at - JWT_CLOCK_SKEW_SECONDS,
        "exp": issued_at + JWT_EXPIRY_SECONDS,
        "iss": config.app_id,
    }
    try:
        token = jwt.encode(claims, private_key_pem, algorithm="RS256")
    except Exception as exc:
        safe_detail = redact_secrets(str(exc), [private_key_pem])
        raise GitHubAuthError(
            f"Failed to sign GitHub App JWT: {safe_detail}",
            "Verify private-key.pem is a valid RSA private key downloaded from GitHub App.",
        ) from None

    return token, private_key_pem


def mint_installation_token(
    config: GitHubAppConfig,
    repo_name: str,
    api_client: GitHubAPIClient,
    *,
    permissions: dict[str, str] | None = None,
) -> str:
    """Exchange a short-lived App JWT for a single-repo, minimal-permission installation token."""
    jwt_token, private_key_pem = generate_app_jwt(config)
    try:
        if permissions is not None:
            return api_client.create_scoped_installation_token(
                jwt_token=jwt_token,
                installation_id=config.installation_id,
                repo_name=repo_name,
                permissions=permissions,
                extra_secrets=[private_key_pem],
            )
        return api_client.create_installation_token(
            jwt_token=jwt_token,
            installation_id=config.installation_id,
            repo_name=repo_name,
            extra_secrets=[private_key_pem],
        )
    except GitHubAPIError as exc:
        safe_msg = redact_secrets(str(exc), [jwt_token, private_key_pem])
        raise GitHubAuthError(
            f"Failed to mint GitHub App installation token: {safe_msg}",
            "Verify GitHub App ID, installation ID, repository installation, "
            "and requested repository permissions.",
        ) from None


def resolve_app_bot_login(
    config: GitHubAppConfig,
    api_client: GitHubAPIClient,
) -> str:
    """Resolve `<app-slug>[bot]` from GET /app and verify optional config `bot_login`."""
    jwt_token, private_key_pem = generate_app_jwt(config)
    try:
        slug = api_client.get_app_slug(
            jwt_token=jwt_token,
            extra_secrets=[private_key_pem],
        )
    except GitHubAPIError as exc:
        safe_msg = redact_secrets(str(exc), [jwt_token, private_key_pem])
        raise GitHubAuthError(
            f"Failed to resolve GitHub App bot login via /app: {safe_msg}",
            "Verify GitHub App ID and private key in ~/.config/lapis-mata/.",
        ) from None

    resolved = f"{slug}[bot]"
    if config.bot_login is not None and config.bot_login.lower() != resolved.lower():
        raise GitHubAuthError(
            f"Configured `bot_login` ({config.bot_login!r}) does not match GitHub App slug "
            f"({resolved!r}).",
            f'Update `bot_login` to "{resolved}" or remove it from github-app.json.',
        )
    return resolved
