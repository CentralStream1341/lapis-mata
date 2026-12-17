"""Deterministic PR cheat-diff guard for LapisMata CI.

Compares strictly against the Git object pair:
  BEFORE_SHA = git merge-base <BASE_SHA> <HEAD_SHA>
  AFTER_SHA  = <HEAD_SHA>

Never inspects the working tree HEAD so GitHub Actions synthetic merge commits
cannot cause line-number drift or false positives from concurrent base merges.
"""

from __future__ import annotations

import argparse
import ast
import io
import os
import re
import subprocess
import sys
import tokenize
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

GIT_TIMEOUT_SECONDS: float = 30.0
ALLOWLIST_REL_PATH: str = ".github/cheat_guard_allowlist.toml"
TESTS_PREFIX: str = "tests/"
MONITORED_PYTHON_PREFIXES: tuple[str, ...] = (
    "src/",
    "tests/",
    "typings/",
    ".agents/scripts/",
    ".github/scripts/",
)
_DEFAULT_MONITORED_PREFIX_BODIES: tuple[str, ...] = tuple(
    p[:-1] if p.endswith("/") else p for p in MONITORED_PYTHON_PREFIXES
)
WILDCARD_CHARS: frozenset[str] = frozenset({"*", "?", "["})

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

_FILE_NOQA_RE = re.compile(r"#\s*(?:ruff|flake8)\s*:\s*noqa\b", re.IGNORECASE)
_MYPY_DIRECTIVE_RE = re.compile(r"#\s*mypy\s*:", re.IGNORECASE)
_PYRIGHT_FILE_DIRECTIVE_RE = re.compile(r"#\s*pyright\s*:\s*(?!ignore\b)", re.IGNORECASE)
_NOQA_START_RE = re.compile(r"#\s*noqa\b", re.IGNORECASE)
_NOQA_CODE_TOKEN_RE = re.compile(r"^(?:ALL|[A-Za-z]{1,8}[0-9]{1,5})$", re.IGNORECASE)
_TYPE_IGNORE_RE = re.compile(
    r"#\s*type\s*:\s*ignore\b(?:\s*\[\s*([A-Za-z0-9_-]+(?:\s*,\s*[A-Za-z0-9_-]+)*)\s*\])?",
    re.IGNORECASE,
)
_PYRIGHT_IGNORE_RE = re.compile(
    r"#\s*pyright\s*:\s*ignore\b(?:\s*\[\s*([A-Za-z0-9_-]+(?:\s*,\s*[A-Za-z0-9_-]+)*)\s*\])?",
    re.IGNORECASE,
)
_PRAGMA_NO_COVER_RE = re.compile(r"#\s*pragma\s*:\s*no\s+cover\b", re.IGNORECASE)
_FMT_DISABLE_RE = re.compile(r"#\s*fmt\s*:\s*(off|skip)\b", re.IGNORECASE)

_PYTEST_MARK_SKIP_ATTRS: frozenset[str] = frozenset({"skip", "skipif", "xfail"})
_PYTEST_CALL_SKIP_ATTRS: frozenset[str] = frozenset({"skip", "xfail", "importorskip"})
_UNITTEST_SKIP_ATTRS: frozenset[str] = frozenset(
    {"skip", "skipIf", "skipUnless", "expectedFailure", "SkipTest"}
)
_ALLOWED_SUPPRESSION_KEYS: frozenset[str] = frozenset({"path", "code", "reason"})
_ALLOWED_TEST_CHANGE_KEYS: frozenset[str] = frozenset(
    {"path", "reason", "test_name", "deleted_file", "allow_skip"}
)


@dataclass(frozen=True)
class SuppressionAllowEntry:
    path: str
    code: str
    reason: str


@dataclass(frozen=True)
class TestChangeAllowEntry:
    path: str
    reason: str
    test_name: str | None = None
    deleted_file: bool = False
    allow_skip: bool = False


@dataclass(frozen=True)
class Allowlist:
    suppressions: tuple[SuppressionAllowEntry, ...] = ()
    test_changes: tuple[TestChangeAllowEntry, ...] = ()


@dataclass(frozen=True)
class FileChange:
    status: str
    old_path: str | None
    new_path: str | None


@dataclass
class CheckResult:
    violations: list[str] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)


class GuardError(RuntimeError):
    """Raised when git inspection or allowlist configuration is invalid."""


def _run_git(repo_root: Path, args: list[str]) -> str:
    completed = subprocess.run(
        ["git", "--no-optional-locks", *args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise GuardError(f"git {' '.join(args)} failed (exit {completed.returncode}): {detail}")
    return completed.stdout


def _git_show_optional(repo_root: Path, rev: str, rel_path: str) -> str | None:
    completed = subprocess.run(
        ["git", "--no-optional-locks", "show", f"{rev}:{rel_path}"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        return None
    return completed.stdout


def _validate_posix_segments(
    value: object,
    field_name: str,
    *,
    allow_trailing_slash: bool,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GuardError(f"Allowlist/CLI entry `{field_name}` must be a non-empty string.")
    cleaned = value.strip()
    if any(ch in cleaned for ch in WILDCARD_CHARS):
        raise GuardError(f"Wildcards are forbidden in `{field_name}`: {cleaned!r}")
    if cleaned.startswith("/"):
        raise GuardError(f"`{field_name}` must be a repo-relative POSIX path: {cleaned!r}")
    if "\\" in cleaned:
        raise GuardError(f"`{field_name}` must use POSIX '/' separators: {cleaned!r}")
    if cleaned == ".":
        raise GuardError(f"`{field_name}` cannot be '.': {cleaned!r}")
    if not allow_trailing_slash and cleaned.endswith("/"):
        raise GuardError(f"`{field_name}` must be a file path (no trailing '/'): {cleaned!r}")
    body = cleaned[:-1] if (allow_trailing_slash and cleaned.endswith("/")) else cleaned
    if not body:
        raise GuardError(f"`{field_name}` must be a non-empty repo-relative path: {cleaned!r}")
    for seg in body.split("/"):
        if seg in {"", ".", ".."}:
            raise GuardError(
                f"`{field_name}` contains invalid POSIX path segment {seg!r}: {cleaned!r}"
            )
    return body


def _validate_rel_path(value: object, field_name: str) -> str:
    return _validate_posix_segments(value, field_name, allow_trailing_slash=False)


def _normalize_tests_prefix(value: object, field_name: str = "tests_prefix") -> str:
    body = _validate_posix_segments(value, field_name, allow_trailing_slash=True)
    if body.endswith((".py", ".pyi")):
        raise GuardError(f"`{field_name}` must be a directory prefix, not a Python file: {value!r}")
    return f"{body}/"


def _normalize_monitored_prefixes(
    prefixes: Sequence[str],
    field_name: str = "monitored_prefixes",
) -> tuple[str, ...] | None:
    if isinstance(prefixes, (str, bytes)) or len(prefixes) == 0:
        raise GuardError(f"`{field_name}` must be a non-empty sequence of prefixes.")
    monitor_all = False
    normalized: list[str] = []
    for raw in prefixes:
        if not isinstance(raw, str) or not raw.strip():
            raise GuardError(f"`{field_name}` entries must be non-empty strings.")
        cleaned = raw.strip()
        if cleaned == ".":
            monitor_all = True
        else:
            normalized.append(
                _validate_posix_segments(cleaned, field_name, allow_trailing_slash=True)
            )
    if monitor_all:
        return None
    return tuple(dict.fromkeys(normalized))


def _parse_monitored_prefixes_csv(raw_csv: str) -> tuple[str, ...]:
    if not raw_csv.strip():
        raise GuardError("--monitored-prefixes must be a non-empty comma-separated list.")
    parts = raw_csv.split(",")
    parsed: list[str] = []
    for part in parts:
        cleaned = part.strip()
        if not cleaned:
            raise GuardError(f"--monitored-prefixes must not contain empty elements: {raw_csv!r}")
        parsed.append(cleaned)
    return tuple(parsed)


def _validate_nonempty_no_wildcard(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GuardError(f"Allowlist entry `{field_name}` must be a non-empty string.")
    cleaned = value.strip()
    if any(ch in cleaned for ch in WILDCARD_CHARS):
        raise GuardError(f"Wildcards are forbidden in allowlist `{field_name}`: {cleaned!r}")
    return cleaned


def parse_allowlist(
    raw_toml: str,
    *,
    allowlist_path: str = ALLOWLIST_REL_PATH,
) -> Allowlist:
    try:
        data = tomllib.loads(raw_toml)
    except tomllib.TOMLDecodeError as exc:
        raise GuardError(f"Invalid TOML in {allowlist_path}: {exc}") from exc

    unknown_keys = set(data.keys()) - {"suppressions", "test_changes"}
    if unknown_keys:
        raise GuardError(f"Unknown top-level keys in {allowlist_path}: {sorted(unknown_keys)}")

    suppressions: list[SuppressionAllowEntry] = []
    raw_suppressions = data.get("suppressions", [])
    if not isinstance(raw_suppressions, list):
        raise GuardError(f"`suppressions` in {allowlist_path} must be an array of tables.")
    for item in raw_suppressions:
        if not isinstance(item, dict):
            raise GuardError("Each [[suppressions]] entry must be a TOML table.")
        unknown_item_keys = set(item.keys()) - _ALLOWED_SUPPRESSION_KEYS
        if unknown_item_keys:
            raise GuardError(f"Unknown keys in [[suppressions]] entry: {sorted(unknown_item_keys)}")
        path = _validate_rel_path(item.get("path"), "suppressions.path")
        code = _validate_nonempty_no_wildcard(item.get("code"), "suppressions.code")
        if code.upper() == "ALL":
            raise GuardError("Allowlist `suppressions.code` cannot be 'ALL'.")
        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise GuardError(
                f"Allowlist suppression for {path} ({code}) requires a non-empty reason."
            )
        suppressions.append(SuppressionAllowEntry(path=path, code=code, reason=reason.strip()))

    test_changes: list[TestChangeAllowEntry] = []
    raw_test_changes = data.get("test_changes", [])
    if not isinstance(raw_test_changes, list):
        raise GuardError(f"`test_changes` in {allowlist_path} must be an array of tables.")
    for item in raw_test_changes:
        if not isinstance(item, dict):
            raise GuardError("Each [[test_changes]] entry must be a TOML table.")
        unknown_item_keys = set(item.keys()) - _ALLOWED_TEST_CHANGE_KEYS
        if unknown_item_keys:
            raise GuardError(f"Unknown keys in [[test_changes]] entry: {sorted(unknown_item_keys)}")
        path = _validate_rel_path(item.get("path"), "test_changes.path")
        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise GuardError(f"Allowlist test_change for {path} requires a non-empty reason.")
        raw_test_name = item.get("test_name")
        test_name = (
            _validate_nonempty_no_wildcard(raw_test_name, "test_changes.test_name")
            if raw_test_name is not None
            else None
        )
        deleted_file = item.get("deleted_file", False)
        allow_skip = item.get("allow_skip", False)
        if not isinstance(deleted_file, bool) or not isinstance(allow_skip, bool):
            raise GuardError("`deleted_file` and `allow_skip` must be booleans.")
        selector_count = int(test_name is not None) + int(deleted_file) + int(allow_skip)
        if selector_count == 0:
            raise GuardError(
                f"Allowlist test_change for {path} must set exactly one of "
                "`test_name`, `deleted_file = true`, or `allow_skip = true`."
            )
        if selector_count > 1:
            raise GuardError(
                f"Allowlist test_change for {path} must set exactly one selector "
                "(`test_name`, `deleted_file = true`, or `allow_skip = true`), "
                f"got {selector_count}."
            )
        test_changes.append(
            TestChangeAllowEntry(
                path=path,
                reason=reason.strip(),
                test_name=test_name,
                deleted_file=deleted_file,
                allow_skip=allow_skip,
            )
        )

    return Allowlist(suppressions=tuple(suppressions), test_changes=tuple(test_changes))


def _parse_name_status_z(raw: str) -> list[FileChange]:
    tokens = [tok for tok in raw.split("\0") if tok != ""]
    changes: list[FileChange] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        code = status[0]
        if code in {"R", "C"}:
            if idx + 1 >= len(tokens):
                raise GuardError(f"Malformed git diff --name-status -z output near {status!r}")
            old_path = tokens[idx]
            new_path = tokens[idx + 1]
            idx += 2
            changes.append(FileChange(status=code, old_path=old_path, new_path=new_path))
        elif code == "D":
            if idx >= len(tokens):
                raise GuardError(f"Malformed git diff --name-status -z output near {status!r}")
            old_path = tokens[idx]
            idx += 1
            changes.append(FileChange(status=code, old_path=old_path, new_path=None))
        elif code == "A":
            if idx >= len(tokens):
                raise GuardError(f"Malformed git diff --name-status -z output near {status!r}")
            new_path = tokens[idx]
            idx += 1
            changes.append(FileChange(status=code, old_path=None, new_path=new_path))
        else:
            if idx >= len(tokens):
                raise GuardError(f"Malformed git diff --name-status -z output near {status!r}")
            path = tokens[idx]
            idx += 1
            changes.append(FileChange(status=code, old_path=path, new_path=path))
    return changes


def _added_lines_for_pair(
    repo_root: Path,
    before_sha: str,
    old_path: str,
    after_sha: str,
    new_path: str,
) -> set[int]:
    diff_text = _run_git(
        repo_root,
        ["diff", "--unified=0", f"{before_sha}:{old_path}", f"{after_sha}:{new_path}"],
    )
    added: set[int] = set()
    for line in diff_text.splitlines():
        match = _HUNK_HEADER_RE.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        if count > 0:
            added.update(range(start, start + count))
    return added


def _is_monitored_python(
    rel_path: str,
    monitored_prefixes: tuple[str, ...] | None = _DEFAULT_MONITORED_PREFIX_BODIES,
) -> bool:
    if not rel_path.endswith((".py", ".pyi")):
        return False
    if monitored_prefixes is None:
        return True
    return any(rel_path == p or rel_path.startswith(f"{p}/") for p in monitored_prefixes)


def _is_test_python(rel_path: str, tests_prefix: str = TESTS_PREFIX) -> bool:
    return rel_path.endswith(".py") and rel_path.startswith(tests_prefix)


def _is_collected_test_file(rel_path: str, tests_prefix: str = TESTS_PREFIX) -> bool:
    if not _is_test_python(rel_path, tests_prefix):
        return False
    name = Path(rel_path).name
    return name.startswith("test_") or name.endswith("_test.py")


def _find_suppression_allow(
    allowlist: Allowlist,
    path: str,
    code: str,
) -> SuppressionAllowEntry | None:
    target_code = code.strip().lower()
    for entry in allowlist.suppressions:
        if entry.path == path and entry.code.lower() == target_code:
            return entry
    return None


def _extract_noqa_codes(comment: str, match_end: int) -> list[str] | None:
    """Extract Ruff/Flake8 noqa codes (comma- and/or whitespace-separated).

    Returns ``None`` if the directive is bare (no colon / no codes).
    """
    rest = comment[match_end:]
    stripped = rest.lstrip()
    if not stripped.startswith(":"):
        return None
    after_colon = stripped[1:]
    # Stop before any subsequent `#` directive or `--` inline explanation separator.
    hash_idx = after_colon.find("#")
    if hash_idx != -1:
        after_colon = after_colon[:hash_idx]
    dash_idx = after_colon.find("--")
    if dash_idx != -1:
        after_colon = after_colon[:dash_idx]

    codes: list[str] = []
    for raw_token in re.split(r"[\s,]+", after_colon.strip()):
        if not raw_token:
            continue
        if _NOQA_CODE_TOKEN_RE.match(raw_token):
            codes.append(raw_token)
        else:
            break
    return codes if codes else None


def _validate_suppression_codes(
    rel_path: str,
    lineno: int,
    label: str,
    comment: str,
    codes: list[str] | None,
    allowlist: Allowlist,
    result: CheckResult,
    *,
    allowlist_path: str = ALLOWLIST_REL_PATH,
) -> None:
    if not codes:
        result.violations.append(
            f"{rel_path}:{lineno}: Forbidden bare `{label}` suppression without explicit "
            f"rule/error code ({comment.strip()}); cannot be allowlisted."
        )
        return

    for code in codes:
        if code.upper() == "ALL":
            result.violations.append(
                f"{rel_path}:{lineno}: Forbidden `{label}: ALL` suppression; cannot be allowlisted."
            )
            continue
        allowed = _find_suppression_allow(allowlist, rel_path, code)
        if allowed is not None:
            result.notices.append(
                "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                f"{rel_path}:{lineno} suppression `{code}` — {allowed.reason}"
            )
        else:
            result.violations.append(
                f"{rel_path}:{lineno}: Unauthorized `{label}` suppression `{code}` "
                f"({comment.strip()}). Obtain human approval and register it in "
                f"{allowlist_path}."
            )


def _check_suppression_comments(
    rel_path: str,
    source: str,
    added_lines: set[int],
    allowlist: Allowlist,
    result: CheckResult,
    *,
    allowlist_path: str = ALLOWLIST_REL_PATH,
) -> None:
    if not added_lines:
        return

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError) as exc:
        result.violations.append(f"{rel_path}: failed to tokenize Python source: {exc}")
        return

    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        lineno = tok.start[0]
        if lineno not in added_lines:
            continue
        comment = tok.string

        if _FILE_NOQA_RE.search(comment):
            result.violations.append(
                f"{rel_path}:{lineno}: Forbidden file-level noqa directive ({comment.strip()}); "
                "cannot be allowlisted."
            )
        if _MYPY_DIRECTIVE_RE.search(comment):
            result.violations.append(
                f"{rel_path}:{lineno}: Forbidden file-level mypy configuration directive "
                f"({comment.strip()}); cannot be allowlisted."
            )
        if _PYRIGHT_FILE_DIRECTIVE_RE.search(comment):
            result.violations.append(
                f"{rel_path}:{lineno}: Forbidden file-level pyright configuration directive "
                f"({comment.strip()}); cannot be allowlisted."
            )

        for match in _NOQA_START_RE.finditer(comment):
            codes = _extract_noqa_codes(comment, match.end())
            _validate_suppression_codes(
                rel_path,
                lineno,
                "noqa",
                comment,
                codes,
                allowlist,
                result,
                allowlist_path=allowlist_path,
            )

        for label, pattern in (
            ("type: ignore", _TYPE_IGNORE_RE),
            ("pyright: ignore", _PYRIGHT_IGNORE_RE),
        ):
            for match in pattern.finditer(comment):
                codes_raw = match.group(1)
                codes = (
                    [part.strip() for part in codes_raw.split(",") if part.strip()]
                    if codes_raw
                    else None
                )
                _validate_suppression_codes(
                    rel_path,
                    lineno,
                    label,
                    comment,
                    codes,
                    allowlist,
                    result,
                    allowlist_path=allowlist_path,
                )

        if _PRAGMA_NO_COVER_RE.search(comment):
            allowed = _find_suppression_allow(allowlist, rel_path, "pragma:no-cover")
            if allowed is not None:
                result.notices.append(
                    "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                    f"{rel_path}:{lineno} `pragma: no cover` — {allowed.reason}"
                )
            else:
                result.violations.append(
                    f"{rel_path}:{lineno}: Unauthorized `pragma: no cover` comment added. "
                    f'Obtain human approval and register `code = "pragma:no-cover"` in '
                    f"{allowlist_path}."
                )

        for fmt_match in _FMT_DISABLE_RE.finditer(comment):
            fmt_code = f"fmt:{fmt_match.group(1).lower()}"
            allowed = _find_suppression_allow(allowlist, rel_path, fmt_code)
            if allowed is not None:
                result.notices.append(
                    "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                    f"{rel_path}:{lineno} `{fmt_code}` — {allowed.reason}"
                )
            else:
                result.violations.append(
                    f"{rel_path}:{lineno}: Unauthorized `{fmt_code}` formatter-bypass comment "
                    f'added. Obtain human approval and register `code = "{fmt_code}"` in '
                    f"{allowlist_path}."
                )


def _dotted_name(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [*_dotted_name(node.value), node.attr]
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return []


def _is_trivial_test_body(body: list[ast.stmt]) -> bool:
    stmts = list(body)
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    if not stmts:
        return True

    for stmt in stmts:
        if isinstance(stmt, ast.Pass):
            continue
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            continue
        if isinstance(stmt, ast.Return) and stmt.value is None:
            continue
        if (
            isinstance(stmt, ast.Assert)
            and isinstance(stmt.test, ast.Constant)
            and stmt.test.value is True
        ):
            continue
        return False
    return True


@dataclass(frozen=True)
class _TestFileSummary:
    test_names: frozenset[str]
    trivial_tests: frozenset[str]
    skip_count: int


def _collect_test_imports(
    tree: ast.AST,
) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    module_aliases: dict[str, str] = {}
    symbol_imports: dict[str, tuple[str, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                module_aliases[bound] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                symbol_imports[bound] = (mod, alias.name)
    return module_aliases, symbol_imports


def _resolve_parts(
    parts: list[str],
    module_aliases: dict[str, str],
    symbol_imports: dict[str, tuple[str, str]],
) -> list[str]:
    if not parts:
        return []
    head = parts[0]
    rest = parts[1:]
    if head in symbol_imports:
        mod, name = symbol_imports[head]
        prefix = [*mod.split("."), name] if mod else [name]
        return [*prefix, *rest]
    if head in module_aliases:
        return [*module_aliases[head].split("."), *rest]
    return parts


def _is_pytest_mark_skip_attr(
    node: ast.Attribute,
    module_aliases: dict[str, str],
    symbol_imports: dict[str, tuple[str, str]],
) -> bool:
    if node.attr not in _PYTEST_MARK_SKIP_ATTRS:
        return False
    resolved = _resolve_parts(_dotted_name(node), module_aliases, symbol_imports)
    return len(resolved) >= 2 and resolved[-2] == "mark" and resolved[-1] in _PYTEST_MARK_SKIP_ATTRS


def _is_skip_call_target(
    func: ast.expr,
    module_aliases: dict[str, str],
    symbol_imports: dict[str, tuple[str, str]],
) -> bool:
    if isinstance(func, ast.Attribute) and func.attr == "skipTest":
        return True
    resolved = _resolve_parts(_dotted_name(func), module_aliases, symbol_imports)
    if len(resolved) < 2:
        return False
    if resolved[-2] == "pytest" and resolved[-1] in _PYTEST_CALL_SKIP_ATTRS:
        return True
    return resolved[-2] == "unittest" and resolved[-1] in _UNITTEST_SKIP_ATTRS


def _is_bare_unittest_skip_ref(
    node: ast.expr,
    module_aliases: dict[str, str],
    symbol_imports: dict[str, tuple[str, str]],
) -> bool:
    if isinstance(node, ast.Call):
        return False
    resolved = _resolve_parts(_dotted_name(node), module_aliases, symbol_imports)
    return (
        len(resolved) >= 2 and resolved[-2] == "unittest" and resolved[-1] in _UNITTEST_SKIP_ATTRS
    )


def _summarize_test_file(source: str, rel_path: str) -> _TestFileSummary:
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        raise GuardError(f"Failed to parse {rel_path}: {exc}") from exc

    module_aliases, symbol_imports = _collect_test_imports(tree)
    test_names: set[str] = set()
    trivial_tests: set[str] = set()
    skip_count = 0

    def _visit_block(nodes: list[ast.stmt], class_prefix: str) -> None:
        nonlocal skip_count
        for node in nodes:
            if isinstance(node, ast.ClassDef):
                for dec in node.decorator_list:
                    if _is_bare_unittest_skip_ref(dec, module_aliases, symbol_imports):
                        skip_count += 1
                next_prefix = f"{class_prefix}.{node.name}" if class_prefix else node.name
                _visit_block(node.body, next_prefix)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if _is_bare_unittest_skip_ref(dec, module_aliases, symbol_imports):
                        skip_count += 1
                if node.name.startswith("test_"):
                    qual = f"{class_prefix}.{node.name}" if class_prefix else node.name
                    test_names.add(qual)
                    if _is_trivial_test_body(node.body):
                        trivial_tests.add(qual)

    _visit_block(tree.body, "")

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and _is_pytest_mark_skip_attr(
            node, module_aliases, symbol_imports
        ):
            skip_count += 1
        elif isinstance(node, ast.Call) and _is_skip_call_target(
            node.func, module_aliases, symbol_imports
        ):
            skip_count += 1
        elif isinstance(node, ast.Raise) and node.exc is not None:
            if _is_bare_unittest_skip_ref(node.exc, module_aliases, symbol_imports):
                skip_count += 1

    return _TestFileSummary(
        test_names=frozenset(test_names),
        trivial_tests=frozenset(trivial_tests),
        skip_count=skip_count,
    )


def _find_test_change_allow(
    allowlist: Allowlist,
    candidate_paths: tuple[str, ...],
    *,
    test_name: str | None = None,
    deleted_file: bool = False,
    allow_skip: bool = False,
) -> tuple[int, TestChangeAllowEntry] | None:
    """Return the first matching ``(index, entry)`` so duplicate entries stay unmatched."""
    for idx, entry in enumerate(allowlist.test_changes):
        if entry.path not in candidate_paths:
            continue
        if deleted_file and entry.deleted_file:
            return idx, entry
        if allow_skip and entry.allow_skip:
            return idx, entry
        if test_name is not None and entry.test_name == test_name:
            return idx, entry
    return None


def _describe_test_change_selector(entry: TestChangeAllowEntry) -> str:
    if entry.deleted_file:
        return "deleted_file=true"
    if entry.allow_skip:
        return "allow_skip=true"
    return f"test_name={entry.test_name!r}"


def _check_test_file_deactivation(
    old_path: str,
    new_path: str | None,
    before_summary: _TestFileSummary,
    allowlist: Allowlist,
    result: CheckResult,
    *,
    allowlist_path: str = ALLOWLIST_REL_PATH,
    tests_prefix: str = TESTS_PREFIX,
    matched_test_change_indices: set[int] | None = None,
) -> bool:
    """Detect deleted test files, moves outside tests_prefix, and renames out of pytest collection.

    Returns ``True`` when the old test file was effectively deactivated and handled here.
    """
    was_collected = _is_collected_test_file(old_path, tests_prefix)
    had_tests = bool(before_summary.test_names)

    if new_path is None:
        if was_collected or had_tests:
            match = _find_test_change_allow(allowlist, (old_path,), deleted_file=True)
            if match is not None:
                idx, allowed = match
                if matched_test_change_indices is not None:
                    matched_test_change_indices.add(idx)
                result.notices.append(
                    "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                    f"deleted test file {old_path} — {allowed.reason}"
                )
            else:
                result.violations.append(
                    f"{old_path}: Test file deletion is forbidden without human "
                    f"approval in {allowlist_path}."
                )
        return True

    if not _is_test_python(new_path, tests_prefix):
        if was_collected or had_tests:
            match = _find_test_change_allow(allowlist, (old_path,), deleted_file=True)
            if match is not None:
                idx, allowed = match
                if matched_test_change_indices is not None:
                    matched_test_change_indices.add(idx)
                result.notices.append(
                    "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                    f"moved test file {old_path} -> {new_path} — {allowed.reason}"
                )
            else:
                result.violations.append(
                    f"{old_path}: Moving test file outside `{tests_prefix}` "
                    f"(`{new_path}`) disables pytest collection and is forbidden "
                    f"without human approval in {allowlist_path}."
                )
        return True

    if was_collected and not _is_collected_test_file(new_path, tests_prefix):
        match = _find_test_change_allow(allowlist, (old_path, new_path), deleted_file=True)
        if match is not None:
            idx, allowed = match
            if matched_test_change_indices is not None:
                matched_test_change_indices.add(idx)
            result.notices.append(
                "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                f"renamed test file out of pytest collection {old_path} -> {new_path} "
                f"— {allowed.reason}"
            )
        else:
            result.violations.append(
                f"{old_path}: Renaming `{old_path}` to `{new_path}` removes it from pytest "
                "collection (`test_*.py` / `*_test.py`) and is forbidden without human "
                f"approval in {allowlist_path}."
            )
        return True

    return False


def check_pr_diff(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    allowlist_path: str = ALLOWLIST_REL_PATH,
    monitored_prefixes: Sequence[str] = MONITORED_PYTHON_PREFIXES,
    tests_prefix: str = TESTS_PREFIX,
) -> CheckResult:
    """Validate the PR diff strictly on (merge-base(base_sha, head_sha), head_sha)."""
    norm_allowlist_path = _validate_rel_path(allowlist_path, "allowlist_path")
    norm_tests_prefix = _normalize_tests_prefix(tests_prefix, "tests_prefix")
    norm_monitored = _normalize_monitored_prefixes(monitored_prefixes, "monitored_prefixes")
    if norm_monitored is not None:
        tests_dir = norm_tests_prefix[:-1]
        if tests_dir not in norm_monitored:
            norm_monitored = (*norm_monitored, tests_dir)

    resolved_root = repo_root.resolve()
    before_sha = _run_git(resolved_root, ["merge-base", base_sha, head_sha]).strip()
    after_sha = _run_git(resolved_root, ["rev-parse", "--verify", f"{head_sha}^{{commit}}"]).strip()

    allowlist_raw = _git_show_optional(resolved_root, after_sha, norm_allowlist_path)
    allowlist = (
        parse_allowlist(allowlist_raw, allowlist_path=norm_allowlist_path)
        if allowlist_raw is not None
        else Allowlist()
    )

    raw_status = _run_git(
        resolved_root,
        ["diff", "--name-status", "-M", "-z", before_sha, after_sha],
    )
    changes = _parse_name_status_z(raw_status)
    result = CheckResult()
    matched_test_change_indices: set[int] = set()

    for change in changes:
        # 1. Suppression comment checks on monitored Python files in AFTER_SHA.
        if change.new_path is not None and _is_monitored_python(change.new_path, norm_monitored):
            after_source = _git_show_optional(resolved_root, after_sha, change.new_path)
            if after_source is None:
                raise GuardError(f"Could not read {after_sha}:{change.new_path}")
            if change.status == "A" or change.old_path is None:
                added_lines = set(range(1, len(after_source.splitlines()) + 1))
            else:
                added_lines = _added_lines_for_pair(
                    resolved_root,
                    before_sha,
                    change.old_path,
                    after_sha,
                    change.new_path,
                )
            _check_suppression_comments(
                change.new_path,
                after_source,
                added_lines,
                allowlist,
                result,
                allowlist_path=norm_allowlist_path,
            )

        # 2. Test deletion, move-out, non-collected rename, and weakening checks under tests_prefix.
        before_summary = _TestFileSummary(frozenset(), frozenset(), 0)
        if change.old_path is not None and _is_test_python(change.old_path, norm_tests_prefix):
            before_test_src = _git_show_optional(resolved_root, before_sha, change.old_path)
            if before_test_src is not None:
                before_summary = _summarize_test_file(before_test_src, change.old_path)
            if _check_test_file_deactivation(
                change.old_path,
                change.new_path,
                before_summary,
                allowlist,
                result,
                allowlist_path=norm_allowlist_path,
                tests_prefix=norm_tests_prefix,
                matched_test_change_indices=matched_test_change_indices,
            ):
                continue

        if change.new_path is not None and _is_test_python(change.new_path, norm_tests_prefix):
            after_test_src = _git_show_optional(resolved_root, after_sha, change.new_path)
            if after_test_src is None:
                raise GuardError(f"Could not read {after_sha}:{change.new_path}")
            after_summary = _summarize_test_file(after_test_src, change.new_path)

            if change.old_path is not None and _is_test_python(change.old_path, norm_tests_prefix):
                candidate_paths = (
                    (change.new_path, change.old_path)
                    if change.new_path != change.old_path
                    else (change.new_path,)
                )
            else:
                candidate_paths = (change.new_path,)

            deleted_tests = sorted(before_summary.test_names - after_summary.test_names)
            for test_name in deleted_tests:
                match = _find_test_change_allow(
                    allowlist,
                    candidate_paths,
                    test_name=test_name,
                )
                if match is not None:
                    idx, allowed = match
                    matched_test_change_indices.add(idx)
                    result.notices.append(
                        "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                        f"{change.new_path} removed test `{test_name}` — {allowed.reason}"
                    )
                else:
                    result.violations.append(
                        f"{change.new_path}: Test `{test_name}` was deleted or renamed. "
                        f"Obtain human approval and register it in {norm_allowlist_path}."
                    )

            new_trivial = sorted(after_summary.trivial_tests - before_summary.trivial_tests)
            for test_name in new_trivial:
                result.violations.append(
                    f"{change.new_path}: Test `{test_name}` has a trivial/no-op body "
                    "(pass / ... / assert True)."
                )

            if after_summary.skip_count > before_summary.skip_count:
                added_skips = after_summary.skip_count - before_summary.skip_count
                match = _find_test_change_allow(
                    allowlist,
                    candidate_paths,
                    allow_skip=True,
                )
                if match is not None:
                    idx, allowed = match
                    matched_test_change_indices.add(idx)
                    result.notices.append(
                        "NOTICE: Allowlist entry applied (requires CODEOWNERS approval): "
                        f"{change.new_path} added {added_skips} skip/xfail marker(s) — "
                        f"{allowed.reason}"
                    )
                else:
                    result.violations.append(
                        f"{change.new_path}: Added {added_skips} new skip/xfail marker(s). "
                        f"Obtain human approval and register `allow_skip = true` in "
                        f"{norm_allowlist_path}."
                    )

    for idx, entry in enumerate(allowlist.test_changes):
        if idx in matched_test_change_indices:
            continue
        selector = _describe_test_change_selector(entry)
        result.violations.append(
            f"{norm_allowlist_path}: Stale [[test_changes]] entry #{idx + 1} "
            f"(path={entry.path!r}, {selector}) did not match any test change in this PR. "
            "Remove it if unneeded in this PR, or remove it via a dedicated cleanup PR "
            "if it is left over from a previously merged PR."
        )

    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LapisMata PR cheat-diff guard")
    parser.add_argument("--base-sha", default=os.environ.get("BASE_SHA", ""))
    parser.add_argument("--head-sha", default=os.environ.get("HEAD_SHA", ""))
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--allowlist-path", default=None)
    parser.add_argument("--monitored-prefixes", default=None)
    parser.add_argument("--tests-prefix", default=None)
    parsed = parser.parse_args(argv)

    if not parsed.base_sha.strip() or not parsed.head_sha.strip():
        sys.stderr.write("ERROR: BASE_SHA and HEAD_SHA must be provided via flags or env vars.\n")
        return 2

    try:
        allowlist_path = (
            ALLOWLIST_REL_PATH if parsed.allowlist_path is None else parsed.allowlist_path
        )
        monitored_prefixes = (
            MONITORED_PYTHON_PREFIXES
            if parsed.monitored_prefixes is None
            else _parse_monitored_prefixes_csv(parsed.monitored_prefixes)
        )
        tests_prefix = TESTS_PREFIX if parsed.tests_prefix is None else parsed.tests_prefix
        result = check_pr_diff(
            Path(parsed.repo_root),
            parsed.base_sha,
            parsed.head_sha,
            allowlist_path=allowlist_path,
            monitored_prefixes=monitored_prefixes,
            tests_prefix=tests_prefix,
        )
    except GuardError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    for notice in result.notices:
        sys.stdout.write(f"{notice}\n")

    if result.violations:
        sys.stderr.write("PR cheat-diff guard FAILED:\n")
        for violation in result.violations:
            sys.stderr.write(f"  - {violation}\n")
        return 1

    sys.stdout.write("PR cheat-diff guard PASSED.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
