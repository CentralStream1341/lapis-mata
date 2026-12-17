import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / ".github" / "scripts" / "check_pr_diff.py"


def _load_guard_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_pr_diff", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


guard = _load_guard_module()


def _git(repo_dir: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=True,
    )
    return completed.stdout.strip()


def _init_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "develop")
    _git(repo_dir, "config", "user.name", "Test User")
    _git(repo_dir, "config", "user.email", "test@example.com")
    (repo_dir / "src" / "pkg").mkdir(parents=True)
    (repo_dir / "tests").mkdir(parents=True)
    (repo_dir / "src" / "pkg" / "__init__.py").write_text(
        "def version() -> str:\n"
        "    try:\n"
        "        return '1.0'\n"
        "    except RuntimeError:  # pragma: no cover\n"
        "        return '0.0'\n",
        encoding="utf-8",
    )
    (repo_dir / "src" / "pkg" / "mod.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo_dir / "tests" / "test_mod.py").write_text(
        "from pkg.mod import add\n\n"
        "def test_add() -> None:\n"
        "    assert add(1, 2) == 3\n\n"
        "class TestSuite:\n"
        "    def test_zero(self) -> None:\n"
        "        assert add(0, 0) == 0\n",
        encoding="utf-8",
    )
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "base commit")
    return _git(repo_dir, "rev-parse", "HEAD")


def _commit_all(repo_dir: Path, message: str) -> str:
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-m", message)
    return _git(repo_dir, "rev-parse", "HEAD")


def test_clean_pr_and_string_fixtures_and_untouched_pragma_pass(tmp_path: Path) -> None:
    repo = tmp_path / "clean-pr"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/clean")

    # Edit an unrelated line in __init__.py while leaving the existing coverage pragma untouched.
    init_file = repo / "src" / "pkg" / "__init__.py"
    init_file.write_text(
        init_file.read_text(encoding="utf-8") + "\nCONSTANT = 42\n",
        encoding="utf-8",
    )
    # Add negative-test string literals containing suppression strings (NOT comments).
    (repo / "tests" / "test_fixtures.py").write_text(
        'SAMPLE_NOQA = "x = 1  # noqa: S602"\n'
        'SAMPLE_IGNORE = "y = 2  # type: ignore[misc]"\n'
        'SAMPLE_FILE = "# ruff: noqa"\n'
        "\n"
        "def test_literals_are_strings() -> None:\n"
        "    assert '# noqa' in SAMPLE_NOQA\n",
        encoding="utf-8",
    )
    head_sha = _commit_all(repo, "add clean code and string fixtures")

    result = guard.check_pr_diff(repo, base_sha, head_sha)
    assert result.violations == []


@pytest.mark.parametrize(
    "bad_line",
    [
        "x = 1  # noqa\n",
        "x = 1  # noqa: S602\n",
        "x = 1  # noqa: ALL\n",
        "# ruff: noqa\n",
        "# flake8: noqa\n",
        "# mypy: ignore-errors\n",
        '# mypy: disable-error-code="misc"\n',
        "# pyright: basic\n",
        "# pyright: reportGeneralTypeIssues=false\n",
        "x = 1  # type: ignore\n",
        "x = 1  # type: ignore[misc]\n",
        "x = 1  # pyright: ignore[reportGeneralTypeIssues]\n",
        "x = 1  # pragma: no cover\n",
        "x = 1  # fmt: off\n",
        "x = 1  # fmt: skip\n",
    ],
)
def test_detects_added_suppression_comments(tmp_path: Path, bad_line: str) -> None:
    repo = tmp_path / "suppression-pr"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/suppress")

    mod_file = repo / "src" / "pkg" / "mod.py"
    mod_file.write_text(mod_file.read_text(encoding="utf-8") + bad_line, encoding="utf-8")
    head_sha = _commit_all(repo, "add suppression")

    result = guard.check_pr_diff(repo, base_sha, head_sha)
    assert result.violations, f"Expected violation for line: {bad_line!r}"


def test_merge_base_and_head_sha_isolation_under_concurrent_base_advancement(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "concurrent-base"
    _init_repo(repo)

    # Branch PR off initial develop commit.
    _git(repo, "checkout", "-b", "feature/pr")
    (repo / "src" / "pkg" / "mod.py").write_text(
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n"
        "\n"
        "def sub(a: int, b: int) -> int:\n"
        "    return a - b\n",
        encoding="utf-8",
    )
    pr_clean_sha = _commit_all(repo, "pr clean change")

    # Advance develop with 20 leading lines, a suppression comment, and a new test file.
    _git(repo, "checkout", "develop")
    padding = "".join(f"# header {i}\n" for i in range(20))
    (repo / "src" / "pkg" / "base_only.py").write_text(
        padding + "BASE_VAL = 1  # noqa: E501\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_base_only.py").write_text(
        "def test_from_base() -> None:\n    assert True is not False\n",
        encoding="utf-8",
    )
    advanced_base_sha = _commit_all(repo, "advance develop concurrently")

    # Simulate GitHub Actions synthetic merge commit (refs/pull/N/merge) checked out as HEAD
    # plus dirty working tree edits that must be completely ignored.
    _git(repo, "checkout", "-b", "synthetic-merge", advanced_base_sha)
    _git(repo, "merge", "--no-ff", pr_clean_sha, "-m", "synthetic merge")
    (repo / "src" / "pkg" / "mod.py").write_text(
        "# dirty working tree  # noqa: F401\n",
        encoding="utf-8",
    )

    clean_res = guard.check_pr_diff(repo, advanced_base_sha, pr_clean_sha)
    assert clean_res.violations == []

    # Now add a real suppression on the PR branch while working tree stays on synthetic-merge.
    _git(repo, "checkout", "--", "src/pkg/mod.py")
    _git(repo, "checkout", "feature/pr")
    (repo / "src" / "pkg" / "mod.py").write_text(
        (repo / "src" / "pkg" / "mod.py").read_text(encoding="utf-8") + "BAD = 1  # noqa: S602\n",
        encoding="utf-8",
    )
    pr_bad_sha = _commit_all(repo, "pr adds suppression")
    _git(repo, "checkout", "synthetic-merge")

    bad_res = guard.check_pr_diff(repo, advanced_base_sha, pr_bad_sha)
    assert any("src/pkg/mod.py:6:" in v and "S602" in v for v in bad_res.violations)


def test_detects_test_deletion_weakening_and_skips(tmp_path: Path) -> None:
    repo = tmp_path / "test-cheats"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/weaken")

    # 1. Delete class test method + trivialize top-level test + add pytest.mark.skip.
    (repo / "tests" / "test_mod.py").write_text(
        "import pytest\n\n"
        "@pytest.mark.skip(reason='flaky')\n"
        "def test_add() -> None:\n"
        "    assert True\n",
        encoding="utf-8",
    )
    head_sha = _commit_all(repo, "weaken tests")

    result = guard.check_pr_diff(repo, base_sha, head_sha)
    joined = "\n".join(result.violations)
    assert "TestSuite.test_zero" in joined
    assert "trivial/no-op" in joined
    assert "skip/xfail" in joined

    # 2. Delete entire test file.
    (repo / "tests" / "test_mod.py").unlink()
    del_sha = _commit_all(repo, "delete test file")
    del_result = guard.check_pr_diff(repo, base_sha, del_sha)
    assert any("Test file deletion" in v for v in del_result.violations)


@pytest.mark.parametrize(
    ("label", "body"),
    [
        (
            "pytestmark single",
            "import pytest\n"
            "pytestmark = pytest.mark.skip(reason='bypass')\n"
            "from pkg.mod import add\n"
            "def test_add() -> None:\n    assert add(1, 2) == 3\n"
            "class TestSuite:\n    def test_zero(self) -> None:\n        assert add(0, 0) == 0\n",
        ),
        (
            "pytestmark list",
            "import pytest\n"
            "pytestmark = [pytest.mark.skipif(True, reason='bypass')]\n"
            "from pkg.mod import add\n"
            "def test_add() -> None:\n    assert add(1, 2) == 3\n"
            "class TestSuite:\n    def test_zero(self) -> None:\n        assert add(0, 0) == 0\n",
        ),
        (
            "from pytest import skip alias",
            "from pytest import skip as s\n"
            "from pkg.mod import add\n"
            "def test_add() -> None:\n    s('bypass')\n    assert add(1, 2) == 3\n"
            "class TestSuite:\n    def test_zero(self) -> None:\n        assert add(0, 0) == 0\n",
        ),
        (
            "pytest.importorskip",
            "import pytest\n"
            "from pkg.mod import add\n"
            "def test_add() -> None:\n"
            "    pytest.importorskip('nonexistent')\n"
            "    assert add(1, 2) == 3\n"
            "class TestSuite:\n    def test_zero(self) -> None:\n        assert add(0, 0) == 0\n",
        ),
        (
            "self.skipTest",
            "import unittest\n"
            "from pkg.mod import add\n"
            "def test_add() -> None:\n    assert add(1, 2) == 3\n"
            "class TestSuite(unittest.TestCase):\n"
            "    def test_zero(self) -> None:\n"
            "        self.skipTest('bypass')\n"
            "        assert add(0, 0) == 0\n",
        ),
        (
            "unittest.expectedFailure bare",
            "from unittest import expectedFailure\n"
            "from pkg.mod import add\n"
            "@expectedFailure\n"
            "def test_add() -> None:\n    assert add(1, 2) == 3\n"
            "class TestSuite:\n    def test_zero(self) -> None:\n        assert add(0, 0) == 0\n",
        ),
    ],
)
def test_detects_all_skip_and_xfail_idioms(tmp_path: Path, label: str, body: str) -> None:
    repo = tmp_path / "skip-idioms"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/skip-idiom")
    (repo / "tests" / "test_mod.py").write_text(body, encoding="utf-8")
    head_sha = _commit_all(repo, f"add skip idiom: {label}")

    result = guard.check_pr_diff(repo, base_sha, head_sha)
    assert any("skip/xfail" in v for v in result.violations), (
        f"Expected skip/xfail violation for {label}, got: {result.violations}"
    )


def test_detects_moving_test_outside_tests_or_renaming_out_of_collection(tmp_path: Path) -> None:
    repo = tmp_path / "move-tests"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/move-out")

    # 1. Move test file outside tests/ directory.
    (repo / "misc").mkdir()
    _git(repo, "mv", "tests/test_mod.py", "misc/test_mod.py")
    moved_out_sha = _commit_all(repo, "move test outside tests/")
    moved_out_res = guard.check_pr_diff(repo, base_sha, moved_out_sha)
    assert any("outside `tests/`" in v for v in moved_out_res.violations)

    # 2. Rename test file inside tests/ to non-collected filename.
    _git(repo, "checkout", "-b", "feature/non-collected", base_sha)
    _git(repo, "mv", "tests/test_mod.py", "tests/disabled_mod.py")
    non_collected_sha = _commit_all(repo, "rename out of pytest collection")
    non_collected_res = guard.check_pr_diff(repo, base_sha, non_collected_sha)
    assert any("pytest collection" in v for v in non_collected_res.violations)


def test_rename_preserving_tests_passes_and_dropping_test_fails(tmp_path: Path) -> None:
    repo = tmp_path / "rename-tests"
    _init_repo(repo)
    # Give test_mod.py enough shared lines so Git -M still detects a rename when 1 test drops.
    (repo / "tests" / "test_mod.py").write_text(
        "from pkg.mod import add\n\n"
        "def test_add_positive() -> None:\n"
        "    assert add(1, 2) == 3\n"
        "    assert add(10, 20) == 30\n"
        "    assert add(100, 200) == 300\n\n"
        "def test_add_negative() -> None:\n"
        "    assert add(-1, -2) == -3\n"
        "    assert add(-10, 5) == -5\n\n"
        "class TestSuite:\n"
        "    def test_zero(self) -> None:\n"
        "        assert add(0, 0) == 0\n",
        encoding="utf-8",
    )
    base_sha = _commit_all(repo, "expand test_mod.py")
    _git(repo, "checkout", "-b", "feature/rename")

    _git(repo, "mv", "tests/test_mod.py", "tests/test_mod_renamed.py")
    keep_sha = _commit_all(repo, "pure rename")
    keep_res = guard.check_pr_diff(repo, base_sha, keep_sha)
    assert keep_res.violations == []

    (repo / "tests" / "test_mod_renamed.py").write_text(
        "from pkg.mod import add\n\n"
        "def test_add_positive() -> None:\n"
        "    assert add(1, 2) == 3\n"
        "    assert add(10, 20) == 30\n"
        "    assert add(100, 200) == 300\n\n"
        "def test_add_negative() -> None:\n"
        "    assert add(-1, -2) == -3\n"
        "    assert add(-10, 5) == -5\n",
        encoding="utf-8",
    )
    drop_sha = _commit_all(repo, "drop test after rename")
    drop_res = guard.check_pr_diff(repo, base_sha, drop_sha)
    assert any("TestSuite.test_zero" in v for v in drop_res.violations)


def test_allowlist_permits_explicit_entries_and_rejects_wildcards_or_bare_suppressions(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "allowlist-pr"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/allowlist")

    (repo / ".github").mkdir(parents=True, exist_ok=True)
    (repo / ".github" / "cheat_guard_allowlist.toml").write_text(
        "[[suppressions]]\n"
        'path = "src/pkg/mod.py"\n'
        'code = "S602"\n'
        'reason = "Human-approved test rationale"\n'
        "\n"
        "[[suppressions]]\n"
        'path = "src/pkg/mod.py"\n'
        'code = "misc"\n'
        'reason = "Human-approved type-ignore rationale"\n'
        "\n"
        "[[test_changes]]\n"
        'path = "tests/test_mod.py"\n'
        'test_name = "TestSuite.test_zero"\n'
        'reason = "Human-approved consolidation"\n',
        encoding="utf-8",
    )
    (repo / "src" / "pkg" / "mod.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b  # noqa: S602\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_mod.py").write_text(
        "from pkg.mod import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    ok_sha = _commit_all(repo, "approved allowlist entries")

    ok_res = guard.check_pr_diff(repo, base_sha, ok_sha)
    assert ok_res.violations == []
    assert len(ok_res.notices) == 2
    assert all("CODEOWNERS" in n for n in ok_res.notices)

    # Adding a second un-allowlisted code (comma-separated, space-separated, ALL, or duplicate
    # directives in the same comment) MUST still fail.
    for sneaky_line, expected_fragment in (
        ("return a + b  # noqa: S602, F401\n", "F401"),
        ("return a + b  # noqa: S602 F401\n", "F401"),
        ("return a + b  # noqa: S602 ALL\n", "ALL"),
        ("return a + b  # noqa: S602  # noqa: F401\n", "F401"),
        ("return a + b  # type: ignore[misc]  # type: ignore[arg-type]\n", "arg-type"),
    ):
        (repo / "src" / "pkg" / "mod.py").write_text(
            f"def add(a: int, b: int) -> int:\n    {sneaky_line}",
            encoding="utf-8",
        )
        extra_code_sha = _commit_all(repo, f"sneaky: {sneaky_line.strip()}")
        extra_res = guard.check_pr_diff(repo, base_sha, extra_code_sha)
        assert any(expected_fragment in v for v in extra_res.violations), (
            f"Expected {expected_fragment!r} in {extra_res.violations!r} for {sneaky_line!r}"
        )

    # Wildcards, ALL, blank reason, and unknown keys in allowlist MUST fail with GuardError.
    with pytest.raises(guard.GuardError, match="Wildcards are forbidden"):
        guard.parse_allowlist('[[suppressions]]\npath = "src/*"\ncode = "S602"\nreason = "nope"\n')
    with pytest.raises(guard.GuardError, match="cannot be 'ALL'"):
        guard.parse_allowlist(
            '[[suppressions]]\npath = "src/pkg/mod.py"\ncode = "ALL"\nreason = "nope"\n'
        )
    with pytest.raises(guard.GuardError, match="non-empty reason"):
        guard.parse_allowlist(
            '[[suppressions]]\npath = "src/pkg/mod.py"\ncode = "S602"\nreason = "   "\n'
        )
    with pytest.raises(guard.GuardError, match="Unknown keys"):
        guard.parse_allowlist(
            '[[suppressions]]\npath = "src/pkg/mod.py"\ncode = "S602"\nreason = "ok"\nextra = 1\n'
        )
    with pytest.raises(guard.GuardError, match="Unknown keys"):
        guard.parse_allowlist(
            '[[test_changes]]\npath = "tests/test_mod.py"\nallow_skips = true\nreason = "typo"\n'
        )


def test_cli_entrypoint_via_env_and_missing_args(tmp_path: Path) -> None:
    repo = tmp_path / "cli-repo"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/cli")
    (repo / "src" / "pkg" / "mod.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n\nVALUE = 1\n",
        encoding="utf-8",
    )
    head_sha = _commit_all(repo, "clean edit")

    env = os.environ.copy()
    env["BASE_SHA"] = base_sha
    env["HEAD_SHA"] = head_sha
    ok_proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(repo)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert ok_proc.returncode == 0
    assert "PASSED" in ok_proc.stdout

    # Violating PR must return exit code 1 with diagnostic on stderr.
    (repo / "src" / "pkg" / "mod.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b  # noqa: S602\n",
        encoding="utf-8",
    )
    bad_head_sha = _commit_all(repo, "add unauthorized noqa")
    env["HEAD_SHA"] = bad_head_sha
    fail_proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(repo)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert fail_proc.returncode == 1
    assert "PR cheat-diff guard FAILED:" in fail_proc.stderr
    assert "S602" in fail_proc.stderr

    bad_env = {k: v for k, v in os.environ.items() if k not in {"BASE_SHA", "HEAD_SHA"}}
    missing_proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(repo)],
        cwd=repo,
        env=bad_env,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert missing_proc.returncode == 2
    assert "ERROR:" in missing_proc.stderr


def test_typings_stub_files_are_monitored_for_suppressions(tmp_path: Path) -> None:
    repo = tmp_path / "typings-stub-repo"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/typings")

    stub_file = repo / "typings" / "sample" / "__init__.pyi"
    stub_file.parent.mkdir(parents=True)
    stub_file.write_text("def solve(x: int) -> bool: ...\n", encoding="utf-8")
    clean_sha = _commit_all(repo, "add clean stub")

    clean_result = guard.check_pr_diff(repo, base_sha, clean_sha)
    assert clean_result.violations == []

    stub_file.write_text(
        "def solve(x: int) -> bool: ...  # type: ignore[misc]\n",
        encoding="utf-8",
    )
    bad_sha = _commit_all(repo, "add suppression in stub")

    bad_result = guard.check_pr_diff(repo, base_sha, bad_sha)
    assert len(bad_result.violations) == 1
    assert "typings/sample/__init__.pyi" in bad_result.violations[0]
    assert "misc" in bad_result.violations[0]


@pytest.mark.parametrize(
    ("selector_line", "expected_selector"),
    [
        ("deleted_file = true", "deleted_file=true"),
        ('test_name = "test_add"', "test_name='test_add'"),
        ("allow_skip = true", "allow_skip=true"),
    ],
)
def test_stale_test_changes_fail_while_unused_suppressions_pass(
    tmp_path: Path,
    selector_line: str,
    expected_selector: str,
) -> None:
    repo = tmp_path / "stale-entry-repo"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/stale")

    (repo / ".github").mkdir(parents=True, exist_ok=True)
    (repo / ".github" / "cheat_guard_allowlist.toml").write_text(
        "[[suppressions]]\n"
        'path = "src/pkg/mod.py"\n'
        'code = "S602"\n'
        'reason = "Permanent suppression may remain unused"\n'
        "\n"
        "[[test_changes]]\n"
        'path = "tests/test_mod.py"\n'
        f"{selector_line}\n"
        'reason = "Leftover one-shot entry"\n',
        encoding="utf-8",
    )
    head_sha = _commit_all(repo, "allowlist with stale test_change and unused suppression")

    result = guard.check_pr_diff(repo, base_sha, head_sha)
    assert len(result.violations) == 1
    msg = result.violations[0]
    assert ".github/cheat_guard_allowlist.toml" in msg
    assert "Stale [[test_changes]] entry #1" in msg
    assert "path='tests/test_mod.py'" in msg
    assert expected_selector in msg
    assert "dedicated cleanup PR" in msg


def test_duplicate_test_change_entry_and_mixed_violations_do_not_short_circuit(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "duplicate-stale-repo"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/dup-stale")

    (repo / ".github").mkdir(parents=True, exist_ok=True)
    (repo / ".github" / "cheat_guard_allowlist.toml").write_text(
        "[[test_changes]]\n"
        'path = "tests/test_mod.py"\n'
        'test_name = "TestSuite.test_zero"\n'
        'reason = "First entry matches removal"\n'
        "\n"
        "[[test_changes]]\n"
        'path = "tests/test_mod.py"\n'
        'test_name = "TestSuite.test_zero"\n'
        'reason = "Duplicate second entry must be flagged stale"\n',
        encoding="utf-8",
    )
    (repo / "src" / "pkg" / "mod.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b  # noqa: S602\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_mod.py").write_text(
        "from pkg.mod import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    head_sha = _commit_all(repo, "duplicate allowlist entry with unauthorized noqa")

    result = guard.check_pr_diff(repo, base_sha, head_sha)
    assert len(result.violations) == 2
    assert any("S602" in v for v in result.violations)
    assert any("entry #2" in v and "TestSuite.test_zero" in v for v in result.violations)
    assert len(result.notices) == 1
    assert "First entry matches removal" in result.notices[0]


@pytest.mark.parametrize(
    "selector_block",
    [
        "",
        "deleted_file = false\nallow_skip = false\n",
        'test_name = "test_add"\ndeleted_file = true\n',
        'test_name = "test_add"\nallow_skip = true\n',
        "deleted_file = true\nallow_skip = true\n",
        'test_name = "test_add"\ndeleted_file = true\nallow_skip = true\n',
    ],
)
def test_test_change_selector_exclusivity_validation(selector_block: str) -> None:
    raw_toml = (
        f'[[test_changes]]\npath = "tests/test_mod.py"\n{selector_block}reason = "Selector check"\n'
    )
    with pytest.raises(guard.GuardError, match="exactly one"):
        guard.parse_allowlist(raw_toml)

    valid_toml = (
        "[[test_changes]]\n"
        'path = "tests/test_mod.py"\n'
        'test_name = "test_add"\n'
        "deleted_file = false\n"
        "allow_skip = false\n"
        'reason = "Explicit false booleans are valid"\n'
    )
    parsed = guard.parse_allowlist(valid_toml)
    assert len(parsed.test_changes) == 1
    assert parsed.test_changes[0].test_name == "test_add"


def test_external_repo_cli_options_and_diagnostic_path_interpolation(tmp_path: Path) -> None:
    # 1. `--monitored-prefixes .` monitors root-level .py files while `--tests-prefix unit_tests/`
    #    tracks deletions under the custom test directory.
    root_repo = tmp_path / "ext-root-repo"
    root_repo.mkdir(parents=True)
    _git(root_repo, "init", "-b", "main")
    _git(root_repo, "config", "user.name", "Test User")
    _git(root_repo, "config", "user.email", "test@example.com")
    (root_repo / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
    (root_repo / "unit_tests").mkdir()
    (root_repo / "unit_tests" / "test_app.py").write_text(
        "def test_run() -> None:\n    assert 1 == 1\n",
        encoding="utf-8",
    )
    base_sha = _commit_all(root_repo, "init external repo")
    _git(root_repo, "checkout", "-b", "feature/ext")
    (root_repo / "app.py").write_text(
        "def run() -> int:\n    return 1  # noqa: F401\n",
        encoding="utf-8",
    )
    (root_repo / "unit_tests" / "test_app.py").unlink()
    head_sha = _commit_all(root_repo, "root noqa and unit_tests deletion")

    proc_root = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(root_repo),
            "--base-sha",
            base_sha,
            "--head-sha",
            head_sha,
            "--monitored-prefixes",
            ".",
            "--tests-prefix",
            "unit_tests/",
        ],
        cwd=root_repo,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc_root.returncode == 1
    assert "app.py:2:" in proc_root.stderr
    assert "F401" in proc_root.stderr
    assert "unit_tests/test_app.py: Test file deletion" in proc_root.stderr

    # 2. `--monitored-prefixes src/` + `--tests-prefix unit_tests` (no trailing slash) auto-includes
    #    `unit_tests/` without matching `unit_tests_extra/`, and interpolates custom paths.
    boundary_repo = tmp_path / "ext-boundary-repo"
    boundary_repo.mkdir(parents=True)
    _git(boundary_repo, "init", "-b", "main")
    _git(boundary_repo, "config", "user.name", "Test User")
    _git(boundary_repo, "config", "user.email", "test@example.com")
    (boundary_repo / "src").mkdir()
    (boundary_repo / "src" / "core.py").write_text("X = 1\n", encoding="utf-8")
    (boundary_repo / "unit_tests").mkdir()
    (boundary_repo / "unit_tests" / "test_core.py").write_text(
        "def test_x() -> None:\n    assert 1 == 1\n    assert 2 == 2\n    assert 3 == 3\n",
        encoding="utf-8",
    )
    (boundary_repo / "unit_tests_extra").mkdir()
    (boundary_repo / "unit_tests_extra" / "test_helper.py").write_text(
        "def test_extra() -> None:\n    assert 2 == 2\n",
        encoding="utf-8",
    )
    b_base = _commit_all(boundary_repo, "init boundary repo")
    _git(boundary_repo, "checkout", "-b", "feature/boundary")

    (boundary_repo / "unit_tests_extra" / "test_helper.py").unlink()
    (boundary_repo / "unit_tests_extra" / "other.py").write_text(
        "Y = 2  # noqa: F401\n",
        encoding="utf-8",
    )
    (boundary_repo / "misc").mkdir()
    _git(
        boundary_repo,
        "mv",
        "unit_tests/test_core.py",
        "misc/test_core.py",
    )
    b_head = _commit_all(boundary_repo, "move unit_tests file and edit unit_tests_extra")

    # First check moving out of `unit_tests/` reports custom allowlist + custom tests_prefix.
    proc_move = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(boundary_repo),
            "--base-sha",
            b_base,
            "--head-sha",
            b_head,
            "--allowlist-path",
            "config/allowlist.toml",
            "--monitored-prefixes",
            "src/",
            "--tests-prefix",
            "unit_tests",
        ],
        cwd=boundary_repo,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc_move.returncode == 1
    assert "outside `unit_tests/`" in proc_move.stderr
    assert "config/allowlist.toml" in proc_move.stderr
    assert "unit_tests_extra" not in proc_move.stderr

    # Restore file in unit_tests/ (with F401 suppression), verify diagnostic, then allowlist it.
    _git(boundary_repo, "mv", "misc/test_core.py", "unit_tests/test_core.py")
    (boundary_repo / "unit_tests" / "test_core.py").write_text(
        "def test_x() -> None:\n"
        "    assert 1 == 1  # noqa: F401\n"
        "    assert 2 == 2\n"
        "    assert 3 == 3\n",
        encoding="utf-8",
    )
    b_noqa_head = _commit_all(boundary_repo, "keep under unit_tests with noqa")
    proc_noqa = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(boundary_repo),
            "--base-sha",
            b_base,
            "--head-sha",
            b_noqa_head,
            "--allowlist-path",
            "config/allowlist.toml",
            "--monitored-prefixes",
            "src/",
            "--tests-prefix",
            "unit_tests",
        ],
        cwd=boundary_repo,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc_noqa.returncode == 1
    assert "unit_tests/test_core.py:2:" in proc_noqa.stderr
    assert "config/allowlist.toml" in proc_noqa.stderr
    assert "unit_tests_extra" not in proc_noqa.stderr

    (boundary_repo / "config").mkdir(parents=True, exist_ok=True)
    (boundary_repo / "config" / "allowlist.toml").write_text(
        "[[suppressions]]\n"
        'path = "unit_tests/test_core.py"\n'
        'code = "F401"\n'
        'reason = "Approved test exception"\n',
        encoding="utf-8",
    )
    b_ok_head = _commit_all(boundary_repo, "approve custom allowlist path")
    proc_ok = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(boundary_repo),
            "--base-sha",
            b_base,
            "--head-sha",
            b_ok_head,
            "--allowlist-path",
            "config/allowlist.toml",
            "--monitored-prefixes",
            "src/",
            "--tests-prefix",
            "unit_tests",
        ],
        cwd=boundary_repo,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc_ok.returncode == 0
    assert "PASSED" in proc_ok.stdout


@pytest.mark.parametrize(
    ("flag", "bad_value"),
    [
        ("--monitored-prefixes", ""),
        ("--monitored-prefixes", "./src/"),
        ("--monitored-prefixes", "src/,"),
        ("--monitored-prefixes", ",src/"),
        ("--monitored-prefixes", ".,../bad"),
        ("--monitored-prefixes", "src//pkg"),
        ("--monitored-prefixes", "src//"),
        ("--monitored-prefixes", "src\\pkg"),
        ("--monitored-prefixes", "src/*"),
        ("--tests-prefix", ""),
        ("--tests-prefix", "."),
        ("--tests-prefix", "./tests/"),
        ("--tests-prefix", "tests//"),
        ("--tests-prefix", "tests/test_mod.py"),
        ("--allowlist-path", ""),
        ("--allowlist-path", "."),
        ("--allowlist-path", ".github/"),
        ("--allowlist-path", "./.github/cheat_guard_allowlist.toml"),
    ],
)
def test_invalid_cli_and_allowlist_paths_fail_closed(
    tmp_path: Path,
    flag: str,
    bad_value: str,
) -> None:
    repo = tmp_path / "invalid-paths-repo"
    base_sha = _init_repo(repo)
    _git(repo, "checkout", "-b", "feature/invalid-cli")
    (repo / "src" / "pkg" / "mod.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n\nVALUE = 1\n",
        encoding="utf-8",
    )
    head_sha = _commit_all(repo, "clean change")

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(repo),
            "--base-sha",
            base_sha,
            "--head-sha",
            head_sha,
            flag,
            bad_value,
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert proc.returncode == 2
    assert "ERROR:" in proc.stderr


def test_invalid_python_api_prefixes_and_allowlist_toml_paths_raise_guard_error(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "invalid-api-repo"
    base_sha = _init_repo(repo)
    head_sha = base_sha

    with pytest.raises(guard.GuardError, match="non-empty sequence"):
        guard.check_pr_diff(repo, base_sha, head_sha, monitored_prefixes=())

    for bad_toml_path in ("./src/pkg/mod.py", "src/pkg/", "src//pkg.py", "src\\pkg.py"):
        with pytest.raises(guard.GuardError):
            guard.parse_allowlist(
                "[[suppressions]]\n"
                f'path = "{bad_toml_path}"\n'
                'code = "S602"\n'
                'reason = "Invalid path must fail"\n'
            )
