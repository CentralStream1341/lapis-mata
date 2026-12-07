import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"


def _resolve_lint_imports() -> str:
    candidate = Path(sys.executable).parent / "lint-imports"
    if candidate.is_file():
        return str(candidate)
    found = shutil.which("lint-imports")
    assert found is not None, "lint-imports is not installed in this environment"
    return found


def _run_import_linter_in_tmp(
    tmp_path: Path,
    core_files: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    shutil.copy2(PYPROJECT_PATH, tmp_path / "pyproject.toml")

    pkg_root = tmp_path / "src" / "lapis_mata"
    core_dir = pkg_root / "core"
    core_dir.mkdir(parents=True)
    (pkg_root / "__init__.py").write_text('__version__ = "0.0.0"\n', encoding="utf-8")
    (pkg_root / "server.py").write_text(
        "mcp = object()\ndef ping() -> str:\n    return 'pong'\n",
        encoding="utf-8",
    )
    (core_dir / "__init__.py").write_text("", encoding="utf-8")

    for rel_path, content in core_files.items():
        file_path = core_dir / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        for parent in file_path.parents:
            if parent == core_dir:
                break
            init_file = parent / "__init__.py"
            if not init_file.exists():
                init_file.write_text("", encoding="utf-8")
        file_path.write_text(content, encoding="utf-8")

    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH", "")
    src_path = str(tmp_path / "src")
    env["PYTHONPATH"] = (
        f"{src_path}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else src_path
    )

    return subprocess.run(
        [_resolve_lint_imports(), "--no-cache"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )


def test_import_linter_real_config_keeps_clean_core_module(tmp_path: Path) -> None:
    completed = _run_import_linter_in_tmp(
        tmp_path,
        {
            "clean.py": "from pathlib import Path\nROOT = Path('.')\n",
            "sub/helper.py": "from lapis_mata.core.clean import ROOT\nVALUE = str(ROOT)\n",
        },
    )

    combined = f"{completed.stdout}\n{completed.stderr}"
    assert completed.returncode == 0, f"Expected clean core to pass import-linter:\n{combined}"
    assert "KEPT" in combined


@pytest.mark.parametrize(
    ("rel_path", "forbidden_import"),
    [
        ("violator.py", "import mcp\n"),
        ("violator.py", "from mcp.server.mcpserver import MCPServer\n"),
        ("violator.py", "from lapis_mata import server\n"),
        ("violator.py", "from lapis_mata.server import mcp\n"),
        ("sub/nested.py", "from mcp.server.mcpserver import MCPServer\n"),
        ("sub/nested.py", "from lapis_mata.server import ping\n"),
    ],
)
def test_import_linter_real_config_rejects_core_boundary_violations(
    tmp_path: Path,
    rel_path: str,
    forbidden_import: str,
) -> None:
    completed = _run_import_linter_in_tmp(tmp_path, {rel_path: forbidden_import})

    combined = f"{completed.stdout}\n{completed.stderr}"
    assert completed.returncode != 0, (
        f"Expected import-linter to fail for {rel_path} (`{forbidden_import.strip()}`), "
        f"got exit 0:\n{combined}"
    )
    assert "BROKEN" in combined
