import asyncio
import io
import json
import logging
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import TextContent

from lapis_mata import __version__
from lapis_mata import server as server_module
from lapis_mata.core import MAX_OUTPUT_CHARS
from lapis_mata.server import ensure_stderr_logging, inspect_workspace, ping, submit_for_review

REPO_ROOT = Path(__file__).resolve().parents[1]


def _resolve_cli_command() -> str:
    candidate = Path(sys.executable).parent / "lapis-mata"
    if candidate.is_file():
        return str(candidate)
    found = shutil.which("lapis-mata")
    assert found is not None, "lapis-mata console script is not installed in this environment"
    return found


def _init_temp_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=True,
    )
    (repo_dir / "README.md").write_text("# sample\n", encoding="utf-8")


def test_version_matches_pyproject() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert __version__ == pyproject["project"]["version"]


def test_ping_direct() -> None:
    assert ping() == f"pong (lapis-mata {__version__})"


def test_ensure_stderr_logging_whitelists_stderr_and_emits_info(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeConsole:
        def __init__(self, *, stderr: bool) -> None:
            self.stderr = stderr

    class _FakeRichHandler(logging.Handler):
        def __init__(self, *, stderr: bool) -> None:
            super().__init__()
            self.console = _FakeConsole(stderr=stderr)

        def emit(self, record: logging.LogRecord) -> None:
            _ = record

    root_logger = logging.getLogger()
    original_handlers = list(root_logger.handlers)
    original_level = root_logger.level
    try:
        root_logger.handlers.clear()
        non_stderr_handler = logging.StreamHandler(io.StringIO())
        stdout_rich_handler = _FakeRichHandler(stderr=False)
        stderr_rich_handler = _FakeRichHandler(stderr=True)
        stderr_handler = logging.StreamHandler(sys.stderr)
        root_logger.addHandler(non_stderr_handler)
        root_logger.addHandler(stdout_rich_handler)
        root_logger.addHandler(stderr_rich_handler)
        root_logger.addHandler(stderr_handler)

        ensure_stderr_logging()

        assert non_stderr_handler not in root_logger.handlers
        assert stdout_rich_handler not in root_logger.handlers
        assert root_logger.handlers == [stderr_rich_handler, stderr_handler]

        # When starting from 0 handlers and WARNING level, INFO logs must actually reach stderr.
        stderr_capture = io.StringIO()
        monkeypatch.setattr(sys, "stderr", stderr_capture)
        root_logger.handlers.clear()
        root_logger.setLevel(logging.WARNING)

        ensure_stderr_logging()

        assert len(root_logger.handlers) == 1
        added = root_logger.handlers[0]
        assert isinstance(added, logging.StreamHandler)
        assert added.stream is stderr_capture
        assert root_logger.level == logging.INFO

        server_module.logger.info("stderr-level-verification-marker")
        assert "stderr-level-verification-marker" in stderr_capture.getvalue()
    finally:
        root_logger.handlers.clear()
        for handler in original_handlers:
            root_logger.addHandler(handler)
        root_logger.setLevel(original_level)


def test_inspect_workspace_tool_returns_error_string_on_unexpected_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    huge_error = "simulated internal error " + ("z" * (MAX_OUTPUT_CHARS + 3000))

    def _boom(_cwd: str) -> str:
        raise RuntimeError(huge_error)

    monkeypatch.setattr(server_module, "inspect_workspace_core", _boom)

    result = inspect_workspace("/tmp")
    assert len(result) <= MAX_OUTPUT_CHARS
    assert result.startswith("ERROR:")
    assert "simulated internal error" in result
    assert "Next step:" in result


def test_submit_for_review_tool_redacts_secrets_on_unexpected_exception(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    leaked_token = "ghs_unexpected_server_exception_secret_12345"

    def _boom(**_kwargs: object) -> str:
        raise RuntimeError(f"boom with token={leaked_token}")

    monkeypatch.setattr(server_module, "submit_for_review_core", _boom)

    with caplog.at_level(logging.ERROR, logger="lapis_mata.server"):
        result = submit_for_review(
            cwd="/tmp",
            paths=[],
            commit_message="msg",
            pr_title="title",
        )
    assert len(result) <= MAX_OUTPUT_CHARS
    assert result.startswith("ERROR:")
    assert leaked_token not in result
    assert "[REDACTED]" in result
    assert "Next step:" in result
    assert leaked_token not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_mcp_cli_raw_stdout_contains_only_valid_jsonrpc_lines(tmp_path: Path) -> None:
    repo_dir = tmp_path / "raw-stdout-repo"
    _init_temp_git_repo(repo_dir)

    async def _run() -> tuple[int, list[str], str]:
        proc = await asyncio.create_subprocess_exec(
            _resolve_cli_command(),
            cwd=tmp_path,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        raw_lines: list[str] = []
        try:
            init_req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "raw-test", "version": "0.0.1"},
                },
            }
            proc.stdin.write((json.dumps(init_req) + "\n").encode("utf-8"))
            await proc.stdin.drain()
            raw_lines.append((await proc.stdout.readline()).decode("utf-8"))

            proc.stdin.write(
                (
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
                ).encode("utf-8")
            )
            proc.stdin.write(
                (
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                    + "\n"
                ).encode("utf-8")
            )
            await proc.stdin.drain()
            raw_lines.append((await proc.stdout.readline()).decode("utf-8"))

            proc.stdin.write(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "ping", "arguments": {}},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            await proc.stdin.drain()
            raw_lines.append((await proc.stdout.readline()).decode("utf-8"))

            proc.stdin.write(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "inspect_workspace",
                                "arguments": {"cwd": str(repo_dir)},
                            },
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            await proc.stdin.drain()
            raw_lines.append((await proc.stdout.readline()).decode("utf-8"))

            proc.stdin.close()
            await proc.stdin.wait_closed()
            remaining_stdout = (await proc.stdout.read()).decode("utf-8")
            stderr_text = (await proc.stderr.read()).decode("utf-8")
            returncode = await proc.wait()
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()

        if remaining_stdout:
            raw_lines.extend(remaining_stdout.splitlines(keepends=True))
        return returncode, raw_lines, stderr_text

    returncode, raw_lines, stderr_text = asyncio.run(asyncio.wait_for(_run(), timeout=15.0))

    assert returncode == 0, f"CLI exited {returncode}:\n{stderr_text}"
    assert len(raw_lines) >= 4
    parsed_by_id: dict[object, dict[str, object]] = {}
    for raw_line in raw_lines:
        assert raw_line.strip(), f"Unexpected blank or non-JSON line on stdout: {raw_line!r}"
        payload = json.loads(raw_line)
        assert isinstance(payload, dict)
        assert payload.get("jsonrpc") == "2.0"
        if "id" in payload:
            parsed_by_id[payload["id"]] = payload

    assert {1, 2, 3, 4}.issubset(parsed_by_id.keys())
    startup_marker = f"Starting lapis-mata MCP server v{__version__}"
    assert stderr_text.count(startup_marker) == 1


def test_mcp_cli_stdio_handshake_tools_and_stderr_isolation(tmp_path: Path) -> None:
    repo_dir = tmp_path / "sample-repo"
    _init_temp_git_repo(repo_dir)
    non_git_dir = tmp_path / "not-a-git-repo"
    non_git_dir.mkdir()
    errlog_path = tmp_path / "server_stderr.log"

    async def _run() -> None:
        server_params = StdioServerParameters(
            command=_resolve_cli_command(),
            args=[],
        )
        with errlog_path.open("w", encoding="utf-8") as errlog_file:
            async with (
                stdio_client(server_params, errlog=errlog_file) as (read_stream, write_stream),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()

                tools_result = await session.list_tools()
                tool_names = {tool.name for tool in tools_result.tools}
                assert {"ping", "inspect_workspace", "submit_for_review"}.issubset(tool_names)

                ping_result = await session.call_tool("ping", {})
                assert not ping_result.is_error
                ping_texts = [
                    item.text for item in ping_result.content if isinstance(item, TextContent)
                ]
                assert f"pong (lapis-mata {__version__})" in ping_texts

                inspect_ok = await session.call_tool("inspect_workspace", {"cwd": str(repo_dir)})
                assert not inspect_ok.is_error
                ok_text = "\n".join(
                    item.text for item in inspect_ok.content if isinstance(item, TextContent)
                )
                assert f"Workspace: {repo_dir.resolve()}" in ok_text
                assert "Working tree: dirty (1 changed paths)" in ok_text

                missing_dir = tmp_path / "does-not-exist"
                inspect_missing = await session.call_tool(
                    "inspect_workspace", {"cwd": str(missing_dir)}
                )
                assert not inspect_missing.is_error
                missing_text = "\n".join(
                    item.text for item in inspect_missing.content if isinstance(item, TextContent)
                )
                assert missing_text.startswith("ERROR:")
                assert "Next step:" in missing_text

                # Exercise a real failing git subprocess (non-zero exit + git stderr output).
                inspect_non_git = await session.call_tool(
                    "inspect_workspace", {"cwd": str(non_git_dir)}
                )
                assert not inspect_non_git.is_error
                non_git_text = "\n".join(
                    item.text for item in inspect_non_git.content if isinstance(item, TextContent)
                )
                assert non_git_text.startswith("ERROR:")
                assert "not a Git working tree" in non_git_text
                assert "Next step:" in non_git_text

                # Exercise submit_for_review over real stdio transport (error path).
                submit_err = await session.call_tool(
                    "submit_for_review",
                    {
                        "cwd": str(non_git_dir),
                        "paths": [],
                        "commit_message": "msg",
                        "pr_title": "title",
                    },
                )
                assert not submit_err.is_error
                submit_err_text = "\n".join(
                    item.text for item in submit_err.content if isinstance(item, TextContent)
                )
                assert submit_err_text.startswith("ERROR:")
                assert "Next step:" in submit_err_text

                # Server remains healthy on stdio after real subprocess failure.
                ping_after = await session.call_tool("ping", {})
                assert not ping_after.is_error

    asyncio.run(asyncio.wait_for(_run(), timeout=15.0))

    stderr_content = errlog_path.read_text(encoding="utf-8")
    startup_marker = f"Starting lapis-mata MCP server v{__version__}"
    assert stderr_content.count(startup_marker) == 1
