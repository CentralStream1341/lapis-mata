import asyncio
import inspect
import io
import json
import logging
import os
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
from lapis_mata.core import DEFAULT_REVIEW_FETCH_DIFF_CHARS, MAX_OUTPUT_CHARS
from lapis_mata.server import (
    ROLE_ENV_VAR,
    create_server,
    ensure_stderr_logging,
    fetch_pending_review,
    fetch_pr_review_feedback,
    fetch_pr_timeline_entry,
    fetch_pr_timeline_entry_reviewer,
    inspect_workspace,
    list_pr_timeline,
    list_pr_timeline_reviewer,
    ping,
    post_dev_response,
    post_review_result,
    resolve_server_role,
    submit_for_review,
    validate_decision_table,
)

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


def test_validate_decision_table_tool_redacts_secrets_on_unexpected_exception(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    leaked_token = "ghp_unexpected_decision_table_secret_12345"

    def _boom(**_kwargs: object) -> str:
        raise RuntimeError(f"boom with token={leaked_token}")

    monkeypatch.setattr(server_module, "validate_decision_table_core", _boom)

    with caplog.at_level(logging.ERROR, logger="lapis_mata.server"):
        result = validate_decision_table(table_json="{}")

    assert len(result) <= MAX_OUTPUT_CHARS
    assert result.startswith("ERROR:")
    assert leaked_token not in result
    assert "[REDACTED]" in result
    assert "Next step:" in result
    assert leaked_token not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_mcp_cli_raw_stdout_with_validate_decision_table_z3_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "dt-workspace"
    workspace.mkdir()
    pass_table = {
        "name": "pricing_z3",
        "match_policy": "exclusive",
        "variables": {
            "age": {"type": "int", "min": 0, "max": 120},
            "score": {"type": "real", "min": 0, "max": 1},
            "tier": {"type": "enum", "values": ["free", "pro"]},
        },
        "rules": [
            {"id": "R_YOUTH", "when": {"age": {"lt": 18}}, "then": {"plan": "youth"}},
            {
                "id": "R_ADULT_LOW",
                "when": {"age": {"gte": 18}, "score": {"lt": 0.5}},
                "then": {"plan": "standard"},
            },
            {
                "id": "R_ADULT_HIGH_FREE",
                "when": {"age": {"gte": 18}, "score": {"gte": 0.5}, "tier": {"eq": "free"}},
                "then": {"plan": "plus"},
            },
            {
                "id": "R_ADULT_HIGH_PRO",
                "when": {"age": {"gte": 18}, "score": {"gte": 0.5}, "tier": {"eq": "pro"}},
                "then": {"plan": "vip"},
            },
        ],
    }
    gap_table = {
        "match_policy": "exclusive",
        "variables": {"age": {"type": "int", "min": 0, "max": 120}},
        "rules": [
            {"id": "R1", "when": {"age": {"lt": 18}}, "then": "youth"},
            {"id": "R2", "when": {"age": {"gt": 18}}, "then": "adult"},
        ],
    }
    contradiction_table = {
        "match_policy": "exclusive",
        "variables": {"age": {"type": "int", "min": 0, "max": 120}},
        "rules": [
            {"id": "R1", "when": {"age": {"lte": 50}}, "then": "low"},
            {"id": "R2", "when": {"age": {"gte": 50}}, "then": "high"},
        ],
    }
    file_spec = workspace / "spec.json"
    file_spec.write_text(json.dumps(pass_table), encoding="utf-8")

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

        async def _send_and_read(payload: dict[str, object]) -> None:
            assert proc.stdin is not None
            assert proc.stdout is not None
            proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
            await proc.stdin.drain()
            raw_lines.append((await proc.stdout.readline()).decode("utf-8"))

        try:
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "raw-z3-test", "version": "0.0.1"},
                    },
                }
            )
            proc.stdin.write(
                (
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
                ).encode("utf-8")
            )
            await proc.stdin.drain()

            await _send_and_read({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_decision_table",
                        "arguments": {"table_json": json.dumps(pass_table)},
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_decision_table",
                        "arguments": {"table_json": json.dumps(gap_table)},
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_decision_table",
                        "arguments": {"table_json": json.dumps(contradiction_table)},
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_decision_table",
                        "arguments": {
                            "table_path": "../escape.json",
                            "cwd": str(workspace),
                        },
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_decision_table",
                        "arguments": {
                            "table_path": "spec.json",
                            "cwd": str(workspace),
                        },
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_decision_table",
                        "arguments": {
                            "table_json": (
                                '{"variables":{"x":{"type":"bool"},"x":{"type":"bool"}},'
                                '"rules":[{"id":"R1","when":{},"then":1}]}'
                            ),
                        },
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "validate_decision_table",
                        "arguments": {
                            "table_json": (
                                '{"variables":{"r":{"type":"real","min":0,"max":1}},'
                                '"rules":[{"id":"R1","when":{},"then":0e1000000000}]}'
                            ),
                        },
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "ping", "arguments": {}},
                }
            )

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

    returncode, raw_lines, stderr_text = asyncio.run(asyncio.wait_for(_run(), timeout=20.0))

    assert returncode == 0, f"CLI exited {returncode}:\n{stderr_text}"
    assert len(raw_lines) >= 10

    parsed_by_id: dict[object, dict[str, object]] = {}
    for raw_line in raw_lines:
        assert raw_line.strip(), f"Unexpected blank or non-JSON line on stdout: {raw_line!r}"
        payload = json.loads(raw_line)
        assert isinstance(payload, dict)
        assert payload.get("jsonrpc") == "2.0"
        if "id" in payload:
            parsed_by_id[payload["id"]] = payload

    assert {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}.issubset(parsed_by_id.keys())

    def _extract_tool_text(resp_id: int) -> str:
        result_obj = parsed_by_id[resp_id]["result"]
        assert isinstance(result_obj, dict)
        assert not result_obj.get("isError")
        content = result_obj["content"]
        assert isinstance(content, list)
        texts: list[str] = []
        for item in content:
            assert isinstance(item, dict)
            if item.get("type") == "text":
                text = item.get("text")
                assert isinstance(text, str)
                texts.append(text)
        return "\n".join(texts)

    tools_result = parsed_by_id[2]["result"]
    assert isinstance(tools_result, dict)
    tools_list = tools_result["tools"]
    assert isinstance(tools_list, list)
    tool_names = {t["name"] for t in tools_list if isinstance(t, dict) and "name" in t}
    assert "validate_decision_table" in tool_names

    pass_text = _extract_tool_text(3)
    assert pass_text.startswith("Status: PASS")
    assert "Engine: z3" in pass_text

    gap_text = _extract_tool_text(4)
    assert gap_text.startswith("Status: FAIL")
    assert "Gaps" in gap_text
    assert "18" in gap_text
    assert "Next step:" in gap_text

    contradiction_text = _extract_tool_text(5)
    assert contradiction_text.startswith("Status: FAIL")
    assert "Contradictions" in contradiction_text
    assert "R1 vs R2" in contradiction_text
    assert "Next step:" in contradiction_text

    err_text = _extract_tool_text(6)
    assert err_text.startswith("ERROR:")
    assert "Path traversal" in err_text
    assert "Next step:" in err_text

    file_pass_text = _extract_tool_text(7)
    assert file_pass_text.startswith("Status: PASS")
    assert "Engine: z3" in file_pass_text

    # Confirm mcp v2 pre_parse_json was bypassed so strict JSON parser catches duplicate keys
    # and extreme zero exponents over real MCP transport.
    dup_key_text = _extract_tool_text(8)
    assert dup_key_text.startswith("ERROR:")
    assert "Duplicate JSON object key" in dup_key_text
    assert "Next step:" in dup_key_text

    zero_exp_text = _extract_tool_text(9)
    assert zero_exp_text.startswith("ERROR:")
    assert "exponent exceeds" in zero_exp_text
    assert "Next step:" in zero_exp_text

    ping_text = _extract_tool_text(10)
    assert f"pong (lapis-mata {__version__})" in ping_text


def test_resolve_server_role_and_create_server_tool_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(ROLE_ENV_VAR, raising=False)
    assert resolve_server_role() == "all"
    assert resolve_server_role("") == "all"
    assert resolve_server_role(" DEV ") == "dev"
    assert resolve_server_role("reviewer") == "reviewer"

    with pytest.raises(ValueError, match=ROLE_ENV_VAR):
        resolve_server_role("admin")

    async def _list_tool_names(role: server_module.ServerRole) -> set[str]:
        srv = create_server(role=role)
        tools = await srv.list_tools()
        return {tool.name for tool in tools}

    all_tools = asyncio.run(_list_tool_names("all"))
    dev_tools = asyncio.run(_list_tool_names("dev"))
    reviewer_tools = asyncio.run(_list_tool_names("reviewer"))

    assert all_tools == {
        "ping",
        "inspect_workspace",
        "submit_for_review",
        "validate_decision_table",
        "fetch_pr_review_feedback",
        "post_dev_response",
        "list_pr_timeline",
        "fetch_pr_timeline_entry",
        "fetch_pending_review",
        "post_review_result",
    }
    assert dev_tools == {
        "ping",
        "inspect_workspace",
        "submit_for_review",
        "validate_decision_table",
        "fetch_pr_review_feedback",
        "post_dev_response",
        "list_pr_timeline",
        "fetch_pr_timeline_entry",
    }
    assert reviewer_tools == {
        "ping",
        "fetch_pending_review",
        "post_review_result",
        "list_pr_timeline",
        "fetch_pr_timeline_entry",
    }


@pytest.mark.parametrize(
    ("role_env", "expected_tools", "forbidden_tools"),
    [
        (
            "dev",
            {
                "ping",
                "inspect_workspace",
                "submit_for_review",
                "validate_decision_table",
                "fetch_pr_review_feedback",
                "post_dev_response",
                "list_pr_timeline",
                "fetch_pr_timeline_entry",
            },
            {"fetch_pending_review", "post_review_result"},
        ),
        (
            "reviewer",
            {
                "ping",
                "fetch_pending_review",
                "post_review_result",
                "list_pr_timeline",
                "fetch_pr_timeline_entry",
            },
            {
                "inspect_workspace",
                "submit_for_review",
                "validate_decision_table",
                "fetch_pr_review_feedback",
                "post_dev_response",
            },
        ),
    ],
)
def test_mcp_cli_honors_lapis_mata_role_over_stdio(
    tmp_path: Path,
    role_env: str,
    expected_tools: set[str],
    forbidden_tools: set[str],
) -> None:
    async def _run() -> set[str]:
        child_env = os.environ.copy()
        child_env[ROLE_ENV_VAR] = role_env
        server_params = StdioServerParameters(
            command=_resolve_cli_command(),
            args=[],
            env=child_env,
        )
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            tools_result = await session.list_tools()
            return {tool.name for tool in tools_result.tools}

    tool_names = asyncio.run(asyncio.wait_for(_run(), timeout=15.0))
    assert tool_names == expected_tools
    assert tool_names.isdisjoint(forbidden_tools)


def test_review_queue_server_wrappers_redact_unexpected_exceptions(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "ghs_unexpected_review_wrapper_secret_12345"

    def _boom(**_kwargs: object) -> str:
        raise RuntimeError(f"boom with token={secret}")

    monkeypatch.setattr(server_module, "fetch_pending_review_core", _boom)
    monkeypatch.setattr(server_module, "post_review_result_core", _boom)

    with caplog.at_level(logging.ERROR, logger="lapis_mata.server"):
        fetch_res = fetch_pending_review(repo="o/r")
        post_res = post_review_result(
            repo="o/r",
            pr_number=1,
            head_sha="1111111",
            verdict="LGTM",
            summary="問題ありません。",
        )

    for res in (fetch_res, post_res):
        assert len(res) <= MAX_OUTPUT_CHARS
        assert res.startswith("ERROR:")
        assert secret not in res
        assert "[REDACTED]" in res
        assert "Next step:" in res
    assert secret not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_mcp_cli_invalid_lapis_mata_role_exits_2_without_stdout(tmp_path: Path) -> None:
    child_env = os.environ.copy()
    child_env[ROLE_ENV_VAR] = "admin"
    result = subprocess.run(
        [_resolve_cli_command()],
        cwd=tmp_path,
        env=child_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert ROLE_ENV_VAR in result.stderr
    assert "Traceback" not in result.stderr


def test_mcp_cli_stdio_review_queue_tools_call_and_role_enforcement(tmp_path: Path) -> None:
    missing_creds = tmp_path / "missing-creds"

    async def _run_reviewer_calls() -> tuple[int, list[str], str]:
        child_env = os.environ.copy()
        child_env.pop("LAPIS_MATA_CHECK_ACTIVE", None)
        child_env[ROLE_ENV_VAR] = "reviewer"
        child_env["HOME"] = str(tmp_path)
        child_env["LAPIS_MATA_CREDENTIALS_DIR"] = str(missing_creds)
        proc = await asyncio.create_subprocess_exec(
            _resolve_cli_command(),
            cwd=tmp_path,
            env=child_env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=1024 * 1024,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None

        raw_lines: list[str] = []

        async def _send_and_read(payload: dict[str, object]) -> None:
            assert proc.stdin is not None
            assert proc.stdout is not None
            proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
            await proc.stdin.drain()
            raw_lines.append((await proc.stdout.readline()).decode("utf-8"))

        try:
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "review-stdio-test", "version": "0.0.1"},
                    },
                }
            )
            proc.stdin.write(
                (
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
                ).encode("utf-8")
            )
            await proc.stdin.drain()

            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fetch_pending_review", "arguments": {}},
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "post_review_result",
                        "arguments": {
                            "repo": "owner/repo",
                            "pr_number": 1,
                            "head_sha": "abcdef1",
                            "verdict": "LGTM",
                            "summary": "   ",
                        },
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "post_review_result",
                        "arguments": {
                            "repo": "owner/repo",
                            "pr_number": 1,
                            "head_sha": "abcdef1",
                            "verdict": "REQUEST_CHANGES",
                            "summary": "総評",
                            "findings": [
                                {
                                    "severity": "must_fix",
                                    "title": "",
                                    "rationale": "根拠",
                                    "suggestion": "改善案",
                                }
                            ],
                        },
                    },
                }
            )
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "post_review_result",
                        "arguments": {
                            "repo": "owner/repo",
                            "pr_number": 1,
                            "head_sha": "abcdef1",
                            "verdict": "REQUEST_CHANGES",
                            "summary": "ok",
                            "strengths": ["s1"],
                            "findings": [
                                {
                                    "severity": "must_fix",
                                    "title": "t1",
                                    "rationale": "r1",
                                    "suggestion": "g1",
                                    "file_path": "src/a.py",
                                    "line": 12,
                                }
                            ],
                        },
                    },
                }
            )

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

    returncode, raw_lines, stderr_text = asyncio.run(
        asyncio.wait_for(_run_reviewer_calls(), timeout=20.0)
    )
    assert returncode == 0, f"CLI exited {returncode}:\n{stderr_text}"
    parsed_by_id: dict[object, dict[str, object]] = {}
    for raw_line in raw_lines:
        assert raw_line.strip(), f"Unexpected blank or non-JSON line on stdout: {raw_line!r}"
        payload = json.loads(raw_line)
        assert isinstance(payload, dict)
        assert payload.get("jsonrpc") == "2.0"
        if "id" in payload:
            parsed_by_id[payload["id"]] = payload

    for resp_id in (2, 3, 4, 5):
        result_obj = parsed_by_id[resp_id]["result"]
        assert isinstance(result_obj, dict)
        assert not result_obj.get("isError")
        content = result_obj["content"]
        assert isinstance(content, list)
        text = "\n".join(
            str(item["text"])
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        )
        assert text.startswith("ERROR:")
        assert "Next step:" in text
        if resp_id == 5:
            assert "github-app.json" in text

    async def _run_dev_rejected_call() -> tuple[int, list[str], str]:
        child_env = os.environ.copy()
        child_env[ROLE_ENV_VAR] = "dev"
        child_env["HOME"] = str(tmp_path)
        child_env["LAPIS_MATA_CREDENTIALS_DIR"] = str(missing_creds)
        proc = await asyncio.create_subprocess_exec(
            _resolve_cli_command(),
            cwd=tmp_path,
            env=child_env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        assert proc.stderr is not None
        raw_lines_dev: list[str] = []

        async def _send_and_read(payload: dict[str, object]) -> None:
            assert proc.stdin is not None
            assert proc.stdout is not None
            proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
            await proc.stdin.drain()
            raw_lines_dev.append((await proc.stdout.readline()).decode("utf-8"))

        try:
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "dev-role-test", "version": "0.0.1"},
                    },
                }
            )
            proc.stdin.write(
                (
                    json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
                ).encode("utf-8")
            )
            await proc.stdin.drain()
            await _send_and_read(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "post_review_result",
                        "arguments": {
                            "repo": "owner/repo",
                            "pr_number": 1,
                            "head_sha": "abcdef1",
                            "verdict": "LGTM",
                            "summary": "ok",
                        },
                    },
                }
            )
            proc.stdin.close()
            await proc.stdin.wait_closed()
            remaining_stdout = (await proc.stdout.read()).decode("utf-8")
            stderr_dev = (await proc.stderr.read()).decode("utf-8")
            rc_dev = await proc.wait()
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        if remaining_stdout:
            raw_lines_dev.extend(remaining_stdout.splitlines(keepends=True))
        return rc_dev, raw_lines_dev, stderr_dev

    rc_dev, raw_lines_dev, stderr_dev = asyncio.run(
        asyncio.wait_for(_run_dev_rejected_call(), timeout=20.0)
    )
    assert rc_dev == 0, f"CLI exited {rc_dev}:\n{stderr_dev}"
    dev_by_id: dict[object, dict[str, object]] = {}
    for raw_line in raw_lines_dev:
        assert raw_line.strip()
        payload = json.loads(raw_line)
        assert isinstance(payload, dict)
        if "id" in payload:
            dev_by_id[payload["id"]] = payload
    call_resp = dev_by_id[2]
    res_field = call_resp.get("result")
    assert "error" in call_resp or (isinstance(res_field, dict) and bool(res_field.get("isError")))


def test_fetch_pending_review_wrapper_uses_default_diff_budget() -> None:
    sig = inspect.signature(fetch_pending_review)
    assert sig.parameters["max_diff_chars"].default == DEFAULT_REVIEW_FETCH_DIFF_CHARS
    assert sig.parameters["head_sha"].default == ""
    assert sig.parameters["file_paths"].default == ()
    assert sig.parameters["diff_offset"].default == 0


def test_mcp_cli_stdio_fetch_pending_review_paging_args(tmp_path: Path) -> None:
    missing_creds = tmp_path / "missing-creds"

    async def _call_paging() -> dict[str, object]:
        child_env = os.environ.copy()
        child_env[ROLE_ENV_VAR] = "reviewer"
        child_env["HOME"] = str(tmp_path)
        child_env["LAPIS_MATA_CREDENTIALS_DIR"] = str(missing_creds)
        server_params = StdioServerParameters(
            command=_resolve_cli_command(),
            args=[],
            env=child_env,
        )
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            result = await session.call_tool(
                "fetch_pending_review",
                {
                    "repo": "owner/repo",
                    "pr_number": 1,
                    "head_sha": "a" * 40,
                    "file_paths": ["tests/a.py"],
                    "diff_offset": 0,
                },
            )
            return result.model_dump(by_alias=True)

    resp = asyncio.run(asyncio.wait_for(_call_paging(), timeout=15.0))
    assert not resp.get("isError")
    content = resp["content"]
    assert isinstance(content, list)
    text = "\n".join(
        str(item["text"])
        for item in content
        if isinstance(item, dict) and item.get("type") == "text"
    )
    assert text.startswith("ERROR:")
    assert "github-app.json" in text
    assert "Next step:" in text


def test_fetch_pr_review_feedback_wrapper_redacts_unexpected_exceptions(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "ghs_unexpected_feedback_wrapper_secret_98765"

    def _boom(**_kwargs: object) -> str:
        raise RuntimeError(f"boom with token={secret}")

    monkeypatch.setattr(server_module, "fetch_pr_review_feedback_core", _boom)

    with caplog.at_level(logging.ERROR, logger="lapis_mata.server"):
        res = fetch_pr_review_feedback(repo="o/r", pr_number=1)

    assert len(res) <= MAX_OUTPUT_CHARS
    assert res.startswith("ERROR:")
    assert secret not in res
    assert "[REDACTED]" in res
    assert "Next step:" in res
    assert secret not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_mcp_cli_stdio_feedback_tool_role_enforcement(tmp_path: Path) -> None:
    missing_creds = tmp_path / "missing-creds"

    async def _call_feedback(role_env: str) -> dict[str, object]:
        child_env = os.environ.copy()
        child_env[ROLE_ENV_VAR] = role_env
        child_env["HOME"] = str(tmp_path)
        child_env["LAPIS_MATA_CREDENTIALS_DIR"] = str(missing_creds)
        server_params = StdioServerParameters(
            command=_resolve_cli_command(),
            args=[],
            env=child_env,
        )
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            result = await session.call_tool(
                "fetch_pr_review_feedback",
                {"repo": "owner/repo", "pr_number": 1},
            )
            return result.model_dump(by_alias=True)

    dev_result = asyncio.run(asyncio.wait_for(_call_feedback("dev"), timeout=15.0))
    assert not dev_result.get("isError")
    dev_content = dev_result["content"]
    assert isinstance(dev_content, list)
    dev_text = "\n".join(
        str(item["text"])
        for item in dev_content
        if isinstance(item, dict) and item.get("type") == "text"
    )
    assert dev_text.startswith("ERROR:")
    assert "Next step:" in dev_text

    reviewer_result = asyncio.run(asyncio.wait_for(_call_feedback("reviewer"), timeout=15.0))
    assert reviewer_result.get("isError") is True
    reviewer_content = reviewer_result["content"]
    assert isinstance(reviewer_content, list)
    reviewer_text = "\n".join(
        str(item["text"])
        for item in reviewer_content
        if isinstance(item, dict) and item.get("type") == "text"
    )
    assert "Unknown tool: fetch_pr_review_feedback" in reviewer_text


def test_post_dev_response_wrapper_redacts_unexpected_exceptions(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "ghs_unexpected_dev_response_wrapper_secret_98765"

    def _boom(**_kwargs: object) -> str:
        raise RuntimeError(f"boom with token={secret}")

    monkeypatch.setattr(server_module, "post_dev_response_core", _boom)

    with caplog.at_level(logging.ERROR, logger="lapis_mata.server"):
        res = post_dev_response(summary="回答サマリー", repo="o/r", pr_number=1)

    assert len(res) <= MAX_OUTPUT_CHARS
    assert res.startswith("ERROR:")
    assert secret not in res
    assert "[REDACTED]" in res
    assert "Next step:" in res
    assert secret not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_mcp_cli_stdio_post_dev_response_role_enforcement(tmp_path: Path) -> None:
    missing_creds = tmp_path / "missing-creds"

    async def _call_dev_response(role_env: str) -> dict[str, object]:
        child_env = os.environ.copy()
        child_env[ROLE_ENV_VAR] = role_env
        child_env["HOME"] = str(tmp_path)
        child_env["LAPIS_MATA_CREDENTIALS_DIR"] = str(missing_creds)
        server_params = StdioServerParameters(
            command=_resolve_cli_command(),
            args=[],
            env=child_env,
        )
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            result = await session.call_tool(
                "post_dev_response",
                {
                    "summary": "Round 1 の指摘に対応しました",
                    "addressed_items": ["境界チェック追加"],
                    "repo": "owner/repo",
                    "pr_number": 1,
                    "in_reply_to_round": 1,
                },
            )
            return result.model_dump(by_alias=True)

    dev_result = asyncio.run(asyncio.wait_for(_call_dev_response("dev"), timeout=15.0))
    assert not dev_result.get("isError")
    dev_content = dev_result["content"]
    assert isinstance(dev_content, list)
    dev_text = "\n".join(
        str(item["text"])
        for item in dev_content
        if isinstance(item, dict) and item.get("type") == "text"
    )
    assert dev_text.startswith("ERROR:")
    assert "Next step:" in dev_text

    reviewer_result = asyncio.run(asyncio.wait_for(_call_dev_response("reviewer"), timeout=15.0))
    assert reviewer_result.get("isError") is True
    reviewer_content = reviewer_result["content"]
    assert isinstance(reviewer_content, list)
    reviewer_text = "\n".join(
        str(item["text"])
        for item in reviewer_content
        if isinstance(item, dict) and item.get("type") == "text"
    )
    assert "Unknown tool: post_dev_response" in reviewer_text


def test_pr_timeline_server_wrappers_redact_unexpected_exceptions(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret = "ghs_unexpected_timeline_wrapper_secret_98765"

    def _boom(**_kwargs: object) -> str:
        raise RuntimeError(f"boom with token={secret}")

    monkeypatch.setattr(server_module, "list_pr_timeline_core", _boom)
    monkeypatch.setattr(server_module, "fetch_pr_timeline_entry_core", _boom)

    with caplog.at_level(logging.ERROR, logger="lapis_mata.server"):
        results = [
            list_pr_timeline(repo="o/r", pr_number=1),
            fetch_pr_timeline_entry(repo="o/r", pr_number=1, index=-1),
            list_pr_timeline_reviewer(repo="o/r", pr_number=1),
            fetch_pr_timeline_entry_reviewer(repo="o/r", pr_number=1, index=-1),
        ]

    for res in results:
        assert len(res) <= MAX_OUTPUT_CHARS
        assert res.startswith("ERROR:")
        assert secret not in res
        assert "[REDACTED]" in res
        assert "Next step:" in res
    assert secret not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_mcp_cli_stdio_pr_timeline_tools_schema_and_role_isolation(tmp_path: Path) -> None:
    missing_creds = tmp_path / "missing-creds"

    async def _inspect_and_call(
        role_env: str,
    ) -> tuple[dict[str, set[str]], list[dict[str, object]]]:
        child_env = os.environ.copy()
        child_env[ROLE_ENV_VAR] = role_env
        child_env["HOME"] = str(tmp_path)
        child_env["LAPIS_MATA_CREDENTIALS_DIR"] = str(missing_creds)
        server_params = StdioServerParameters(
            command=_resolve_cli_command(),
            args=[],
            env=child_env,
        )
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            tools_result = await session.list_tools()
            schemas: dict[str, set[str]] = {}
            for tool in tools_result.tools:
                if tool.name in {"list_pr_timeline", "fetch_pr_timeline_entry"}:
                    props = tool.input_schema.get("properties", {})
                    assert isinstance(props, dict)
                    schemas[tool.name] = set(props.keys())

            call_results: list[dict[str, object]] = []
            if role_env == "reviewer":
                res_list = await session.call_tool(
                    "list_pr_timeline",
                    {"repo": "owner/repo", "pr_number": 1},
                )
                res_entry = await session.call_tool(
                    "fetch_pr_timeline_entry",
                    {"repo": "owner/repo", "pr_number": 1, "index": -1},
                )
                call_results = [
                    res_list.model_dump(by_alias=True),
                    res_entry.model_dump(by_alias=True),
                ]
            return schemas, call_results

    rev_schemas, rev_calls = asyncio.run(
        asyncio.wait_for(_inspect_and_call("reviewer"), timeout=15.0)
    )
    assert set(rev_schemas) == {"list_pr_timeline", "fetch_pr_timeline_entry"}
    for tool_name, prop_names in rev_schemas.items():
        assert "cwd" not in prop_names, f"{tool_name} must NOT expose cwd on reviewer role"
        assert {"repo", "pr_number"}.issubset(prop_names)

    assert len(rev_calls) == 2
    for resp in rev_calls:
        assert not resp.get("isError")
        content = resp["content"]
        assert isinstance(content, list)
        text = "\n".join(
            str(item["text"])
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        )
        assert text.startswith("ERROR:")
        assert "github-app.json" in text
        assert "Next step:" in text

    dev_schemas, _ = asyncio.run(asyncio.wait_for(_inspect_and_call("dev"), timeout=15.0))
    assert set(dev_schemas) == {"list_pr_timeline", "fetch_pr_timeline_entry"}
    for tool_name, prop_names in dev_schemas.items():
        assert "cwd" in prop_names, f"{tool_name} should expose cwd on dev role"


def test_mcp_cli_stdio_post_review_result_structured_schema(tmp_path: Path) -> None:
    async def _get_post_review_props() -> tuple[set[str], bool | None, dict[str, object]]:
        child_env = os.environ.copy()
        child_env.pop("LAPIS_MATA_CHECK_ACTIVE", None)
        child_env[ROLE_ENV_VAR] = "reviewer"
        child_env["HOME"] = str(tmp_path)
        server_params = StdioServerParameters(
            command=_resolve_cli_command(),
            args=[],
            env=child_env,
        )
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            tools_result = await session.list_tools()
            props: set[str] | None = None
            additional_props: bool | None = None
            for tool in tools_result.tools:
                if tool.name == "post_review_result":
                    raw_props = tool.input_schema.get("properties", {})
                    assert isinstance(raw_props, dict)
                    props = set(raw_props.keys())
                    defs = tool.input_schema.get("$defs", {})
                    assert isinstance(defs, dict)
                    finding_def = defs.get("ReviewFindingInput", {})
                    assert isinstance(finding_def, dict)
                    raw_add = finding_def.get("additionalProperties")
                    additional_props = raw_add if isinstance(raw_add, bool) else None
                    break
            assert props is not None, "post_review_result not found in reviewer tools"

            unknown_key_resp = await session.call_tool(
                "post_review_result",
                {
                    "repo": "owner/repo",
                    "pr_number": 1,
                    "head_sha": "abcdef1",
                    "verdict": "REQUEST_CHANGES",
                    "summary": "総評",
                    "findings": [
                        {
                            "severity": "optional",
                            "title": "t",
                            "rationale": "r",
                            "suggestion": "s",
                            "filepath": "typo.py",
                        }
                    ],
                },
            )
            return props, additional_props, unknown_key_resp.model_dump(by_alias=True)

    props, additional_props, unknown_key_resp = asyncio.run(
        asyncio.wait_for(_get_post_review_props(), timeout=15.0)
    )
    expected_props = {
        "repo",
        "pr_number",
        "head_sha",
        "verdict",
        "summary",
        "strengths",
        "findings",
    }
    assert expected_props.issubset(props)
    assert "review_json" not in props
    assert additional_props is False
    assert unknown_key_resp.get("isError") is True
