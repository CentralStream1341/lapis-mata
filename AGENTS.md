# LapisMata Development Rules

## Current Phase & Scope
- Current Phase: **Phase 1 (Nigredo — In-Loop Optimization)**.
- `.agents/docs/` describes the long-term roadmap (Phases 1–4). Do NOT proactively implement Phase 2–4 features (`submit_for_review`, arbitrary check-command runners, Branch Protection, `CODEOWNERS`, raw `git` deny/shim, Z3 decision-table validation, CI workflows, Langfuse) unless explicitly instructed.
- Phase transition rule: Update `Current Phase` and this scope section in the first commit of a new phase branch (e.g. `phase/albedo`).

## Naming
- Brand/docs: `LapisMata` | Repository/CLI: `lapis-mata` | Python package: `lapis_mata`.

## Architecture Boundaries
- `src/lapis_mata/server.py`: MCP I/O boundary, tool registration, and `stderr` logging setup only.
- `src/lapis_mata/core/`: Pure domain/tool logic. Must NOT import `mcp` or `lapis_mata.server` (enforced by `import-linter`).
- Keep `mcp` v2 (`mcp.server.mcpserver.MCPServer`); do not switch to v1 `FastMCP`.

## MCP Runtime Rules (`src/lapis_mata/`)
- Never write to `stdout`: forbid `print()`, `sys.stdout` / `sys.__stdout__`, `os.write`, `os.fdopen`, `open(1, ...)` / `io.open(1, ...)`, wildcard `from <sensitive> import *`, and `getattr()` on `sys`/`os`/`subprocess`/`asyncio`/`builtins`. Emit logs only via `logging` routed to `sys.stderr`.
- Never crash the server on validation or tool execution failure: return a plain string starting with `ERROR:` that states the cause and preserves a `Next step:` action even when truncated.
- For subprocesses, call `subprocess.run(...)` directly (forbid aliasing/rebinding `subprocess.run`, `**kwargs` unpacking, `Popen`, `call`, `check_call`, `check_output`, `os.system`, `os.popen`, `os.spawn*`, `os.exec*`, `asyncio.create_subprocess_*`). Always pass `shell=False` (or omit `shell`), explicit non-`None` `cwd`, explicit non-`None` `timeout`, and `capture_output=True` (or `stdout=subprocess.PIPE`/`DEVNULL`). For read-only Git commands, include `--no-optional-locks`. Cap returned output length to prevent context overflow.

## Verification & Quality Gates
- Never delete or weaken existing tests. Never add `# noqa` or `# type: ignore` suppressions on your own; if truly unavoidable, stop and request human approval first (approved suppressions must specify an explicit rule/error code and inline rationale).
- Write tests for new behavior (use `tmp_path` for filesystem/Git tests; resolve the `lapis-mata` CLI via `Path(sys.executable).parent / "lapis-mata"` rather than hardcoded absolute paths).
- Mandatory completion gate: run `uv run poe check` and verify exit code `0` (`ruff`, `ruff format`, `mypy --strict`, `lint-imports`, `pytest`) before reporting completion.
