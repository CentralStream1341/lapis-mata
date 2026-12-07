# LapisMata Development Rules

## Current Phase & Scope
- Current Phase: **Phase 2 (Albedo — Minimal On-Loop / Exit & Limbs Lock)**.
- In scope: `CODEOWNERS`, minimal CI workflow (`uv run poe check` + PR cheat-diff guard), raw `git`/`gh` `PreToolUse` hook, `submit_for_review` MCP tool (fixed check interface, 1-repo GitHub App auth, safe push and PR create/update), and DevContainer read-only secret mount.
- `.agents/docs/` describes the long-term roadmap (Phases 1–4). Do NOT proactively implement Phase 3–4 features (`validate_decision_table` / Z3, Non-Goals Issue templates, automated AI PR adversarial review in GitHub Actions, `on-loop-core` / `on-loop-template` split, Langfuse, arbitrary check-command runners, force push, auto-merge) unless explicitly instructed.
- Phase transition rule: Update `Current Phase` and this scope section in the first commit of a new phase branch (e.g. `phase/citrinitas`).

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
- Never leak credentials (tokens, private keys, `Authorization` headers) into tool outputs, exceptions, or `stderr` logs; sanitize all external outputs through `redact_secrets()`.
- Scrub credential and Git-auth environment variables (`LAPIS_MATA_*`, `GH_TOKEN`, `GITHUB_TOKEN`, `GIT_CONFIG_*`, `GIT_ASKPASS`, `SSH_ASKPASS`) from verification-command subprocesses, and set `LAPIS_MATA_CHECK_ACTIVE=1` to block recursive `submit_for_review` invocation.
- Never mutate `.git/config` remote URLs, never embed tokens in URLs or command arguments, never force-push (`--force` / `--force-with-lease`), and reject direct writes on protected branches (`main`, `master`, `develop`).

## Verification & Quality Gates
- Once the Phase 2 raw-`git` hook is active, AI agents must not run raw `git` or `gh` commands; use `inspect_workspace` and `submit_for_review` instead.
- Never delete or weaken existing tests. Never add `# noqa` or `# type: ignore` suppressions on your own; if truly unavoidable, stop and request human approval first (approved suppressions must specify an explicit rule/error code, inline rationale, and a `CODEOWNERS`-reviewed entry in `.github/cheat_guard_allowlist.toml`).
- Write tests for new behavior (use `tmp_path` for filesystem/Git tests; resolve the `lapis-mata` CLI via `Path(sys.executable).parent / "lapis-mata"` rather than hardcoded absolute paths).
- Mandatory completion gate: run `uv run poe check` and verify exit code `0` (`ruff`, `ruff format`, `mypy --strict`, `lint-imports`, `pytest`) before reporting completion.
