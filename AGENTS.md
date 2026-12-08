# LapisMata Development Rules

## Current Phase & Scope
- Current Phase: **Phase 3 (Citrinitas — Awakening of Intellect / Mechanized Entry)**.
- In scope: `validate_decision_table` MCP tool (declarative JSON schema, discrete Cartesian product + `z3-solver` SMT gap/overlap/contradiction/shadowed-rule detection, DoS/timeout/path safety boundaries, and `pytest.mark.parametrize`-ready test case generation), Non-Goals GitHub Issue Forms (`.github/ISSUE_TEMPLATE/`), and the main dev-agent persona/workflow Skill (`.agents/skills/`).
- `.agents/docs/` describes the long-term roadmap (Phases 1–4). Do NOT proactively implement Phase 4 or out-of-scope features (automated AI PR adversarial review in GitHub Actions, `on-loop-core` / `on-loop-template` split, Langfuse / metrics telemetry, generic GitHub API read/write wrappers, arbitrary check-command runners, force push, auto-merge) unless explicitly instructed.
- Phase transition rule: Update `Current Phase` and this scope section in the first commit of a new phase branch (e.g. `phase/rubedo`).

## Naming
- Brand/docs: `LapisMata` | Repository/CLI: `lapis-mata` | Python package: `lapis_mata`.

## Architecture Boundaries
- `src/lapis_mata/server.py`: MCP I/O boundary, tool registration, and `stderr` logging setup only.
- `src/lapis_mata/core/`: Pure domain/tool logic. Must NOT import `mcp` or `lapis_mata.server` (enforced by `import-linter`).
- Keep `mcp` v2 (`mcp.server.mcpserver.MCPServer`); do not switch to v1 `FastMCP`.

## MCP Runtime Rules (`src/lapis_mata/`)
- Never write to `stdout`: forbid `print()`, `sys.stdout` / `sys.__stdout__`, `os.write`, `os.fdopen`, `open(1, ...)` / `io.open(1, ...)`, wildcard `from <sensitive> import *`, and `getattr()` on `sys`/`os`/`subprocess`/`asyncio`/`builtins`. Emit logs only via `logging` routed to `sys.stderr`.
- Never execute dynamic code (`eval()`, `exec()`, `compile()`, `__import__()`): accept only validated declarative schemas, enforce size/nesting/Cartesian/solver-timeout/result-count caps, and reject out-of-workspace, symlink, special-file, or secret-file paths.
- Never crash the server on validation or tool execution failure: return a plain string starting with `ERROR:` that states the cause and preserves a `Next step:` action even when truncated.
- For subprocesses, call `subprocess.run(...)` directly (forbid aliasing/rebinding `subprocess.run`, `**kwargs` unpacking, `Popen`, `call`, `check_call`, `check_output`, `os.system`, `os.popen`, `os.spawn*`, `os.exec*`, `asyncio.create_subprocess_*`). Always pass `shell=False` (or omit `shell`), explicit non-`None` `cwd`, explicit non-`None` `timeout`, and `capture_output=True` (or `stdout=subprocess.PIPE`/`DEVNULL`). For read-only Git commands, include `--no-optional-locks`. Cap returned output length to prevent context overflow.
- Never leak credentials (tokens, private keys, `Authorization` headers) into tool outputs, exceptions, or `stderr` logs; sanitize all external outputs through `redact_secrets()`.
- Scrub credential and Git-auth environment variables (`LAPIS_MATA_*`, `GH_TOKEN`, `GITHUB_TOKEN`, `GIT_CONFIG_*`, `GIT_ASKPASS`, `SSH_ASKPASS`) from verification-command subprocesses, and set `LAPIS_MATA_CHECK_ACTIVE=1` to block recursive `submit_for_review` invocation.
- Never mutate `.git/config` remote URLs, never embed tokens in URLs or command arguments, never force-push (`--force` / `--force-with-lease`), and reject direct writes on protected branches (`main`, `master`, `develop`).

## Verification & Quality Gates
- AI agents must not run raw `git` or `gh` commands (blocked by the `PreToolUse` hook); use `inspect_workspace` and `submit_for_review` instead, and ask the human for branch creation, switching, deletion, or merges.
- PR titles and bodies targeting `develop` MUST be written in Japanese (Squash Merge workflow; cut a fresh feature branch from latest `develop` per PR).
- Never delete or weaken existing tests. Never add `# noqa` or `# type: ignore` suppressions on your own; if truly unavoidable, stop and request human approval first (approved suppressions must specify an explicit rule/error code, inline rationale, and a `CODEOWNERS`-reviewed entry in `.github/cheat_guard_allowlist.toml`).
- Write tests for new behavior (use `tmp_path` for filesystem/Git tests; resolve the `lapis-mata` CLI via `Path(sys.executable).parent / "lapis-mata"` rather than hardcoded absolute paths).
- Mandatory completion gate: run `uv run poe check` and verify exit code `0` (`ruff`, `ruff format`, `mypy --strict`, `lint-imports`, `pytest`) before reporting completion.
