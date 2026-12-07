"""Antigravity PreToolUse hook blocking raw `git` and `gh` shell commands.

Fails CLOSED (exit 0 with `{"decision": "deny", ...}`) on any malformed payload,
unparseable shell syntax, recursion limit overflow, or unexpected error, because
workspace hooks in Antigravity fail open if they exit non-zero.
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path

FORBIDDEN_BINARIES: frozenset[str] = frozenset({"git", "gh"})
INLINE_SHELLS: frozenset[str] = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash"})
SHELL_KEYWORDS: frozenset[str] = frozenset(
    {
        "!",
        "{",
        "}",
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "for",
        "do",
        "done",
        "while",
        "until",
        "case",
        "in",
        "time",
        "coproc",
    }
)
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
REDIRECT_STANDALONE_RE = re.compile(r"^(?:\d+)?(?:&>>|&>|<<<|<<-|<<|>>|<>|>|<|>&|<&)$")
REDIRECT_ATTACHED_RE = re.compile(r"^(?:\d+)?(?:&>>|&>|<<<|<<-|<<|>>|<>|>|<|>&|<&).+$")
_FD_PREFIX_RE = re.compile(r"(?:^|[\s;|&()])(\d+)$")

MAX_RECURSION_DEPTH: int = 8

DENY_REASON_RAW_GIT: str = (
    "Raw git/gh commands are blocked by LapisMata Phase 2 policy. "
    "Use the lapis-mata MCP tools (`inspect_workspace`, `submit_for_review`) instead."
)


class CommandParseError(ValueError):
    """Raised when a shell command cannot be safely parsed (triggers fail-closed deny)."""


def _extract_balanced_parens(text: str, start_idx: int) -> tuple[str, int]:
    """Extract content inside `(...)` starting at `start_idx` (the opening `(`)."""
    depth = 1
    idx = start_idx + 1
    in_single = False
    in_double = False
    escaped = False
    buf: list[str] = []

    while idx < len(text):
        ch = text[idx]
        if escaped:
            buf.append(ch)
            escaped = False
            idx += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            buf.append(ch)
            idx += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            buf.append(ch)
            idx += 1
            continue

        if ch == "\\":
            escaped = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return "".join(buf), idx + 1
            buf.append(ch)
        else:
            buf.append(ch)
        idx += 1

    raise CommandParseError("Unclosed parenthesized command or process substitution.")


def _extract_backtick(text: str, start_idx: int) -> tuple[str, int]:
    """Extract content inside backticks starting at `start_idx` (the opening `` ` ``)."""
    idx = start_idx + 1
    escaped = False
    buf: list[str] = []
    while idx < len(text):
        ch = text[idx]
        if escaped:
            buf.append(ch)
            escaped = False
            idx += 1
            continue
        if ch == "\\":
            escaped = True
            idx += 1
            continue
        if ch == "`":
            return "".join(buf), idx + 1
        buf.append(ch)
        idx += 1
    raise CommandParseError("Unclosed backtick command substitution.")


def _scan_segments_and_substitutions(command: str) -> tuple[list[str], list[str]]:
    """Split a shell command on unquoted operators while extracting nested substitutions.

    Quote-state-aware:
    - Single quotes `'...'` treat all characters literally (no operator split, no `$(...)`).
    - Double quotes `"..."` prevent operator splits (e.g. `rg "foo|git"`), while still
      extracting unescaped `$(...)` and backtick substitutions.
    """
    segments: list[str] = []
    substitutions: list[str] = []
    current: list[str] = []

    in_single = False
    in_double = False
    escaped = False
    idx = 0
    length = len(command)

    def _flush() -> None:
        seg = "".join(current).strip()
        if seg:
            segments.append(seg)
        current.clear()

    while idx < length:
        ch = command[idx]
        nxt = command[idx + 1] if idx + 1 < length else ""

        if escaped:
            current.append(ch)
            escaped = False
            idx += 1
            continue

        if in_single:
            if ch == "'":
                in_single = False
            current.append(ch)
            idx += 1
            continue

        if in_double:
            if ch == "\\":
                escaped = True
                current.append(ch)
                idx += 1
                continue
            if ch == '"':
                in_double = False
                current.append(ch)
                idx += 1
                continue
            if ch == "$" and nxt == "(":
                inner, next_idx = _extract_balanced_parens(command, idx + 1)
                substitutions.append(inner)
                idx = next_idx
                continue
            if ch == "`":
                inner, next_idx = _extract_backtick(command, idx)
                substitutions.append(inner)
                idx = next_idx
                continue
            current.append(ch)
            idx += 1
            continue

        # Outside quotes
        if ch == "\\":
            escaped = True
            current.append(ch)
            idx += 1
            continue
        if ch == "'":
            in_single = True
            current.append(ch)
            idx += 1
            continue
        if ch == '"':
            in_double = True
            current.append(ch)
            idx += 1
            continue
        if ch == "#" and (not current or current[-1].isspace()):
            newline_idx = command.find("\n", idx)
            if newline_idx == -1:
                break
            _flush()
            idx = newline_idx + 1
            continue
        if ch == "$" and nxt == "(":
            inner, next_idx = _extract_balanced_parens(command, idx + 1)
            substitutions.append(inner)
            current.append(" ")
            idx = next_idx
            continue
        if ch in {"<", ">"} and nxt == "(":
            inner, next_idx = _extract_balanced_parens(command, idx + 1)
            substitutions.append(inner)
            current.append(" ")
            idx = next_idx
            continue
        if ch == "`":
            inner, next_idx = _extract_backtick(command, idx)
            substitutions.append(inner)
            current.append(" ")
            idx = next_idx
            continue

        # Separate unquoted redirection operators so attached forms like `git>/dev/null`
        # or `bash<<<"git status"` cannot disguise the command name or herestring.
        if (ch in {">", "<"} and nxt == "&") or (ch == "&" and nxt == ">"):
            # Keep fd-prefixed forms like `2>&1` or `&>>file` intact as redirection tokens.
            third = command[idx + 2] if idx + 2 < length else ""
            if ch == "&" and nxt == ">" and third == ">":
                current.append(" &>> ")
                idx += 3
            elif ch == "&" and nxt == ">":
                current.append(" &> ")
                idx += 2
            else:
                # `>&` or `<&`: keep optional fd prefix attached if preceded by token boundary.
                buf_so_far = "".join(current)
                if not _FD_PREFIX_RE.search(buf_so_far):
                    current.append(" ")
                current.append(ch)
                current.append(nxt)
                idx += 2
                # Keep immediate target fd/dash (e.g. `1`, `-`) attached so `2>&1` stays 1 token.
                while idx < length and (command[idx].isdigit() or command[idx] == "-"):
                    current.append(command[idx])
                    idx += 1
                current.append(" ")
            continue

        if ch in {">", "<"}:
            buf_so_far = "".join(current)
            if not _FD_PREFIX_RE.search(buf_so_far):
                current.append(" ")
            third = command[idx + 2] if idx + 2 < length else ""
            if ch == "<" and nxt == "<" and third in {"<", "-"}:
                current.append(ch + nxt + third + " ")
                idx += 3
            elif (ch == "<" and nxt in {"<", ">"}) or (ch == ">" and nxt == ">"):
                current.append(ch + nxt + " ")
                idx += 2
            else:
                current.append(ch + " ")
                idx += 1
            continue

        if ch in {";", "|", "&", "\n", "(", ")"}:
            _flush()
            if (ch == "&" and nxt == "&") or (ch == "|" and nxt in {"|", "&"}):
                idx += 2
            else:
                idx += 1
            continue

        current.append(ch)
        idx += 1

    if in_single or in_double or escaped:
        raise CommandParseError("Unclosed quote or trailing escape in command.")

    _flush()
    return segments, substitutions


def _skip_wrapper_options(
    wrapper: str,
    tokens: list[str],
    start_idx: int,
    extra_commands: list[str],
) -> int:
    """Advance past wrapper options to the wrapped command token index."""
    idx = start_idx
    n = len(tokens)

    if wrapper == "env":
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok in {"-u", "--unset", "-C", "--chdir", "--argv0"}:
                idx += 2
                continue
            if tok in {"-S", "--split-string"}:
                if idx + 1 < n:
                    extra_commands.append(tokens[idx + 1])
                idx += 2
                continue
            if tok.startswith("--split-string="):
                extra_commands.append(tok.split("=", 1)[1])
                idx += 1
                continue
            if tok.startswith("--"):
                idx += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                short_flags = tok[1:]
                s_pos = short_flags.find("S")
                if s_pos != -1:
                    attached = short_flags[s_pos + 1 :]
                    if attached:
                        extra_commands.append(attached)
                        idx += 1
                    else:
                        if idx + 1 < n:
                            extra_commands.append(tokens[idx + 1])
                        idx += 2
                    continue
                if short_flags[-1] in {"u", "C"}:
                    idx += 2
                    continue
                idx += 1
                continue
            if ENV_ASSIGN_RE.match(tok):
                idx += 1
                continue
            return idx
        return idx

    if wrapper in {"command", "builtin", "nohup", "setsid", "time"}:
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok.startswith("-"):
                idx += 1
                continue
            return idx
        return idx

    if wrapper == "exec":
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok == "-a":
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return idx
        return idx

    if wrapper in {"sudo", "doas"}:
        opts_with_arg = {"-u", "-g", "-C", "-p", "-h", "-r", "-t", "-D", "-T", "-U"}
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok in opts_with_arg:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            if ENV_ASSIGN_RE.match(tok):
                idx += 1
                continue
            return idx
        return idx

    if wrapper == "timeout":
        opts_with_arg = {"-s", "--signal", "-k", "--kill-after"}
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                idx += 1
                break
            if tok in opts_with_arg:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            break
        # Skip the mandatory DURATION positional argument.
        if idx < n:
            idx += 1
        return idx

    if wrapper == "nice":
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok in {"-n", "--adjustment"}:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return idx
        return idx

    if wrapper in {"ionice", "stdbuf"}:
        opts_with_arg = {"-c", "-n", "-p", "-i", "-o", "-e"}
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok in opts_with_arg:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return idx
        return idx

    if wrapper == "xargs":
        opts_with_arg = {
            "-I",
            "-n",
            "-L",
            "-P",
            "-d",
            "-E",
            "-s",
            "-a",
            "-J",
            "-R",
            "-S",
            "--replace",
            "--max-args",
            "--max-lines",
            "--max-procs",
            "--delimiter",
            "--eof",
            "--max-chars",
            "--arg-file",
            "--process-slot-var",
        }
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok in opts_with_arg:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return idx
        return idx

    if wrapper in {"watch", "strace", "ltrace"}:
        opts_with_arg = {"-n", "--interval", "-o", "-e", "-s", "-p", "-u", "-E", "-S"}
        while idx < n:
            tok = tokens[idx]
            if tok == "--":
                return idx + 1
            if tok in opts_with_arg:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return idx
        return idx

    return idx


WRAPPERS: frozenset[str] = frozenset(
    {
        "env",
        "command",
        "builtin",
        "exec",
        "nohup",
        "nice",
        "ionice",
        "sudo",
        "doas",
        "time",
        "timeout",
        "stdbuf",
        "setsid",
        "xargs",
        "watch",
        "strace",
        "ltrace",
    }
)


def _is_shell_c_flag(token: str) -> bool:
    if token == "-c":
        return True
    if token.startswith("-") and not token.startswith("--") and len(token) > 2:
        return "c" in token[1:]
    return False


def _check_segment(segment: str, depth: int) -> str | None:
    """Return a deny reason if `segment` invokes a forbidden binary, else None."""
    if depth > MAX_RECURSION_DEPTH:
        return "Command nesting exceeded safety limit; blocked by fail-closed policy."

    try:
        tokens = shlex.split(segment, posix=True, comments=False)
    except ValueError as exc:
        raise CommandParseError(f"Failed to tokenize shell segment: {exc}") from exc

    idx = 0
    n = len(tokens)
    extra_commands: list[str] = []

    while idx < n:
        tok = tokens[idx]
        if tok in SHELL_KEYWORDS:
            idx += 1
            continue
        if ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        if REDIRECT_STANDALONE_RE.match(tok):
            idx += 2
            continue
        if REDIRECT_ATTACHED_RE.match(tok):
            idx += 1
            continue

        cmd_name = Path(tok).name
        if cmd_name in FORBIDDEN_BINARIES:
            return DENY_REASON_RAW_GIT

        if cmd_name in WRAPPERS:
            next_idx = _skip_wrapper_options(cmd_name, tokens, idx + 1, extra_commands)
            if cmd_name == "watch" and next_idx < n:
                extra_commands.append(" ".join(tokens[next_idx:]))
            idx = next_idx
            continue

        if cmd_name in INLINE_SHELLS:
            scan = idx + 1
            saw_c = False
            consumed_c_arg = False
            shell_opts_with_arg = {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}
            while scan < n:
                arg = tokens[scan]
                if arg == "<<<":
                    if scan + 1 < n:
                        extra_commands.append(tokens[scan + 1])
                    scan += 2
                    continue
                if REDIRECT_STANDALONE_RE.match(arg):
                    scan += 2
                    continue
                if REDIRECT_ATTACHED_RE.match(arg):
                    scan += 1
                    continue
                if not consumed_c_arg:
                    if arg == "--":
                        if saw_c and scan + 1 < n:
                            extra_commands.append(tokens[scan + 1])
                            consumed_c_arg = True
                            scan += 2
                            continue
                        scan += 1
                        continue
                    if arg in shell_opts_with_arg:
                        scan += 2
                        continue
                    if arg.startswith(("-", "+")) and len(arg) > 1:
                        if arg.startswith("-") and _is_shell_c_flag(arg):
                            saw_c = True
                        scan += 1
                        continue
                    if saw_c:
                        extra_commands.append(arg)
                        consumed_c_arg = True
                        scan += 1
                        continue
                scan += 1
            break

        if cmd_name == "eval":
            rest_idx = idx + 1
            if rest_idx < n and tokens[rest_idx] == "--":
                rest_idx += 1
            if rest_idx < n:
                extra_commands.append(" ".join(tokens[rest_idx:]))
            break

        if cmd_name == "find":
            scan = idx + 1
            while scan < n:
                if tokens[scan] in {"-exec", "-execdir", "-ok", "-okdir"} and scan + 1 < n:
                    sub_tokens: list[str] = []
                    sub_idx = scan + 1
                    while sub_idx < n and tokens[sub_idx] not in {";", "+"}:
                        sub_tokens.append(tokens[sub_idx])
                        sub_idx += 1
                    if sub_tokens:
                        extra_commands.append(shlex.join(sub_tokens))
                    scan = sub_idx + 1
                    continue
                scan += 1
            break

        # Legitimate command reached; remaining tokens are its arguments, not commands.
        break

    for nested in extra_commands:
        reason = _check_command(nested, depth + 1)
        if reason is not None:
            return reason
    return None


def _check_command(command: str, depth: int = 0) -> str | None:
    if depth > MAX_RECURSION_DEPTH:
        return "Command nesting exceeded safety limit; blocked by fail-closed policy."

    segments, substitutions = _scan_segments_and_substitutions(command)
    for seg in segments:
        reason = _check_segment(seg, depth)
        if reason is not None:
            return reason
    for sub in substitutions:
        reason = _check_command(sub, depth + 1)
        if reason is not None:
            return reason
    return None


def evaluate_hook_payload(raw_stdin: str) -> dict[str, str]:
    """Evaluate a PreToolUse JSON payload and return an Antigravity hook decision."""
    if not raw_stdin.strip():
        return {
            "decision": "deny",
            "reason": "Empty hook payload received; failing closed for safety.",
        }

    try:
        payload = json.loads(raw_stdin)
    except json.JSONDecodeError:
        return {
            "decision": "deny",
            "reason": "Malformed hook JSON payload; failing closed for safety.",
        }

    if not isinstance(payload, dict):
        return {
            "decision": "deny",
            "reason": "Hook payload root must be a JSON object; failing closed for safety.",
        }

    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {
            "decision": "deny",
            "reason": "Hook payload missing `toolCall`; failing closed for safety.",
        }

    args = tool_call.get("args")
    if not isinstance(args, dict):
        return {
            "decision": "deny",
            "reason": "Hook payload missing `toolCall.args`; failing closed for safety.",
        }

    command_line: object = None
    for key in ("CommandLine", "commandLine", "command_line"):
        if key in args:
            command_line = args[key]
            break

    if not isinstance(command_line, str) or not command_line.strip():
        return {
            "decision": "deny",
            "reason": "Hook payload missing non-empty CommandLine; failing closed for safety.",
        }

    try:
        deny_reason = _check_command(command_line)
    except CommandParseError as exc:
        return {
            "decision": "deny",
            "reason": f"Unparseable shell command blocked (fail-closed): {exc}",
        }

    if deny_reason is not None:
        return {"decision": "deny", "reason": deny_reason}
    return {"decision": "allow"}


def main() -> int:
    try:
        raw_stdin = sys.stdin.read()
        response = evaluate_hook_payload(raw_stdin)
    except Exception as exc:
        response = {
            "decision": "deny",
            "reason": f"Hook internal error blocked (fail-closed): {exc}",
        }
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
