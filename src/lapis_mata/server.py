import logging
import sys

from mcp.server.mcpserver import MCPServer

from lapis_mata import __version__
from lapis_mata.core import format_error
from lapis_mata.core import inspect_workspace as inspect_workspace_core

logger = logging.getLogger("lapis_mata.server")

mcp = MCPServer("lapis-mata", version=__version__)


def _is_stderr_handler(handler: logging.Handler) -> bool:
    console = getattr(handler, "console", None)
    if console is not None:
        return getattr(console, "stderr", False) is True
    if isinstance(handler, logging.StreamHandler):
        return handler.stream is sys.stderr
    return False


def ensure_stderr_logging() -> None:
    """Keep only stderr-bound root handlers so stdout remains pure for MCP stdio."""
    root_logger = logging.getLogger()
    for handler in list(root_logger.handlers):
        if not _is_stderr_handler(handler):
            root_logger.removeHandler(handler)
    if not root_logger.handlers:
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root_logger.addHandler(stderr_handler)
    if root_logger.level == logging.NOTSET or root_logger.level > logging.INFO:
        root_logger.setLevel(logging.INFO)


@mcp.tool()
def ping() -> str:
    """Return a healthcheck pong with the current server version."""
    return f"pong (lapis-mata {__version__})"


@mcp.tool()
def inspect_workspace(cwd: str) -> str:
    """Inspect a target Git workspace in read-only mode (branch, status, check interfaces)."""
    try:
        return inspect_workspace_core(cwd)
    except Exception as exc:
        logger.exception("Unexpected error in inspect_workspace")
        return format_error(
            "Unexpected failure while inspecting workspace.",
            "Inspect server stderr logs and verify the target path.",
            detail=str(exc),
        )


def main() -> None:
    """Start the LapisMata MCP server over stdio."""
    ensure_stderr_logging()
    logger.info("Starting lapis-mata MCP server v%s", __version__)
    mcp.run()


if __name__ == "__main__":
    main()
