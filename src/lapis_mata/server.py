import logging

from mcp.server.mcpserver import MCPServer

from lapis_mata import __version__

logger = logging.getLogger("lapis_mata.server")

mcp = MCPServer("lapis-mata", version=__version__)


@mcp.tool()
def ping() -> str:
    """Return a healthcheck pong with the current server version."""
    return f"pong (lapis-mata {__version__})"


def main() -> None:
    """Start the LapisMata MCP server over stdio."""
    logger.info("Starting lapis-mata MCP server v%s", __version__)
    mcp.run()


if __name__ == "__main__":
    main()
