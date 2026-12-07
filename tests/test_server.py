import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import TextContent

from lapis_mata import __version__
from lapis_mata.server import ping


def test_ping_direct() -> None:
    assert ping() == f"pong (lapis-mata {__version__})"


def test_mcp_stdio_handshake_and_ping() -> None:
    async def _run() -> None:
        server_params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "lapis_mata.server"],
        )
        async with (
            stdio_client(server_params) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()

            tools_result = await session.list_tools()
            tool_names = [tool.name for tool in tools_result.tools]
            assert "ping" in tool_names

            call_result = await session.call_tool("ping", {})
            assert not call_result.is_error
            texts = [item.text for item in call_result.content if isinstance(item, TextContent)]
            assert f"pong (lapis-mata {__version__})" in texts

    asyncio.run(asyncio.wait_for(_run(), timeout=10.0))
