# Copyright 2026 Maruf Yunus
# SPDX-License-Identifier: Apache-2.0
"""Uses version 2 of the official MCP client, in its old and its new way, against a running server. Started by TestOfficialClient."""
import asyncio
import json
import sys

import httpx2
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client


async def talk(read, write, modern):
    async with ClientSession(read, write) as session:
        hello = await (session.discover() if modern else session.initialize())
        assert "start with diagnose" in hello.instructions, hello
        tools = {t.name: t for t in (await session.list_tools()).tools}
        assert "dns_lookup" in tools and "diagnose" in tools, tools
        r = await session.call_tool("check_ports", {"target": "127.0.0.1", "ports": ["1"]})
        text = r.content[0].text
        assert text.startswith("PROBLEM: Ports on 127.0.0.1 are closed: 1"), text
        r = await session.call_tool("ping", {"target": "192.0.2.1"})
        assert "NOT TESTED" in r.content[0].text and "allow list" in r.content[0].text, r
        results = await asyncio.gather(*[session.call_tool("check_ports", {"target": "127.0.0.1", "ports": [str(i)]}) for i in range(1, 19)])
        assert all(f"closed: {i}" in x.content[0].text for i, x in enumerate(results, 1))
        print("fine", len(tools))


async def main():
    how = json.loads(sys.argv[1])
    for modern in (False, True):
        if "command" in how:
            async with stdio_client(StdioServerParameters(command=how["command"], args=how["args"])) as streams:
                await talk(streams[0], streams[1], modern)
        else:
            web = httpx2.AsyncClient(headers=how["headers"], verify=how["ca"])
            async with streamable_http_client(how["url"], http_client=web) as streams:
                await talk(streams[0], streams[1], modern)


asyncio.run(main())
