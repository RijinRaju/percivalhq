import json
import sys

import anyio
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


async def _session_calls(project):
    params = StdioServerParameters(command=sys.executable, args=["-m", "percivalhq", "mcp"], cwd=str(project))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {t.name for t in (await session.list_tools()).tools}
            scan = await session.call_tool("scan", {"static_only": True})
            listed = await session.call_tool("list_findings", {})
            retest = await session.call_tool("retest", {})
            return tools, scan, listed, retest


def _payload(result):
    if getattr(result, "structured_content", None):
        return result.structured_content
    if getattr(result, "structuredContent", None):
        return result.structuredContent
    return json.loads(result.content[0].text)


def test_mcp_tools_over_stdio(tmp_path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "app.js").write_text('const k="sk-' + "ant-" + "b" * 40 + '";')
    (tmp_path / "package.json").write_text("{}")
    tools, scan, listed, retest = anyio.run(_session_calls, tmp_path)
    assert tools == {"scan", "list_findings", "retest"}
    findings = _payload(scan)["findings"]
    assert [f["rule"] for f in findings] == ["secrets.anthropic-key"]
    assert _payload(listed)["findings"][0]["id"] == findings[0]["id"]
    assert _payload(retest)["still_open"][0]["id"] == findings[0]["id"]
