"""End-to-end: spawn the real MCP server over stdio and call its tools with the official client."""
import asyncio
import json
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

APP = """from cryptography.hazmat.primitives.asymmetric import rsa, ec
# rsa.generate_private_key(65537, 2048)
k = rsa.generate_private_key(65537, 2048)
x = ec.ECDH()
"""


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    (r / "app.py").write_text(APP)
    (tmp_path / "secret.py").write_text(APP)
    return r


def run(root, coro_fn, env=None):
    async def go():
        params = StdioServerParameters(command=sys.executable, args=["-m", "pqscan.server", "--root", str(root)],
                                       env={**(env or {}), "PATH": "/usr/bin:/bin"})
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                return await coro_fn(s)
    return asyncio.run(go())


def call(s, name, **args):
    async def _c():
        res = await s.call_tool(name, args)
        return res
    return _c()


def is_error(res):
    return bool(getattr(res, "isError", None) if hasattr(res, "isError") else res.is_error)


def read_only(tool):
    a = tool.annotations
    return bool(a and (getattr(a, "readOnlyHint", None) if hasattr(a, "readOnlyHint") else a.read_only_hint))


def payload(res):
    assert not is_error(res), res.content
    return json.loads(res.content[0].text)


def test_lists_four_read_only_tools(root):
    async def f(s):
        return (await s.list_tools()).tools
    tools = run(root, f)
    assert {t.name for t in tools} == {"scan_repo", "explain_finding", "propose_fix", "generate_cbom"}
    assert all(read_only(t) for t in tools)


def test_scan_explain_fix_flow(root):
    async def f(s):
        scan = payload(await s.call_tool("scan_repo", {"path": "."}))
        top = scan["findings"][0]
        exp = payload(await s.call_tool("explain_finding", {"id": top["id"]}))
        fix = payload(await s.call_tool("propose_fix", {"id": top["id"]}))
        return scan, exp, fix
    scan, exp, fix = run(root, f)
    assert scan["total"] == 2 and scan["findings"][0]["usage"] == "key_exchange"  # comment decoy ignored
    assert exp["harvest_now_decrypt_later"] is True and "2035" in exp["how_soon"]
    assert "ML-KEM" in fix["summary"] and fix["standards"]


def test_paths_outside_root_are_refused(root):
    async def f(s):
        return [await s.call_tool("scan_repo", {"path": p}) for p in ("..", "/etc", "../secret.py")]
    for res in run(root, f):
        assert is_error(res) and "outside the allowed root" in res.content[0].text


def test_symlink_escape_refused(root, tmp_path):
    (root / "link").symlink_to(tmp_path, target_is_directory=True)

    async def f(s):
        return await s.call_tool("scan_repo", {"path": "link"})
    assert is_error(run(root, f))


def test_unknown_id_is_a_clear_error(root):
    async def f(s):
        return await s.call_tool("propose_fix", {"id": "PQ-deadbeef"})
    res = run(root, f)
    assert is_error(res) and "run scan_repo first" in res.content[0].text


def test_cbom_is_returned_not_written_by_default(root):
    async def f(s):
        ok = payload(await s.call_tool("generate_cbom", {"path": "."}))
        denied = await s.call_tool("generate_cbom", {"path": ".", "write_to": "bom.json"})
        return ok, denied
    ok, denied = run(root, f)
    assert ok["cbom"]["specVersion"] == "1.6" and ok["components"] >= 1
    assert is_error(denied) and "read-only" in denied.content[0].text
    assert not (root / "bom.json").exists()


def test_cbom_write_only_when_enabled_and_inside_root(root, tmp_path):
    async def f(s):
        ok = payload(await s.call_tool("generate_cbom", {"path": ".", "write_to": "bom.json"}))
        bad = await s.call_tool("generate_cbom", {"path": ".", "write_to": "../escape.json"})
        return ok, bad
    ok, bad = run(root, f, env={"PQSCAN_ALLOW_WRITE": "1"})
    assert ok["written"] == "bom.json" and json.loads((root / "bom.json").read_text())["bomFormat"] == "CycloneDX"
    assert is_error(bad) and not (tmp_path / "escape.json").exists()
