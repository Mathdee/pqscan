"""Drive the real MCP server over stdio the way a coding agent would, and print a short transcript.

    python scripts/demo_transcript.py demo > docs/demo-transcript.txt
"""
import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main(root: str) -> None:
    params = StdioServerParameters(command=sys.executable, args=["-m", "pqscan.server", "--root", root])
    async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
        await s.initialize()

        async def call(name, **args):
            res = await s.call_tool(name, args)
            return json.loads(res.content[0].text)

        print("> scan_repo(path='.')")
        scan = await call("scan_repo", path=".")
        for f in scan["findings"]:
            print(f"  {f['severity'].upper():6} {f['score']:3} {f['location']:<22} {f['algorithm']} [{f['usage']}]")
            print(f"         {f['snippet'][:92]}")
        print(f"  total {scan['total']}  by severity {scan['by_severity']}\n")

        top = scan["findings"][0]
        print(f"> explain_finding('{top['id']}')")
        e = await call("explain_finding", id=top["id"])
        print("  " + e["why_it_breaks"])
        print("  " + e["how_soon"] + "\n")

        print(f"> propose_fix('{top['id']}')")
        fx = await call("propose_fix", id=top["id"])
        print("  " + fx["summary"])
        print(f"  verified template: {fx['verified']} ({fx['template_language']}), standards: {', '.join(fx['standards'])}\n")

        print("> generate_cbom(path='.')")
        cb = await call("generate_cbom", path=".")
        print(f"  CycloneDX {cb['cbom']['specVersion']} CBOM with {cb['components']} cryptographic-asset components (not written to disk)")


if __name__ == "__main__":
    asyncio.run(main(str(Path(sys.argv[1]).resolve())))
