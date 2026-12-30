#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC test for bloodray's 10-tool MCP server."""
import json
import os
import subprocess
import sys


def main():
    if len(sys.argv) != 2:
        print("usage: test_mcp_stdio.py <path-to-bloodray>", file=sys.stderr)
        sys.exit(2)
    bray = os.path.abspath(sys.argv[1])
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "bray_inspect", "arguments": {"path": bray}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "bray_audit", "arguments": {"path": bray}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "bray_diff", "arguments": {"path_a": bray, "path_b": bray}}},
    ]
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    res = subprocess.run([bray, "mcp"], input=payload, text=True, capture_output=True, check=True)
    lines = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
    by_id = {r["id"]: r for r in lines}
    assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
    tools = by_id[2]["result"]["tools"]
    assert len(tools) == 10, f"expected 10 tools, got {len(tools)}"
    insp = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert insp["format"] == "elf64"
    sarif = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert sarif["version"] == "2.1.0"
    diff = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert diff["identical"] is True and diff["code_similarity_permille"] == 1000
    print(f"PASS: MCP stdio server verified (protocol=2026-07-28, tools={len(tools)}, inspect+audit+diff OK)")


if __name__ == "__main__":
    main()
