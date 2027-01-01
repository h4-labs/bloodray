#!/usr/bin/env python3
"""End-to-end stdio JSON-RPC test for bloodray's 17-tool MCP server."""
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
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "bray_demangle", "arguments": {"symbol": "_RNvCs123_4core3foo"}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "bray_scan_yara", "arguments": {"path": bray, "pattern": "7f 45 4c 46", "count": 4}}},
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "bray_capa", "arguments": {"path": bray}}},
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "bray_emulate", "arguments": {"path": bray, "count": 32}}},
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "bray_dossier", "arguments": {"path": bray, "format": "json"}}},
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "bray_dossier", "arguments": {"path": bray, "format": "html"}}},
        {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "bray_dossier", "arguments": {"path": bray, "baseline": bray, "format": "json"}}},
        {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "bray_dossier", "arguments": {"path": bray, "baseline": bray, "format": "html"}}},
        {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "bray_taint", "arguments": {"path": bray, "count": 64}}},
        {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "bray_taint_diff", "arguments": {"path_a": bray, "path_b": bray, "format": "json"}}},
        {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "bray_taint_diff", "arguments": {"path_a": bray, "path_b": bray, "format": "svg"}}},
        {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {"name": "bray_taint_diff", "arguments": {"path_a": bray, "path_b": bray, "format": "intoto"}}},
    ]
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    res = subprocess.run([bray, "mcp"], input=payload, text=True, capture_output=True, check=True)
    lines = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
    by_id = {r["id"]: r for r in lines}
    assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
    tools = by_id[2]["result"]["tools"]
    assert len(tools) == 17, f"expected 17 tools, got {len(tools)}"
    insp = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert insp["format"] == "elf64"
    sarif = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert sarif["version"] == "2.1.0"
    diff = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert diff["identical"] is True and diff["code_similarity_permille"] == 1000
    dem = by_id[6]["result"]["content"][0]["text"]
    assert dem == "core::foo", f"unexpected demangle: {dem}"
    yara = json.loads(by_id[7]["result"]["content"][0]["text"])
    assert yara["count"] >= 1 and yara["hits"][0]["offset"] == "0x0"
    capa = json.loads(by_id[8]["result"]["content"][0]["text"])
    assert capa["schema"] == "bloodray-capa/v1"
    emu = json.loads(by_id[9]["result"]["content"][0]["text"])
    assert emu["schema"] == "bloodray-emulate/v1" and emu["steps"] <= 32
    dos_j = json.loads(by_id[10]["result"]["content"][0]["text"])
    assert dos_j["schema"] == "bloodray-dossier/v1" and dos_j["format"] == "elf64"
    dos_h = by_id[11]["result"]["content"][0]["text"]
    assert "<script" not in dos_h.lower() and "default-src 'none'" in dos_h and "<svg " in dos_h
    ddos_j = json.loads(by_id[12]["result"]["content"][0]["text"])
    assert ddos_j["schema"] == "bloodray-dossier-diff/v1" and ddos_j["identical"] is True
    ddos_h = by_id[13]["result"]["content"][0]["text"]
    assert "<script" not in ddos_h.lower() and "default-src 'none'" in ddos_h and "Patch Summary" in ddos_h
    taint = json.loads(by_id[14]["result"]["content"][0]["text"])
    assert taint["schema"] == "bloodray-taint/v1" and isinstance(taint["findings"], list)
    td_j = json.loads(by_id[15]["result"]["content"][0]["text"])
    assert td_j["schema"] == "bloodray-taint-diff/v1" and td_j["introduced_count"] == 0 and td_j["fixed_count"] == 0
    td_svg = by_id[16]["result"]["content"][0]["text"]
    assert "<svg " in td_svg and "<script" not in td_svg.lower()
    td_it = json.loads(by_id[17]["result"]["content"][0]["text"])
    assert td_it["_type"] == "https://in-toto.io/Statement/v1" and td_it["predicateType"].endswith("/taint-diff/v1")
    assert len(td_it["subject"][0]["digest"]["sha256"]) == 64
    print(f"PASS: MCP stdio server verified (protocol=2026-07-28, tools={len(tools)}, inspect+audit+diff+demangle+yara+capa+emulate+dossier+dossier_diff+taint+taint_diff+intoto OK)")


if __name__ == "__main__":
    main()
