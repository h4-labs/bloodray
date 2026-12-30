#!/usr/bin/env python3
"""Measured local benchmark harness for bloodray CLI operations."""
import json
import os
import subprocess
import sys
import time


def bench(cmd, runs=5):
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    return round(times[len(times) // 2], 2)


def main():
    bray = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./bloodray")
    wasm = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./web/bloodray.wasm")
    sz_elf = os.path.getsize(bray)
    results = {
        "binary_bytes": sz_elf,
        "inspect_ms": bench([bray, "inspect", bray]),
        "disasm_1024_ms": bench([bray, "disasm", bray, "--count", "1024"]),
        "cfg_1024_ms": bench([bray, "cfg", bray, "--count", "1024"]),
        "xrefs_1024_ms": bench([bray, "xrefs", bray, "--count", "1024"]),
        "callgraph_1024_ms": bench([bray, "callgraph", bray, "--count", "1024"]),
        "ir_512_ms": bench([bray, "ir", bray, "--count", "512"]),
        "audit_sarif_ms": bench([bray, "audit", bray, "--format", "sarif"]),
        "sigs_ms": bench([bray, "sigs", bray]),
        "strings_ms": bench([bray, "strings", bray]),
    }
    if os.path.exists(wasm):
        results["wasm_bytes"] = os.path.getsize(wasm)
        results["wasm_self_inspect_ms"] = bench([bray, "inspect", wasm])
        results["bindiff_elf_vs_wasm_ms"] = bench([bray, "diff", bray, wasm])
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
