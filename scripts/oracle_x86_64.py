#!/usr/bin/env python3
"""Differential x86-64 oracle verifying bloodray against GNU objdump -d -M intel."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

SAMPLE_C = r"""
#include <stdint.h>

static const char MSG[] = "bloodray-oracle";

__attribute__((noinline))
uint64_t mix64(uint64_t x, uint64_t y) {
    uint64_t a = x ^ (y << 7);
    if (a & 1) {
        a = a * 0x9e3779b97f4a7c15ULL + 17;
    } else {
        a = (a >> 3) + (x & 0xff);
    }
    return a;
}

__attribute__((noinline))
int sum_loop(const int *arr, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        if (arr[i] > 0) {
            s += arr[i] * 3;
        } else {
            s -= 1;
        }
    }
    return s;
}

__attribute__((noinline))
double dcalc(double a, double b) {
    return (a + b) * (a - b) + 1.5;
}

int main(int argc, char **argv) {
    int vals[6] = {1, -2, 3, 4, -5, 6};
    uint64_t m = mix64((uint64_t)argc, (uint64_t)MSG[0]);
    int s = sum_loop(vals, 6);
    double d = dcalc((double)argc, (double)s);
    return (int)((m + (uint64_t)s + (uint64_t)d) & 0x7f);
}
"""

def parse_objdump(bin_path):
    res = subprocess.run(
        ["objdump", "-d", "-j", ".text", "-M", "intel", bin_path],
        check=True,
        capture_output=True,
        text=True,
    )
    insns = {}
    last_addr = None
    for line in res.stdout.splitlines():
        if "\t" not in line:
            continue
        cols = line.split("\t")
        m_addr = re.match(r"^\s*([0-9a-f]+):\s*$", cols[0])
        if not m_addr:
            continue
        hex_part = cols[1].strip()
        if not re.match(r"^[0-9a-f]{2}(?:\s+[0-9a-f]{2})*$", hex_part):
            continue
        raw = "".join(hex_part.split()).lower()
        if len(cols) >= 3 and cols[2].strip():
            addr = int(m_addr.group(1), 16)
            insn_txt = cols[2].strip()
            parts = insn_txt.split(None, 1)
            mnem = parts[0].lower()
            ops = parts[1].strip().lower() if len(parts) > 1 else ""
            insns[addr] = [len(raw) // 2, raw, mnem, ops]
            last_addr = addr
        elif last_addr is not None:
            insns[last_addr][1] += raw
            insns[last_addr][0] = len(insns[last_addr][1]) // 2
    return {k: tuple(v) for k, v in insns.items()}


def main():
    if len(sys.argv) != 2:
        print("usage: oracle_x86_64.py <path-to-bloodray>", file=sys.stderr)
        sys.exit(2)
    bray = os.path.abspath(sys.argv[1])
    cc = shutil.which("gcc") or shutil.which("clang")
    if not cc or not shutil.which("objdump"):
        print("FAIL: gcc/clang and objdump are required", file=sys.stderr)
        sys.exit(2)

    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "sample.c")
        with open(src, "w") as f:
            f.write(SAMPLE_C)
        configs = [
            ("default", [cc, "-O2", "-fPIE", "-pie", src]),
            ("avx2", [cc, "-O2", "-mavx2", "-mfma", "-mbmi", "-mbmi2", "-fPIE", "-pie", src]),
        ]
        for label, cmd in configs:
            exe = os.path.join(td, f"sample_{label}.elf")
            subprocess.run(cmd + ["-o", exe], check=True)
            verify_binary(bray, exe, label)


def verify_binary(bray, exe, label):
    ref = parse_objdump(exe)
    out = subprocess.run(
        [bray, "disasm", exe, "--section", ".text", "--count", "4096"],
        check=True,
        capture_output=True,
        text=True,
    )
    got = json.loads(out.stdout)
    if got.get("error"):
        print(f"FAIL [{label}]: bloodray error:", got["error"], file=sys.stderr)
        sys.exit(1)

    total = len(got["instructions"])
    if total < 20:
        print(f"FAIL [{label}]: expected >= 20 decoded insns, got {total}", file=sys.stderr)
        sys.exit(1)

    len_mismatches = []
    target_mismatches = []
    invalid_count = 0
    for ins in got["instructions"]:
        addr = int(ins["addr"], 16)
        if not ins["valid"]:
            invalid_count += 1
        if addr not in ref:
            len_mismatches.append((hex(addr), ins["bytes"], "addr not in objdump"))
            continue
        r_len, r_raw, r_mnem, r_ops = ref[addr]
        if ins["len"] != r_len or ins["bytes"] != r_raw:
            len_mismatches.append(
                (hex(addr), f"got {ins['bytes']} ({ins['len']})", f"ref {r_raw} ({r_len}) {r_mnem} {r_ops}")
            )
        if ins["kind"] in ("call", "jmp", "jcc") and ins["target"] is not None:
            m_tgt = re.match(r"([0-9a-f]+)", r_ops)
            if m_tgt:
                ref_tgt = int(m_tgt.group(1), 16)
                got_tgt = int(ins["target"], 16)
                if got_tgt != ref_tgt:
                    target_mismatches.append((hex(addr), ins["mnemonic"], hex(got_tgt), hex(ref_tgt)))

    ins_res = subprocess.run(
        [bray, "inspect", exe], check=True, capture_output=True, text=True
    )
    insp = json.loads(ins_res.stdout)
    if insp["format"] != "elf64" or insp["arch"] != "x86_64" or not insp["mitigations"]["pie"]:
        print(f"FAIL [{label}]: unexpected inspect metadata:", insp["format"], insp["arch"], insp["mitigations"], file=sys.stderr)
        sys.exit(1)

    print(f"oracle_x86_64[{label}]: decoded={total}, ref={len(ref)}, invalid={invalid_count}, len_mismatch={len(len_mismatches)}, target_mismatch={len(target_mismatches)}")
    if len_mismatches:
        for item in len_mismatches[:10]:
            print("  LEN MISMATCH:", item, file=sys.stderr)
        sys.exit(1)
    if target_mismatches:
        for item in target_mismatches[:10]:
            print("  TARGET MISMATCH:", item, file=sys.stderr)
        sys.exit(1)
    if invalid_count > 0:
        bad = [i for i in got["instructions"] if not i["valid"]][:10]
        print("  INVALID:", bad, file=sys.stderr)
        sys.exit(1)
    print(f"PASS [{label}]: x86-64 differential oracle matched GNU objdump 100%")


if __name__ == "__main__":
    main()
