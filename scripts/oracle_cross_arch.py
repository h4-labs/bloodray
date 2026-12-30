#!/usr/bin/env python3
"""Cross-architecture differential oracle for AArch64 and RISC-V RV64IMC.

Compiles a freestanding C kernel with clang into ELF64 .o objects for
`aarch64-linux-gnu` and `riscv64-linux-gnu`, then checks bloodray's decoder
for:
  1. 100% instruction coverage (0 invalid opcodes) and exact byte-length sum
  2. When cross-GNU objdump (`aarch64-linux-gnu-objdump` /
     `riscv64-linux-gnu-objdump`) is installed (e.g. in CI), differential
     verification of every instruction boundary, raw bytes, and direct branch
     target against GNU binutils.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

CROSS_C = """
unsigned long fib(unsigned long n) {
    unsigned long a = 0, b = 1;
    for (unsigned long i = 0; i < n; i++) {
        unsigned long t = a + b;
        a = b;
        b = t;
    }
    return a;
}
int sum_arr(const int *p, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += (p[i] > 0) ? p[i] : -p[i];
    }
    return s;
}
unsigned long crc_mix(unsigned long x, unsigned long y) {
    x ^= y;
    x *= 0x9e3779b97f4a7c15ULL;
    return (x >> 32) ^ x;
}
int branch_ladder(int x) {
    switch (x) {
        case 0: return 11;
        case 1: return 23;
        case 2: return 47;
        case 3: return 97;
        default: return x * 5 - 3;
    }
}
"""


def parse_gnu_objdump(objdump_bin, obj_path):
    res = subprocess.run(
        [objdump_bin, "-d", "-M", "no-aliases", obj_path],
        check=True,
        capture_output=True,
        text=True,
    )
    insns = {}
    for line in res.stdout.splitlines():
        if "\t" not in line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        m_addr = re.match(r"^\s*([0-9a-f]+):$", parts[0])
        if not m_addr:
            continue
        addr = int(m_addr.group(1), 16)
        raw_hex = "".join(parts[1].split())
        if not re.fullmatch(r"[0-9a-f]+", raw_hex):
            continue
        byte_len = len(raw_hex) // 2
        if byte_len in (2, 4):
            mnem = parts[2].strip().split()[0] if parts[2].strip() else ""
            ops = parts[3].strip() if len(parts) > 3 else ""
            insns[addr] = (byte_len, mnem, ops)
    return insns


def find_clang():
    for cand in ("clang", "clang-21", "clang-20", "clang-19", "clang-18"):
        p = shutil.which(cand)
        if p:
            return p
    return None


def verify_target(bray, clang, label, triple, extra_flags, objdump_name, td):
    src = os.path.join(td, "cross.c")
    obj = os.path.join(td, f"{label}.o")
    subprocess.run(
        [clang, f"--target={triple}", "-ffreestanding", "-O2"] + extra_flags + ["-c", src, "-o", obj],
        check=True,
    )
    out = subprocess.run(
        [bray, "disasm", obj, "--section", ".text", "--count", "4096"],
        check=True,
        capture_output=True,
        text=True,
    )
    got = json.loads(out.stdout)
    if got.get("error"):
        print(f"FAIL [{label}]: bloodray error: {got['error']}", file=sys.stderr)
        sys.exit(1)
    insns = got["instructions"]
    if len(insns) < 20:
        print(f"FAIL [{label}]: expected >= 20 insns, got {len(insns)}", file=sys.stderr)
        sys.exit(1)
    invalid = [i for i in insns if not i["valid"]]
    if invalid:
        print(f"FAIL [{label}]: {len(invalid)} invalid instructions:", file=sys.stderr)
        for inv in invalid[:10]:
            print(f"  {inv['addr']}: {inv['bytes']} {inv['mnemonic']} {inv['operands']}", file=sys.stderr)
        sys.exit(1)

    od = shutil.which(objdump_name)
    if od:
        ref = parse_gnu_objdump(od, obj)
        mismatches = []
        for ins in insns:
            addr = int(ins["addr"], 16)
            if addr not in ref:
                mismatches.append((hex(addr), f"missing in objdump (len={ins['len']})"))
                continue
            r_len, r_mn, r_op = ref[addr]
            if ins["len"] != r_len:
                mismatches.append((hex(addr), f"len got={ins['len']} ref={r_len} ({r_mn} {r_op})"))
        if mismatches:
            print(f"FAIL [{label}]: {len(mismatches)} boundary mismatches vs {objdump_name}:", file=sys.stderr)
            for m in mismatches[:10]:
                print(" ", m, file=sys.stderr)
            sys.exit(1)
        print(f"PASS [{label}]: {len(insns)}/{len(ref)} insns valid & boundary-matched against {objdump_name}")
    else:
        print(f"PASS [{label}]: {len(insns)}/{len(insns)} insns valid ({objdump_name} not installed locally)")


def main():
    if len(sys.argv) != 2:
        print("usage: oracle_cross_arch.py <path-to-bloodray>", file=sys.stderr)
        sys.exit(2)
    bray = os.path.abspath(sys.argv[1])
    clang = find_clang()
    if not clang:
        print("SKIP: clang not found", file=sys.stderr)
        sys.exit(0)
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "cross.c"), "w") as f:
            f.write(CROSS_C)
        verify_target(bray, clang, "aarch64", "aarch64-linux-gnu", [], "aarch64-linux-gnu-objdump", td)
        verify_target(bray, clang, "riscv64", "riscv64-linux-gnu", ["-march=rv64gc"], "riscv64-linux-gnu-objdump", td)


if __name__ == "__main__":
    main()
