#!/usr/bin/env python3
"""Triple-ISA emulation differential oracle using clang + ld.lld.

Compiles a freestanding C XOR stack-string function for:
  - x86-64 (ELF64)
  - AArch64 (ELF64)
  - RISC-V RV64IM+C (ELF64)

Links each with ld.lld and executes `entry_xor` inside bloodray's zero-authority
sandbox micro-emulator, verifying exact return register (`'r'` = 0x72), `stop_reason`
== `ret`, and recovered stack-string output on x86-64 and RV64.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

C_SRC = r"""
#include <stdint.h>
__attribute__((noinline))
void decode_msg(volatile uint8_t *buf, volatile uint64_t n, uint8_t key) {
    for (uint64_t i = 0; i < n; i++) {
        buf[i] ^= key;
    }
}
int entry_xor(void) {
    volatile uint8_t msg[16];
    const uint8_t enc[15] = {
        'b'^0x5a, 'l'^0x5a, 'o'^0x5a, 'o'^0x5a, 'd'^0x5a, 'r'^0x5a, 'a'^0x5a, 'y'^0x5a,
        '-'^0x5a, 'o'^0x5a, 'k'^0x5a, '!'^0x5a, 0x5a, 0, 0
    };
    for (int i = 0; i < 12; i++) msg[i] = enc[i];
    msg[12] = 0;
    decode_msg(msg, 12, 0x5a);
    return msg[0];
}
"""


def find_tool(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def main():
    if len(sys.argv) < 2:
        print("usage: oracle_emulate_cross.py <bloodray-bin>", file=sys.stderr)
        sys.exit(2)
    bray = sys.argv[1]
    clang = find_tool(["clang-21", "clang"])
    lld = find_tool(["ld.lld", "ld.lld-21"])
    if not clang or not lld:
        print("SKIP: clang or ld.lld not found")
        return

    targets = [
        ("x86_64", ["--target=x86_64-linux-gnu", "-O2"], "rax", "bloodray-ok!"),
        ("aarch64", ["--target=aarch64-linux-gnu", "-O2"], "x0", "bloodray-ok!"),
        ("riscv64", ["--target=riscv64-unknown-elf", "-march=rv64imc", "-mabi=lp64", "-O2"], "a0", "bloodray-ok!"),
    ]

    with tempfile.TemporaryDirectory(prefix="bray_emu_oracle_") as td:
        src = os.path.join(td, "xor.c")
        with open(src, "w", encoding="utf-8") as f:
            f.write(C_SRC)

        for arch, flags, ret_reg, expected_str in targets:
            obj = os.path.join(td, f"{arch}.o")
            elf = os.path.join(td, f"{arch}.elf")
            c_res = subprocess.run(
                [clang, *flags, "-ffreestanding", "-fno-stack-protector", "-c", src, "-o", obj],
                capture_output=True, text=True,
            )
            if c_res.returncode != 0:
                print(f"SKIP [{arch}]: clang target unavailable ({c_res.stderr.strip().splitlines()[0] if c_res.stderr.strip() else 'rc!=0'})")
                continue
            l_res = subprocess.run([lld, "-e", "entry_xor", "-o", elf, obj], capture_output=True, text=True)
            if l_res.returncode != 0:
                raise RuntimeError(f"ld.lld failed for {arch}: {l_res.stderr}")
            r = subprocess.run(
                [bray, "emulate", elf, "--func", "entry_xor", "--count", "1024", "--format", "json"],
                capture_output=True, text=True, check=True,
            )
            data = json.loads(r.stdout)
            if data.get("arch") != arch:
                raise AssertionError(f"[{arch}] wrong arch in JSON: {data}")
            if data.get("stop_reason") != "ret":
                raise AssertionError(f"[{arch}] expected stop_reason=ret, got {data.get('stop_reason')}")
            rv = data.get("registers", {}).get(ret_reg)
            if rv != "0x62":
                raise AssertionError(f"[{arch}] expected {ret_reg}=0x62, got {rv} (full={data})")
            recs = [x.get("value", "") for x in data.get("recovered_strings", [])]
            if expected_str is not None:
                if not any(expected_str in v or expected_str[::-1] in v for v in recs):
                    raise AssertionError(f"[{arch}] expected string {expected_str!r} in {recs}")
            print(f"PASS [emu-oracle {arch}]: steps={data['steps']} {ret_reg}={rv} recovered={recs}")


if __name__ == "__main__":
    main()
