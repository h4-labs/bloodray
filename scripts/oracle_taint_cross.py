#!/usr/bin/env python3
"""Triple-ISA real-compiler taint differential oracle (x86-64, AArch64, RV64IM+C).

Compiles safe/unsafe C functions (system/getenv/printf) with gcc (x86-64) and
clang+ld.lld (AArch64, RISC-V RV64IM+C) and verifies bloodray's zero-authority
taint auditor achieves 12/12 exact detection with zero false positives on
constant .rodata string literals (including newline format strings, tail calls,
ARM/RV64 mapping symbols, and RV64 register-swap sequences).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

C_SRC = r"""
#include <stddef.h>
int printf(const char *fmt, ...);
int system(const char *cmd);
char *getenv(const char *name);
int safe_cmd(void) { return system("echo ok"); }
int unsafe_env(void) { char *p = getenv("BRAY_TEST"); return system(p); }
int unsafe_fmt(char *user) { return printf(user); }
int safe_fmt(char *user) { return printf("hi %s\n", user); }
int entry_fn(void) { return safe_cmd() + unsafe_env() + unsafe_fmt("x") + safe_fmt("y"); }
"""

STUB_SRC = r"""
int printf(const char *fmt, ...) { (void)fmt; return 0; }
int system(const char *cmd) { (void)cmd; return 0; }
char *getenv(const char *name) { (void)name; return 0; }
"""


def find_tool(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def check_case(bray, binary, arch, fn, exp_rule, exp_source):
    r = subprocess.run(
        [bray, "taint", binary, "--func", fn, "--format", "json"],
        capture_output=True, text=True, check=True,
    )
    d = json.loads(r.stdout)
    findings = d.get("findings", [])
    if exp_rule is None:
        if len(findings) != 0:
            raise AssertionError(f"[{arch} {fn}] expected 0 findings, got {findings}")
        print(f"PASS [taint-oracle {arch} {fn}]: 0 findings (no FP)")
    else:
        if len(findings) != 1:
            raise AssertionError(f"[{arch} {fn}] expected 1 finding ({exp_rule}), got {findings}")
        f = findings[0]
        if f.get("rule_id") != exp_rule or f.get("source") != exp_source:
            raise AssertionError(f"[{arch} {fn}] expected ({exp_rule}, {exp_source}), got {f}")
        print(f"PASS [taint-oracle {arch} {fn}]: {f['rule_id']} {f['sink']} {f['source']}")


def main():
    if len(sys.argv) < 2:
        print("usage: oracle_taint_cross.py <bloodray-bin>", file=sys.stderr)
        sys.exit(2)
    bray = sys.argv[1]
    gcc = find_tool(["gcc"])
    clang = find_tool(["clang-21", "clang"])
    lld = find_tool(["ld.lld", "ld.lld-21"])
    if not gcc and (not clang or not lld):
        print("SKIP: no gcc or clang+ld.lld found")
        return

    with tempfile.TemporaryDirectory(prefix="bray_taint_oracle_") as td:
        c_path = os.path.join(td, "t.c")
        cm_path = os.path.join(td, "tm.c")
        s_path = os.path.join(td, "s.c")
        with open(c_path, "w", encoding="utf-8") as f:
            f.write(C_SRC)
        with open(cm_path, "w", encoding="utf-8") as f:
            f.write(C_SRC.replace("int entry_fn", "int main"))
        with open(s_path, "w", encoding="utf-8") as f:
            f.write(STUB_SRC)

        if gcc:
            elf = os.path.join(td, "x86_64.elf")
            subprocess.run([gcc, "-O1", "-o", elf, cm_path], check=True)
            check_case(bray, elf, "x86_64", "safe_cmd", None, None)
            check_case(bray, elf, "x86_64", "unsafe_env", "TAINT001", "ret:getenv")
            check_case(bray, elf, "x86_64", "unsafe_fmt", "TAINT002", "param:rdi")
            check_case(bray, elf, "x86_64", "safe_fmt", None, None)

        if clang and lld:
            for arch, flags, param_src in [
                ("aarch64", ["--target=aarch64-linux-gnu", "-O1"], "param:x0"),
                ("riscv64", ["--target=riscv64-unknown-elf", "-march=rv64imc", "-mabi=lp64", "-O1"], "param:a0"),
            ]:
                o1 = os.path.join(td, f"{arch}.o")
                o2 = os.path.join(td, f"{arch}_s.o")
                ex = os.path.join(td, f"{arch}.elf")
                c_res = subprocess.run(
                    [clang, *flags, "-ffreestanding", "-fno-stack-protector", "-c", c_path, "-o", o1],
                    capture_output=True, text=True,
                )
                if c_res.returncode != 0:
                    print(f"SKIP [{arch}]: clang target unavailable")
                    continue
                subprocess.run(
                    [clang, *flags, "-ffreestanding", "-fno-stack-protector", "-c", s_path, "-o", o2],
                    check=True,
                )
                subprocess.run([lld, "-e", "entry_fn", "-o", ex, o1, o2], check=True)
                check_case(bray, ex, arch, "safe_cmd", None, None)
                check_case(bray, ex, arch, "unsafe_env", "TAINT001", "ret:getenv")
                check_case(bray, ex, arch, "unsafe_fmt", "TAINT002", param_src)
                check_case(bray, ex, arch, "safe_fmt", None, None)


if __name__ == "__main__":
    main()
