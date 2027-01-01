#!/usr/bin/env python3
"""Triple-ISA real-compiler taint differential oracle (x86-64, AArch64, RV64IM+C).

Compiles safe/unsafe C functions (system/getenv/printf/fgets/read, branch joins,
1-hop parametric wrappers, and 2-hop transitive wrapper chains) with gcc (x86-64)
and clang+ld.lld (AArch64, RISC-V RV64IM+C) across -O0/-O1 and verifies
bloodray's zero-authority taint engine achieves 120/120 exact detection with
zero false positives (plus SARIF 2.1.0 export verification).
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
char *fgets(char *s, int size, void *stream);
int read(int fd, void *buf, size_t count);
int safe_cmd(void) { return system("echo ok"); }
int unsafe_env(void) { char *p = getenv("BRAY_TEST"); return system(p); }
int unsafe_fmt(char *user) { return printf(user); }
int safe_fmt(char *user) { return printf("hi %s\n", user); }
int unsafe_fgets(void *fp) { char buf[64]; fgets(buf, 64, fp); return system(buf); }
int unsafe_read(int fd) { char buf[64]; read(fd, buf, 64); return system(buf); }
int branch_taint(int c) {
    const char *p;
    if (c) { p = getenv("BRAY_TEST"); goto run; }
    p = "echo ok";
run:
    return system(p);
}
int branch_safe(int c) {
    const char *p = c ? "echo a" : "echo b";
    return system(p);
}
__attribute__((noinline)) char *get_cmd(void) { return getenv("BRAY_TEST"); }
__attribute__((noinline)) int run_cmd(const char *cmd) { return system(cmd); }
int interproc_ret(void) { char *p = get_cmd(); return system(p); }
int interproc_sink(void) { char *p = getenv("BRAY_TEST"); return run_cmd(p); }
int interproc_sink_safe(void) { return run_cmd("echo ok"); }
int interproc_chain(void) { return run_cmd(get_cmd()); }
__attribute__((noinline)) int read_input(int fd, char *buf, int n) { return read(fd, buf, (size_t)n); }
__attribute__((noinline)) const char *pick_cmd(const char *s) { return s ? s : "echo ok"; }
int interproc_out(int fd) { char buf[64]; read_input(fd, buf, 64); return system(buf); }
int interproc_pass(void) { char *p = getenv("BRAY_TEST"); return system(pick_cmd(p)); }
int interproc_pass_safe(void) { return system(pick_cmd("echo ok")); }
int interproc_full(int fd) { char buf[64]; read_input(fd, buf, 64); return run_cmd(pick_cmd(buf)); }
__attribute__((noinline)) char *load_env(void) { return get_cmd(); }
__attribute__((noinline)) int dispatch_cmd(const char *s) { return run_cmd(s); }
__attribute__((noinline)) char *fetch_env3(void) { return load_env(); }
__attribute__((noinline)) int route_cmd3(const char *s) { return dispatch_cmd(s); }
__attribute__((noinline)) int read_wrap(int fd, char *buf, int n) { return read_input(fd, buf, n); }
__attribute__((noinline)) const char *pick_wrap(const char *s) { return pick_cmd(s); }
int interproc_2hop_ret(void) { char *p = load_env(); return system(p); }
int interproc_2hop_sink(void) { char *p = getenv("BRAY_TEST"); return dispatch_cmd(p); }
int interproc_2hop_out(int fd) { char buf[64]; read_wrap(fd, buf, 64); return system(buf); }
int interproc_2hop_pass(void) { char *p = getenv("BRAY_TEST"); return system(pick_wrap(p)); }
int interproc_3hop_ret(void) { char *p = fetch_env3(); return system(p); }
int interproc_3hop_sink(void) { char *p = getenv("BRAY_TEST"); return route_cmd3(p); }
int entry_fn(void) {
    return safe_cmd() + unsafe_env() + unsafe_fmt("x") + safe_fmt("y")
        + unsafe_fgets(0) + unsafe_read(0) + branch_taint(1) + branch_safe(1)
        + interproc_ret() + interproc_sink() + interproc_sink_safe() + interproc_chain()
        + interproc_out(0) + interproc_pass() + interproc_pass_safe() + interproc_full(0)
        + interproc_2hop_ret() + interproc_2hop_sink() + interproc_2hop_out(0) + interproc_2hop_pass()
        + interproc_3hop_ret() + interproc_3hop_sink();
}
"""

STUB_SRC = r"""
#include <stddef.h>
int printf(const char *fmt, ...) { (void)fmt; return 0; }
int system(const char *cmd) { (void)cmd; return 0; }
char *getenv(const char *name) { (void)name; return 0; }
char *fgets(char *s, int size, void *stream) { (void)size; (void)stream; return s; }
int read(int fd, void *buf, size_t count) { (void)fd; (void)buf; (void)count; return 0; }
"""


def find_tool(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def check_case(bray, binary, arch, opt, fn, exp_rule, exp_source, exp_prov="taint"):
    r = subprocess.run(
        [bray, "taint", binary, "--func", fn, "--format", "json"],
        capture_output=True, text=True, check=True,
    )
    d = json.loads(r.stdout)
    findings = d.get("findings", [])
    if exp_rule is None:
        if len(findings) != 0:
            raise AssertionError(f"[{arch} {opt} {fn}] expected 0 findings, got {findings}")
        print(f"PASS [taint-oracle {arch} {opt} {fn}]: 0 findings (no FP)")
    else:
        if len(findings) != 1:
            raise AssertionError(f"[{arch} {opt} {fn}] expected 1 finding ({exp_rule}), got {findings}")
        f = findings[0]
        if f.get("rule_id") != exp_rule or f.get("source") != exp_source or f.get("provenance") != exp_prov:
            raise AssertionError(f"[{arch} {opt} {fn}] expected ({exp_rule}, {exp_prov}, {exp_source}), got {f}")
        print(f"PASS [taint-oracle {arch} {opt} {fn}]: {f['rule_id']} {f['sink']} {f['provenance']}:{f['source']}")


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
            for opt in ["-O0", "-O1"]:
                elf = os.path.join(td, f"x86_64_{opt}.elf")
                subprocess.run([gcc, opt, "-o", elf, cm_path], check=True)
                check_case(bray, elf, "x86_64", opt, "safe_cmd", None, None)
                check_case(bray, elf, "x86_64", opt, "unsafe_env", "TAINT001", "ret:getenv")
                check_case(bray, elf, "x86_64", opt, "unsafe_fmt", "TAINT002", "param:rdi")
                check_case(bray, elf, "x86_64", opt, "safe_fmt", None, None)
                check_case(bray, elf, "x86_64", opt, "unsafe_fgets", "TAINT001", "out:fgets")
                check_case(bray, elf, "x86_64", opt, "unsafe_read", "TAINT001", "out:read")
                check_case(bray, elf, "x86_64", opt, "branch_taint", "TAINT001", "ret:getenv")
                check_case(bray, elf, "x86_64", opt, "branch_safe", None, None)
                check_case(bray, elf, "x86_64", opt, "interproc_ret", "TAINT001", "ret:get_cmd->ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_sink", "TAINT001", "ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_sink_safe", None, None)
                check_case(bray, elf, "x86_64", opt, "interproc_chain", "TAINT001", "ret:get_cmd->ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_out", "TAINT001", "out:read_input->out:read")
                check_case(bray, elf, "x86_64", opt, "interproc_pass", "TAINT001", "ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_pass_safe", None, None)
                check_case(bray, elf, "x86_64", opt, "interproc_full", "TAINT001", "out:read_input->out:read")
                check_case(bray, elf, "x86_64", opt, "interproc_2hop_ret", "TAINT001", "ret:load_env->ret:get_cmd->ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_2hop_sink", "TAINT001", "ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_2hop_out", "TAINT001", "out:read_wrap->out:read_input->out:read")
                check_case(bray, elf, "x86_64", opt, "interproc_2hop_pass", "TAINT001", "ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_3hop_ret", "TAINT001", "ret:fetch_env3->ret:load_env->ret:get_cmd->ret:getenv")
                check_case(bray, elf, "x86_64", opt, "interproc_3hop_sink", "TAINT001", "ret:getenv")
                if opt == "-O1":
                    sr = subprocess.run(
                        [bray, "taint", elf, "--func", "interproc_3hop_sink", "--format", "sarif"],
                        capture_output=True, text=True, check=True,
                    )
                    sd = json.loads(sr.stdout)
                    assert sd.get("version") == "2.1.0", f"bad SARIF version: {sd}"
                    run = sd["runs"][0]
                    assert len(run["tool"]["driver"]["rules"]) == 6, "expected 6 TAINT rules"
                    assert run["properties"]["bloodray:max_hops"] == 4, run["properties"]
                    assert run["properties"]["bloodray:fp_converged"] is True, run["properties"]
                    res0 = run["results"][0]
                    assert len(run["results"]) == 1 and res0["ruleId"] == "TAINT001"
                    assert res0["properties"]["bloodray:sink"] == "route_cmd3->dispatch_cmd->run_cmd->system", res0
                    tlocs = res0["codeFlows"][0]["threadFlows"][0]["locations"]
                    assert len(tlocs) >= 4, f"expected >=4 SARIF codeFlow locations, got {tlocs}"
                    assert tlocs[0]["importance"] == "essential" and tlocs[0]["location"]["properties"]["bloodray:role"] == "source", tlocs[0]
                    assert tlocs[-1]["importance"] == "essential" and tlocs[-1]["location"]["properties"]["bloodray:role"] == "sink", tlocs[-1]
                    print(f"PASS [taint-sarif x86_64 -O1 interproc_3hop_sink]: SARIF 2.1.0 codeFlows ({len(tlocs)} steps) route_cmd3->dispatch_cmd->run_cmd->system")

        if clang and lld:
            for opt in ["-O0", "-O1"]:
                for arch, flags, param_src in [
                    ("aarch64", ["--target=aarch64-linux-gnu", opt], "param:x0"),
                    ("riscv64", ["--target=riscv64-unknown-elf", "-march=rv64imc", "-mabi=lp64", opt], "param:a0"),
                ]:
                    o1 = os.path.join(td, f"{arch}_{opt}.o")
                    o2 = os.path.join(td, f"{arch}_{opt}_s.o")
                    ex = os.path.join(td, f"{arch}_{opt}.elf")
                    c_res = subprocess.run(
                        [clang, *flags, "-ffreestanding", "-fno-stack-protector", "-c", c_path, "-o", o1],
                        capture_output=True, text=True,
                    )
                    if c_res.returncode != 0:
                        print(f"SKIP [{arch} {opt}]: clang target unavailable")
                        continue
                    subprocess.run(
                        [clang, *flags, "-ffreestanding", "-fno-stack-protector", "-c", s_path, "-o", o2],
                        check=True,
                    )
                    subprocess.run([lld, "-e", "entry_fn", "-o", ex, o1, o2], check=True)
                    check_case(bray, ex, arch, opt, "safe_cmd", None, None)
                    check_case(bray, ex, arch, opt, "unsafe_env", "TAINT001", "ret:getenv")
                    check_case(bray, ex, arch, opt, "unsafe_fmt", "TAINT002", param_src)
                    check_case(bray, ex, arch, opt, "safe_fmt", None, None)
                    check_case(bray, ex, arch, opt, "unsafe_fgets", "TAINT001", "out:fgets")
                    check_case(bray, ex, arch, opt, "unsafe_read", "TAINT001", "out:read")
                    check_case(bray, ex, arch, opt, "branch_taint", "TAINT001", "ret:getenv")
                    check_case(bray, ex, arch, opt, "branch_safe", None, None)
                    check_case(bray, ex, arch, opt, "interproc_ret", "TAINT001", "ret:get_cmd->ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_sink", "TAINT001", "ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_sink_safe", None, None)
                    check_case(bray, ex, arch, opt, "interproc_chain", "TAINT001", "ret:get_cmd->ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_out", "TAINT001", "out:read_input->out:read")
                    check_case(bray, ex, arch, opt, "interproc_pass", "TAINT001", "ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_pass_safe", None, None)
                    check_case(bray, ex, arch, opt, "interproc_full", "TAINT001", "out:read_input->out:read")
                    check_case(bray, ex, arch, opt, "interproc_2hop_ret", "TAINT001", "ret:load_env->ret:get_cmd->ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_2hop_sink", "TAINT001", "ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_2hop_out", "TAINT001", "out:read_wrap->out:read_input->out:read")
                    check_case(bray, ex, arch, opt, "interproc_2hop_pass", "TAINT001", "ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_3hop_ret", "TAINT001", "ret:fetch_env3->ret:load_env->ret:get_cmd->ret:getenv")
                    check_case(bray, ex, arch, opt, "interproc_3hop_sink", "TAINT001", "ret:getenv")


if __name__ == "__main__":
    main()
