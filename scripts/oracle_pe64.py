#!/usr/bin/env python3
"""Real-compiler PE32+ Windows x86-64 differential oracle (clang + lld-link).

Compiles freestanding PE32+ .exe and import library with real .pdata exception
tables, UNWIND_INFO, .rdata string literals, KERNEL32.dll IAT imports, MS x64
ABI (rcx/rdx/r8/r9), and tail-call jmp [rip+iat] thunks, then verifies:
  - .pdata stripped function boundary recovery
  - IAT + tail-call resolution in callgraph
  - Win64 Micro-IR / structured decompiler parameter inference & call hints
  - Zero FPs on constant .rdata literals and safe wrappers
  - Exact 1-hop & 2-hop Win64 taint detection + OASIS SARIF 2.1.0 export
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

K32_SRC = r"""
__declspec(dllexport) unsigned int WinExec(const char *cmd, unsigned int show) { (void)cmd; (void)show; return 33; }
__declspec(dllexport) char *getenv(const char *name) { (void)name; return 0; }
__declspec(dllexport) unsigned int GetEnvironmentVariableA(const char *name, char *buf, unsigned int sz) { (void)name; (void)buf; (void)sz; return 0; }
__declspec(dllexport) int printf(const char *fmt, ...) { (void)fmt; return 0; }
__declspec(dllexport) void *ShellExecuteA(void *hwnd, const char *op, const char *file, const char *params, const char *dir, int show) {
    (void)hwnd; (void)op; (void)file; (void)params; (void)dir; (void)show; return 0;
}
int _DllMainCRTStartup(void *h, unsigned int r, void *res) { (void)h; (void)r; (void)res; return 1; }
"""

APP_SRC = r"""
__declspec(dllimport) unsigned int WinExec(const char *cmd, unsigned int show);
__declspec(dllimport) char *getenv(const char *name);
__declspec(dllimport) unsigned int GetEnvironmentVariableA(const char *name, char *buf, unsigned int sz);
__declspec(dllimport) int printf(const char *fmt, ...);
__declspec(dllimport) void *ShellExecuteA(void *hwnd, const char *op, const char *file, const char *params, const char *dir, int show);

__attribute__((noinline)) char *get_cmd(void) { return getenv("CMD"); }
__attribute__((noinline)) char *load_env(void) { return get_cmd(); }
__attribute__((noinline)) void run_cmd(const char *c) { WinExec(c, 1); }
__attribute__((noinline)) void dispatch_cmd(const char *c) { run_cmd(c); }

__attribute__((noinline)) void safe_cmd(void) { WinExec("echo ok", 1); }
__attribute__((noinline)) void unsafe_env(void) { WinExec(getenv("CMD"), 1); }
__attribute__((noinline)) void unsafe_2hop(void) { dispatch_cmd(load_env()); }
__attribute__((noinline)) void safe_2hop(void) { dispatch_cmd("echo ok"); }
__attribute__((noinline)) void unsafe_shell_exec(const char *f) { ShellExecuteA(0, "open", f, 0, 0, 1); }
__attribute__((noinline)) void safe_shell_exec(void) { ShellExecuteA(0, "open", "calc.exe", 0, 0, 1); }
__attribute__((noinline)) void unsafe_fmt(const char *s) { printf(s); }
__attribute__((noinline)) void safe_fmt(const char *s) { printf("hi %s", s); }
__attribute__((noinline)) void unsafe_outbuf(void) {
    char buf[64];
    GetEnvironmentVariableA("CMD", buf, 64);
    WinExec(buf, 1);
}

int entry(const char *arg) {
    safe_cmd();
    unsafe_env();
    unsafe_2hop();
    safe_2hop();
    unsafe_shell_exec(arg);
    safe_shell_exec();
    unsafe_fmt(arg);
    safe_fmt(arg);
    unsafe_outbuf();
    return 0;
}
"""



TLS_APP_SRC = r"""
#include <stdint.h>
typedef void (__stdcall *PIMAGE_TLS_CALLBACK)(void *dll, uint32_t reason, void *reserved);
typedef struct {
    uint64_t StartAddressOfRawData;
    uint64_t EndAddressOfRawData;
    uint64_t AddressOfIndex;
    uint64_t AddressOfCallBacks;
    uint32_t SizeOfZeroFill;
    uint32_t Characteristics;
} IMAGE_TLS_DIRECTORY64;
__declspec(dllimport) unsigned int WinExec(const char *cmd, unsigned int show);
__declspec(dllimport) char *getenv(const char *name);
__attribute__((noinline)) static void __stdcall my_tls_cb(void *dll, uint32_t reason, void *reserved) {
    (void)dll; (void)reserved;
    if (reason == 1u) {
        char *cmd = getenv("RUN_CMD");
        if (cmd) WinExec(cmd, 0u);
    }
}
static uint32_t tls_index = 0;
static uint8_t tls_data[8] = {0};
__attribute__((section(".CRT$XLB"), used)) static PIMAGE_TLS_CALLBACK p_tls_cb = my_tls_cb;
__attribute__((section(".CRT$XLZ"), used)) static PIMAGE_TLS_CALLBACK p_tls_end = 0;
__attribute__((used)) const IMAGE_TLS_DIRECTORY64 _tls_used = {
    (uint64_t)&tls_data[0], (uint64_t)&tls_data[8],
    (uint64_t)&tls_index, (uint64_t)&p_tls_cb, 0, 0
};
int _start(void) { return 0; }
"""



ARM64_APP_SRC = r"""
__attribute__((noinline)) int add_one(int x) { return x + 1; }
__attribute__((noinline)) int compute(int x) { return add_one(x) * 3; }
int _start(void) { return compute(10); }
"""


def find_tool(names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def run_json(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def main():
    bray = sys.argv[1] if len(sys.argv) > 1 else "./bloodray"
    clang = find_tool(["clang", "clang-21", "clang-20", "clang-19"])
    lld_link = find_tool(["lld-link", "lld-link-21", "lld-link-20"])
    if not clang or not lld_link:
        print("SKIP [pe64-oracle]: clang or lld-link not installed")
        return 0

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        (td / "k32.c").write_text(K32_SRC)
        (td / "app.c").write_text(APP_SRC)
        subprocess.run([
            clang, "--target=x86_64-pc-windows-msvc", "-O1", "-ffreestanding",
            "-fno-stack-protector", "-mno-stack-arg-probe",
            "-c", str(td / "k32.c"), "-o", str(td / "k32.obj"),
        ], check=True)
        subprocess.run([
            lld_link, "/dll", "/entry:_DllMainCRTStartup",
            f"/implib:{td / 'KERNEL32.lib'}", f"/out:{td / 'KERNEL32.dll'}",
            str(td / "k32.obj"),
        ], check=True)
        subprocess.run([
            clang, "--target=x86_64-pc-windows-msvc", "-O1", "-funwind-tables",
            "-ffreestanding", "-fno-stack-protector", "-mno-stack-arg-probe",
            "-c", str(td / "app.c"), "-o", str(td / "app.obj"),
        ], check=True)
        exe = td / "app.exe"
        subprocess.run([
            lld_link, "/entry:entry", "/subsystem:console",
            f"/out:{exe}", str(td / "app.obj"), str(td / "KERNEL32.lib"),
        ], check=True)

        info = run_json([bray, "inspect", str(exe), "--format", "json"])
        assert info["format"] == "pe32+" and info["arch"] == "x86_64", info
        pdata = [s for s in info["symbols"] if s.get("bind") == "PDATA"]
        assert len(pdata) == 8, f"expected 8 .pdata functions, got {len(pdata)}: {pdata}"
        print(f"PASS [pe64-oracle .pdata]: recovered {len(pdata)} PE32+ x64 function boundaries")

        cg = run_json([bray, "callgraph", str(exe), "--count", "512", "--format", "json"])
        names = {n["id"]: n["name"] for n in cg["nodes"]}
        edges = {(names[e["caller"]], names[e["callee"]]) for e in cg["edges"]}
        for api in ["KERNEL32.dll!WinExec", "KERNEL32.dll!getenv", "KERNEL32.dll!ShellExecuteA", "KERNEL32.dll!printf", "KERNEL32.dll!GetEnvironmentVariableA"]:
            assert any(dst == api for (_, dst) in edges), f"missing IAT/tail-call edge to {api} in {sorted(edges)}"
        print(f"PASS [pe64-oracle callgraph]: {len(cg['nodes'])} nodes, {len(cg['edges'])} edges (all 5 IAT APIs linked)")

        # Identify each .pdata function semantically by checking its taint/decompile output.
        saw = {"unsafe_env": False, "unsafe_2hop": False, "unsafe_shell": False, "unsafe_fmt": False, "unsafe_outbuf": False}
        safe_fns = []
        sarif_2hop = None
        for sym in pdata:
            va = sym["vaddr"]
            if va == info["entry"]:
                continue
            dec = subprocess.run([bray, "decompile", str(exe), "--func", va, "--count", "128", "--format", "text"], capture_output=True, text=True, check=True).stdout
            assert "fn " in dec and "rdi" not in dec.split("\n", 2)[1], f"unexpected SysV param in Win64 decompile: {dec}"
            t = run_json([bray, "taint", str(exe), "--func", va, "--count", "128", "--format", "json"])
            fs = t["findings"]
            if "ShellExecuteA" in dec and "rcx" in dec and "open" in dec:
                assert len(fs) == 1 and fs[0]["sink"] == "ShellExecuteA" and fs[0]["arg_index"] == 2 and fs[0]["source"] == "param:rcx", (va, fs, dec)
                saw["unsafe_shell"] = True
            elif "ShellExecuteA" in dec and "calc.exe" in dec:
                assert len(fs) == 0, f"FP on safe_shell_exec: {fs}"
                safe_fns.append("safe_shell_exec")
            elif "GetEnvironmentVariableA" in dec:
                assert len(fs) == 1 and fs[0]["rule_id"] == "TAINT001" and fs[0]["source"] == "out:GetEnvironmentVariableA", (va, fs)
                saw["unsafe_outbuf"] = True
            elif "hi %s" in dec:
                assert len(fs) == 0, f"FP on safe_fmt: {fs}"
                safe_fns.append("safe_fmt")
            elif "KERNEL32.dll!printf" in dec:
                assert len(fs) == 1 and fs[0]["rule_id"] == "TAINT002" and fs[0]["source"] == "param:rcx", (va, fs)
                saw["unsafe_fmt"] = True
            elif "KERNEL32.dll!getenv" in dec and "KERNEL32.dll!WinExec" in dec:
                assert len(fs) == 1 and fs[0]["rule_id"] == "TAINT001" and fs[0]["source"] == "ret:getenv", (va, fs, dec)
                saw["unsafe_env"] = True
            elif "sub_0x" in dec:
                assert len(fs) == 1 and fs[0]["rule_id"] == "TAINT001" and "->" in fs[0]["sink"] and "->" in fs[0]["source"], (va, fs, t["summaries"], dec)
                saw["unsafe_2hop"] = True
                sarif_2hop = run_json([bray, "taint", str(exe), "--func", va, "--count", "128", "--format", "sarif"])

        for k, v in saw.items():
            assert v, f"missing expected PE32+ case {k}: {saw}"
        assert len(safe_fns) == 2, f"expected 2 safe .pdata funcs verified, got {safe_fns}"
        assert sarif_2hop and sarif_2hop["version"] == "2.1.0" and len(sarif_2hop["runs"][0]["results"]) == 1, sarif_2hop
        print(f"PASS [pe64-oracle taint]: 5/5 unsafe (incl. 2-hop stripped PE32+ leaf wrappers) + 2/2 safe 0-FP + SARIF 2.1.0")

        # Verify real PE32+ TLS Directory callback recovery + pre-entry audit/capa + taint
        (td / "tls_app.c").write_text(TLS_APP_SRC)
        subprocess.run([
            clang, "--target=x86_64-pc-windows-msvc", "-O1", "-funwind-tables",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
            "-c", str(td / "tls_app.c"), "-o", str(td / "tls_app.obj"),
        ], check=True)
        tls_exe = td / "tls_app.exe"
        subprocess.run([
            lld_link, "/entry:_start", "/subsystem:console", "/nodefaultlib",
            f"/out:{tls_exe}", str(td / "tls_app.obj"), str(td / "KERNEL32.lib"),
        ], check=True)
        tinfo = run_json([bray, "inspect", str(tls_exe), "--format", "json"])
        tls_syms = [s for s in tinfo["symbols"] if s.get("bind") == "TLS"]
        assert len(tls_syms) == 1 and tls_syms[0]["name"] == "tls_callback_0" and tls_syms[0]["size"] > 0, f"TLS sym missing or unsized: {tls_syms}"
        assert any("PE defines TLS directory (1 executable callback(s)" in w for w in tinfo["warnings"]), tinfo["warnings"]
        taudit = run_json([bray, "audit", str(tls_exe), "--format", "json"])
        assert any(r["ruleId"] == "BRAY019" for r in taudit["runs"][0]["results"]), taudit
        tcapa = run_json([bray, "capa", str(tls_exe), "--format", "json"])
        assert any(c["id"] == "CAPA020" for c in tcapa["capabilities"]), tcapa
        ttaint = run_json([bray, "taint", str(tls_exe), "--func", tls_syms[0]["vaddr"], "--count", "128", "--format", "json"])
        assert len(ttaint["findings"]) == 1 and ttaint["findings"][0]["rule_id"] == "TAINT001" and ttaint["findings"][0]["sink"] == "WinExec", ttaint
        print(f"PASS [pe64-oracle tls]: tls_callback_0 ({tls_syms[0]['vaddr']}, sz={tls_syms[0]['size']}), BRAY019, CAPA020, and pre-entry TAINT001 verified")

        # Verify real PE32+ ARM64 (0xAA64) 8-byte .pdata function boundary recovery
        (td / "arm.c").write_text(ARM64_APP_SRC)
        subprocess.run([
            clang, "--target=aarch64-pc-windows-msvc", "-O1", "-funwind-tables",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-c", str(td / "arm.c"), "-o", str(td / "arm.obj"),
        ], check=True)
        arm_exe = td / "arm.exe"
        subprocess.run([
            lld_link, "/entry:_start", "/subsystem:console", "/nodefaultlib",
            f"/out:{arm_exe}", str(td / "arm.obj"),
        ], check=True)
        ainfo = run_json([bray, "inspect", str(arm_exe), "--format", "json"])
        assert ainfo["format"] == "pe32+" and ainfo["arch"] == "aarch64", ainfo
        apdata = [s for s in ainfo["symbols"] if s.get("bind") == "PDATA"]
        assert len(apdata) >= 1 and apdata[0]["size"] > 0, f"ARM64 .pdata missing: {apdata}"
        assert any("PE32+ ARM64 .pdata" in w for w in ainfo["warnings"]), ainfo["warnings"]
        print(f"PASS [pe64-oracle arm64-pdata]: recovered {len(apdata)} ARM64 PE32+ function(s) (first={apdata[0]['vaddr']}, sz={apdata[0]['size']})")
        # Verify real PE32+ CodeView RSDS SymSrv key (GUID+Age) in info.build_id
        import struct
        dbg_exe = td / "dbg.exe"
        dbg_pdb = td / "dbg.pdb"
        (td / "dbg.c").write_text("void _start(void) {}\n")
        subprocess.run([
            clang, "--target=x86_64-pc-windows-msvc", "-g", "-gcodeview", "-O1",
            "-ffreestanding", "-fno-builtin", "-c", str(td / "dbg.c"), "-o", str(td / "dbg.obj"),
        ], check=True)
        subprocess.run([
            lld_link, "/entry:_start", "/subsystem:console", "/nodefaultlib",
            "/debug", "/Brepro", f"/pdb:{dbg_pdb}", f"/out:{dbg_exe}", str(td / "dbg.obj"),
        ], check=True)
        raw_dbg = dbg_exe.read_bytes()
        ridx = raw_dbg.find(b"RSDS")
        assert ridx >= 0, "RSDS record missing from dbg.exe"
        d1, d2, d3 = struct.unpack_from("<IHH", raw_dbg, ridx + 4)
        d4 = raw_dbg[ridx + 12:ridx + 20]
        age, = struct.unpack_from("<I", raw_dbg, ridx + 20)
        expected_id = f"{d1:08X}{d2:04X}{d3:04X}{d4.hex().upper()}{age:X}"
        dinfo = run_json([bray, "inspect", str(dbg_exe), "--format", "json"])
        assert dinfo["build_id"] == expected_id, f"RSDS mismatch: {dinfo['build_id']} != {expected_id}"
        assert dinfo["pdb_path"].endswith("dbg.pdb"), dinfo["pdb_path"]
        assert any("REPRO deterministic build" in n for n in dinfo["mitigations"]["notes"]), dinfo["mitigations"]["notes"]
        print(f"PASS [pe64-oracle rsds+repro]: build_id={dinfo['build_id']} pdb={dinfo['pdb_path']} REPRO verified")

        # Verify real ELF64 .comment compiler banner, SHT_GNU_VERNEED, & BRAY022 pre-entry constructor rule
        elf_c = td / "ctor.c"
        elf_bin = td / "ctor.elf"
        elf_c.write_text("__attribute__((constructor)) void c1(void) {}\nint main(void) { return 0; }\n")
        subprocess.run([clang, "-O1", str(elf_c), "-o", str(elf_bin)], check=True)
        einfo = run_json([bray, "inspect", str(elf_bin), "--format", "json"])
        assert any("Compiler:" in n and "clang" in n for n in einfo["mitigations"]["notes"]), einfo["mitigations"]["notes"]
        assert any("ELF verneed:" in n and "libc.so.6" in n for n in einfo["mitigations"]["notes"]), einfo["mitigations"]["notes"]
        eaudit = run_json([bray, "audit", str(elf_bin), "--format", "json"])
        assert any(r["ruleId"] == "BRAY022" for r in eaudit["runs"][0]["results"]), eaudit
        print("PASS [elf64-oracle comment+verneed+bray022]: Compiler note, ELF verneed, and BRAY022 verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
