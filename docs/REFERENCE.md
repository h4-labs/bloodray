# bloodray Technical Reference

Detailed format coverage, architecture support, verification gates, and CLI/MCP reference for `bloodray v9.4.0` (pure Blood `0.0.30`).

## Formats

- **ELF32 / ELF64** (LE/BE): `PT_NOTE`/`SHT_NOTE` (build-id, ABI, Go BuildID, FDO, CORE), `.comment`, `.init_array`/`.preinit_array`/`.fini_array`, `.gnu_debuglink`, PLT/GOT symbol resolution (`<sym>@plt`, `<sym>@GOT`), stripped Go `pclntab` (Go 1.2–1.20+), stripped DWARF `.eh_frame` CIE/FDE boundary recovery (`341/341` matched `readelf` on `/usr/bin/ls`).
- **PE32 / PE32+**: Rich Header XOR key & tool entries, CodeView `RSDS` PDB & SymSrv ID, `imphash_sha256`, Authenticode `WIN_CERTIFICATE`, `.pdata` x64 & ARM64 stripped function recovery, Delay-Load Imports (`DD[13]`), Load Config (`DD[10]`, `/GS` `SecurityCookie`, CFG/RFG/LongJump `GuardFlags`, `GuardCFFunctionTable`), TLS callbacks (`DD[9]`), CLR/.NET `COR20` & `BSJB` streams (`DD[14]`), `RT_VERSION`/`RT_MANIFEST` (`DD[2]`), Export Directory summary & forwarders, IAT call targets.
- **Mach-O 64 & Fat/Universal**: `LC_CODE_SIGNATURE` SuperBlob & entitlements, `LC_FUNCTION_STARTS`, `LC_UUID`, `LC_LOAD_DYLINKER`, `LC_LOAD_WEAK_DYLIB`/`LC_REEXPORT_DYLIB`, `LC_BUILD_VERSION`, `LC_VERSION_MIN_*`, `__mod_init_func`/`__mod_term_func`.
- **WebAssembly v1**: sections, imports/exports, `name`/`producers` custom sections.

## Architectures & Analysis

- **Disassemblers:** `x86-64` (incl. VEX2/VEX3 AVX/AVX2/BMI1/BMI2), `AArch64` (ARMv8 `DecodeBitMasks`, signed loads, `udiv`/`sdiv`/`rev*`/`clz`, BTI/PAC, AdvSIMD/FP), `RISC-V RV64IM+C` (16-bit compressed), `WASM` bytecode.
- **CFG & Decompiler:** recursive/multi-root CFG, Cooper-Harvey-Kennedy dominators, natural loops, McCabe cyclomatic complexity, RIP-relative xrefs + string previews, Tarjan SCC call graph (incl. PE32+ IAT & ELF `@GOT` indirect calls), typed 6-arg Micro-IR, structured `while`/`do-while`/`if`/`if-else` decompiler, structural BinDiff.
- **Security & Taint:** `34` SARIF 2.1.0 rules (`BRAY001`–`BRAY034`), `27` MITRE ATT&CK capability rules (`CAPA001`–`CAPA027`), witness-carrying 4-hop Tarjan-SCC fixed-point taint engine (`TAINT001`–`TAINT006`: `CWE-78`/`134`/`120`/`427`/`190`/`94`, SysV + Win64 MS x64 ABI, SARIF `codeFlows`/`threadFlows`, SVG call-chain diagrams, `taint-diff` regression gating + `in-toto` Statement v1), sandboxed triple-ISA micro-emulator, XOR-masked signatures, YARA-subset scanner, Itanium C++ / Rust legacy (`_ZN`) & v0 (`_R`) demangling.

## Verification Gates

- `blood check` (`core/` and `wasm/` enforce `caps: []`, `deps: []`, `test_caps: []`)
- `blood lint` (`0` findings)
- `blood test` + `blood test --seeds 200` (`std.Tape` property tests)
- `tests/run_leak_controls.sh` (`service_wiring` negative controls)
- `scripts/oracle_x86_64.py` (vs GNU `objdump -d -M intel`, incl. AVX2/BMI2)
- `scripts/oracle_cross_arch.py` (`clang` AArch64 + RISC-V RV64GC)
- `scripts/oracle_emulate_cross.py` (`clang` + `ld.lld` triple-ISA emulation oracle)
- `scripts/oracle_taint_cross.py` (`gcc`/`clang` `-O0`/`-O1` triple-ISA taint differential oracle)
- `scripts/oracle_pe64.py` (`clang` + `lld-link` Windows PE32+ x86-64 oracle)
- `scripts/test_mcp_stdio.py` (`17`-tool stdio MCP `2026-07-28`)
- `scripts/test_wasm_node.mjs` (`0`-import `bloodray.wasm`, `23` exports, `CLI === WASM` parity)

## Full CLI Reference

```sh
bloodray inspect ./binary [--format json|text] [--demangle]
bloodray disasm ./binary [--section .text | --func main|0x4020] [--addr 0x1000] [--count 64] [--raw] [--arch x86_64|aarch64|riscv64]
bloodray cfg ./binary --count 512 [--func main|0x4020] [--raw --arch aarch64] --format json|dot|mermaid
bloodray xrefs ./binary --count 1024
bloodray callgraph ./binary --count 2048 --format json|mermaid [--demangle]
bloodray ir ./binary --count 64 [--func main|0x4020] --format text|json [--structured]
bloodray decompile ./binary [--func main|0x4020] --count 64 [--raw --arch x86_64] --format text|json
bloodray taint ./binary [--func main|0x4020] --count 512 [--raw --arch x86_64|aarch64|riscv64] --format json|text|sarif|junit|intoto
bloodray taint-diff ./old.elf ./new.elf [--count 512] --format json|text|md|svg|sarif|junit|intoto [--fail-on-regression]
bloodray strings ./binary --min-len 6
bloodray sigs ./binary
bloodray scan ./binary (--pattern "4d 5a ?? 00" | --rules rules.yara)
bloodray demangle "_RNvCs123_4core3foo"
bloodray audit ./binary --format sarif|text|junit|intoto
bloodray capa ./binary --format json|text
bloodray dossier ./binary [--baseline ./old.elf] --format html|json
bloodray emulate ./binary [--section .text | --func main|0x4020 | --raw] [--count 2048] --format json|text
bloodray diff ./old.elf ./new.elf --format json|text
bloodray mcp
```
