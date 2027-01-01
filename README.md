# bloodray

Zero-authority (`caps: []`, `deps: []`) offline reverse-engineering workbench and binary security platform written in pure Blood `0.0.30`.

- **Live Browser Studio (0 bytes uploaded, 0 WASM imports):** https://h4-labs.github.io/bloodray/
- **Releases:** https://github.com/h4-labs/bloodray/releases

```mermaid
flowchart LR
    B["ELF / PE / Mach-O / WASM"] --> C["bloodray_core (caps: [], deps: [])"]
    C --> P["Parsers + entropy + strings + sigs + YARA"]
    C --> D["x86-64 (+AVX2/BMI2) / AArch64 / RV64IM+C / WASM"]
    C --> A["CFG / dominators / loops / xrefs / SCC / Micro-IR / BinDiff / SARIF 2.1.0"]
    A --> CLI["CLI + 17-tool MCP 2026-07-28 ([.Fs, .Stdio, .Env])"]
    A --> W["bloodray.wasm (caps: [], 23 exports, 0 imports)"]
    W --> Web["Offline Interactive Browser Studio"]
```

## Capabilities Matrix

| Layer | Supported |
|---|---|
| **Formats** | ELF32/ELF64 (LE/BE, `PT_NOTE`/`SHT_NOTE` build-id/ABI/Go BuildID/FDO/CORE, `.comment`, `.init_array`/`.preinit_array`/`.fini_array`, `.gnu_debuglink`), PE32/PE32+ (Rich Header XOR key & decoded tool entries, CodeView `RSDS` PDB & SymSrv ID, `imphash_sha256`, Authenticode `WIN_CERTIFICATE`, **`.pdata` x64 & ARM64 stripped function recovery**, **Delay-Load Import Directory `DataDirectory[13]` (RVA & VA descriptors)**, **Load Config `DataDirectory[10]` (`/GS` `SecurityCookie`, CFG/RFG/LongJump `GuardFlags`, & `GuardCFFunctionTable` targets)**, **TLS Directory `DataDirectory[9]` pre-entry callbacks**, **`CLR/.NET` `COR20` header & `BSJB` metadata streams + mixed-mode detection `DataDirectory[14]`**, **`RT_VERSION` / `VS_VERSION_INFO` & `RT_MANIFEST` UAC elevation `DataDirectory[2]`**, Export Directory summary (named/ordinal-only/forwarded + timestamp) & forwarders, IAT call targets, Subsystem & TimeDateStamp), Mach-O 64 & Fat/Universal (`LC_CODE_SIGNATURE` SuperBlob & entitlements, `LC_FUNCTION_STARTS`, `LC_UUID`, `LC_LOAD_DYLINKER`, `LC_LOAD_WEAK_DYLIB`/`LC_REEXPORT_DYLIB`, `LC_BUILD_VERSION`, `LC_VERSION_MIN_*`, `__mod_init_func`/`__mod_term_func`), WebAssembly v1 (`name`/`producers` custom sections) |
| **Architectures** | `x86-64` (incl. VEX2/VEX3 AVX/AVX2/BMI1/BMI2), `AArch64` (ARMv8 `DecodeBitMasks`, signed loads `ldrsb`/`ldrsh`/`ldrsw`/`ldpsw`, `udiv`/`sdiv`/`rev*`/`clz`, BTI/PAC, AdvSIMD/FP), `RISC-V RV64IM+C` (16-bit compressed), `WASM` bytecode |
| **Analysis** | Recursive/multi-root CFG, Cooper-Harvey-Kennedy dominators, natural loops, McCabe CC, RIP-rel xrefs + string previews, ELF PLT/GOT symbol resolution (`<sym>@plt` / `<sym>@GOT`), Tarjan SCC call graph (**incl. resolved PE32+ IAT & ELF `-fno-plt` `@GOT` indirect call edges**), typed Micro-IR + **structured `while`/`do-while`/`if`/`if-else` decompiler** (incl. nested `if` inside `while` bodies, ABI alias annotations, self-copy suppression), structural BinDiff (imports/sections/mitigations/3-gram Jaccard), stripped Go `pclntab` symbol recovery (Go 1.2–1.20+), stripped DWARF `.eh_frame` CIE/FDE function boundary recovery (`341/341` matched `readelf` on `/usr/bin/ls`) |
| **Security** | 34-rule OASIS SARIF 2.1.0 auditor (`BRAY001`–`BRAY034`, incl. UAC elevation, pre-entry constructors, CLR/.NET mixed-mode native code, weak/re-exported/upward/lazy Mach-O dylibs, legacy `DT_RPATH`/`LC_LINKER_OPTION`, suspicious PE entry points, and non-standard ELF `PT_INTERP`), 24-rule MITRE ATT&CK behavioral capability inference (`capa`: `CAPA001`–`CAPA024`), **witness-carrying 3-hop Tarjan-SCC fixed-point inter-procedural taint engine** (`TAINT001`–`TAINT006`: `CWE-78`/`134`/`120`/`427`/`190`/`94` over 6-arg Micro-IR, SysV AMD64 + **Windows PE32+ MS x64 ABI** `rcx`/`rdx`/`r8`/`r9` across IR lifter, structured decompiler parameter inference, and taint engine + AArch64 + RV64IM+C, conservative forward basic-block worklist lattice with `csel`/`cmov` `select` lifting, bounded 3-hop BFS callee discovery + iterative Tarjan SCC reverse-topological fixed-point with mutual-recursion cycle termination, chronological `TaintStep` witness chains (`source -> call/propagate/out_param -> sink` with exact addresses), **OASIS SARIF 2.1.0 `codeFlows`/`threadFlows`/`threadFlowLocations` export**, **zero-script SVG call-chain diagrams** in both HTML dossier and Browser Studio, RV64 `lui`/`auipc`+`addi` RO lifting, AArch64/RV64 stack load/store lifting, out-param buffer & stack-spill taint propagation, zero FPs on constant `.rodata` literals), **zero-authority triple-ISA sandboxed micro-emulator** (`x86-64` SSE2/`div`/`idiv`/`imul`/`adc`/`sbb`/`set*`/`cmov`/`bswap` + `AArch64` `csel`/`madd`/`ubfm`/`sbfm`/`udiv`/`sdiv`/signed loads + `RISC-V RV64IM+C` `mulh*` stack-string & XOR/ADD/ROL deobfuscation), XOR-masked crypto/packer/compiler signatures (no self-match FPs), ASCII + UTF-16LE classified strings, multi-rule YARA-subset engine (hex wildcards, `wide`/`nocase`, boolean conditions), Itanium C++ / Rust legacy (`_ZN`) & v0 (`_R`) demangling |
| **Delivery** | Native CLI (incl. **`taint-diff <old> <new> [--format json|text|md|svg] [--fail-on-regression]`**), 17-tool MCP `2026-07-28` stdio server (incl. `bray_taint_diff`), composite GitHub Action (`action.yml`), reproducible dual-build 23-export 0-import `bloodray.wasm` (`CLI === WASM` byte-for-byte incl. `bray_taint_sarif` + `bray_taint_diff`), offline GitHub Pages Studio with 1-click 2-hop `Taint Demo` (`4` live callee summaries) + real `clang`+`lld-link` `PE64 Win64` demo (`2,560` B, `.pdata` + IAT tail-calls + Win64 taint) + `Download Taint SARIF`, single/diff HTML dossier export (incl. `+NEW`/`-FIXED` taint deltas) & live triple-ISA x86-64/ARM64/RV64 XOR deobfuscator |

## Measured Local Performance (Linux x86-64, 1.76 MB self-ELF / 1.41 MB WASM)

Measured via `python3 scripts/bench.py ./bloodray ./web/bloodray.wasm` (median of 5 runs):

| Operation | Median Latency |
|---|---|
| `inspect` (1.76 MB ELF64) | 8.25 ms |
| `inspect` (1.41 MB `bloodray.wasm`) | 3.97 ms |
| `strings` (ASCII + UTF-16LE) | 2.68 ms |
| `disasm` (1,024 x86-64 insns) | 10.14 ms |
| `cfg` (1,024 insns, dominators + loops) | 11.26 ms |
| `xrefs` (1,024 insns + string previews) | 9.93 ms |
| `callgraph` (1,024 insns + Tarjan SCC) | 8.84 ms |
| `ir` (512 insns -> pseudocode) | 10.29 ms |
| `sigs` (27 XOR-masked signatures) | 13.46 ms |
| `audit` (24-rule SARIF 2.1.0) | 18.47 ms |
| `diff` (1.76 MB ELF64 vs 1.41 MB WASM) | 20.29 ms |

## Verification Gates

Every pull request runs:
- `blood check` (`caps: []` / `deps: []` / `test_caps: []` enforced by compiler)
- `blood lint` (`ok: 0 lint findings` — 0 errors, 0 warnings, 0 advice)
- `blood test` + `blood test --seeds 200` (157 unit/property tests; 43 `std.Tape` properties = 8,600 adversarial cases)
- `tests/run_leak_controls.sh` (10 negative controls rejected with `service_wiring`)
- `scripts/oracle_x86_64.py` (differential check vs GNU `objdump -d -M intel` on both default and `-mavx2 -mfma -mbmi -mbmi2` GCC builds)
- `scripts/oracle_cross_arch.py` (`clang-21` AArch64 + RISC-V RV64GC decode coverage + GNU cross-`objdump` boundary check in CI)
- `scripts/oracle_emulate_cross.py` (`clang` + `ld.lld` triple-ISA emulation oracle running real x86-64, AArch64, and RV64IM+C ELF64 `entry_xor` + `entry_mix` kernels inside the `caps: []` sandbox)
- `scripts/oracle_taint_cross.py` (132-case `gcc`/`clang`+`ld.lld` `-O0`/`-O1` triple-ISA taint differential oracle across x86-64, AArch64, and RV64IM+C incl. `out:fgets`/`out:read`, CFG branch lattice joins, 1-hop, 2-hop, & 3-hop transitive parametric wrapper chains, chronological `witness` step validation, and OASIS SARIF 2.1.0 `codeFlows`/`threadFlows` output validation)
- `scripts/oracle_pe64.py` (real `clang` + `lld-link` Windows PE32+ x86-64 differential oracle verifying `.pdata` stripped function recovery, IAT + `jmp [rip+iat]` tail-call callgraph edges, MS x64 ABI IR/decompiler, 2-hop stripped leaf-thunk taint, `0` FPs on safe cases, and SARIF 2.1.0 export)
- `scripts/test_mcp_stdio.py` (MCP `2026-07-28` 16-tool stdio check incl. `bray_taint`, `bray_emulate`, and `bray_dossier` diff mode)
- Reproducible dual-build `bloodray.wasm` SHA-256 + `scripts/test_wasm_node.mjs` (`0` host imports, all 22 exports incl. `bray_taint` + `bray_taint_sarif`, live x86-64/AArch64/RV64 XOR emulation & single/diff XSS-safe dossiers, `CLI === WASM` parity)
- `hashgraph-online/blood-scanner` (`v0.19.0` pinned SHA)

## Install

```sh
# Homebrew (Linux x86_64 & arm64 prebuilt release binaries)
brew install h4-labs/tap/bloodray

# Or verify SLSA provenance on downloaded release binary
gh attestation verify bloodray --owner h4-labs
```

## CLI & MCP Usage

```sh
./bloodray inspect ./binary [--format json|text] [--demangle]
./bloodray disasm ./binary [--section .text | --func main|0x4020] [--addr 0x1000] [--count 64] [--raw] [--arch x86_64|aarch64|riscv64]
./bloodray cfg ./binary --count 512 [--func main|0x4020] [--raw --arch aarch64] --format json|dot|mermaid
./bloodray xrefs ./binary --count 1024
./bloodray callgraph ./binary --count 2048 --format json|mermaid [--demangle]
./bloodray ir ./binary --count 64 [--func main|0x4020] --format text|json [--structured]
./bloodray decompile ./binary [--func main|0x4020] --count 64 [--raw --arch x86_64] --format text|json
./bloodray taint ./binary [--func main|0x4020] --count 512 [--raw --arch x86_64|aarch64|riscv64] --format json|text|sarif
./bloodray taint-diff ./old.elf ./new.elf [--count 512] --format json|text|md|svg [--fail-on-regression]
./bloodray strings ./binary --min-len 6
./bloodray sigs ./binary
./bloodray scan ./binary (--pattern "4d 5a ?? 00" | --rules rules.yara)
./bloodray demangle "_RNvCs123_4core3foo"
./bloodray audit ./binary --format sarif|text
./bloodray capa ./binary --format json|text
./bloodray dossier ./binary [--baseline ./old.elf] --format html|json
./bloodray emulate ./binary [--section .text | --func main|0x4020 | --raw] [--count 2048] --format json|text
./bloodray diff ./old.elf ./new.elf --format json|text
./bloodray mcp
```

### GitHub Action

```yaml
- uses: h4-labs/bloodray@v9.0.0
  with:
    target: dist/app
    baseline: prev/app
    sarif-file: bloodray.sarif.json
```

## Integrity Note

Blood `0.0.29` `std.crypto` is pre-alpha and unaudited. SHA-256 digests are used strictly as integrity and change-detection hashes, not FIPS compliance.

## License

Apache-2.0 — see [LICENSE](LICENSE).
