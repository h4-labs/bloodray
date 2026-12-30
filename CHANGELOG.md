# Changelog

## 4.3.0
- Expanded `core/emulate_a64.blood` AArch64 sandbox micro-emulator with `csel`/`csinc`/`csinv`/`csneg`, `madd`/`msub`, `orn`/`eon`/`bics`, and `ubfm`/`sbfm` bitfield/shift/sign-extension ops matching `core/aarch64.blood`.
- Added unit test covering the new AArch64 conditional-select, multiply-accumulate, logical, and bitfield ops (`78/78` unit tests, `24/24 × 200` seeds = `4,800` adversarial cases).

## 4.2.0
- Expanded `core/signatures.blood` with 9 XOR-masked (`0x5a`) modern crypto, archive, installer, and standalone JS runtime markers: `SHA-256 / BLAKE3 IV (LE)`, `Keccak/SHA-3 RC (LE)`, `Blowfish/Twofish Pi (LE/BE)`, `Nullsoft NSIS Installer`, `7-Zip Archive`, `XZ Stream`, `Bun Standalone Runtime`, and `Deno Standalone Runtime` (zero self-scan false positives).
- Expanded `core/emulate.blood` x86-64 micro-emulator with `cmov*` conditional moves, `bswap`, `xchg`, and `cbw`/`cwde`/`cdqe` sign-extension ops.
- Added unit tests for new signatures and x86-64 emulator ops (`77/77` unit tests, `24/24 × 200` seeds = `4,800` adversarial cases).

## 4.1.0
- Expanded OASIS SARIF 2.1.0 security auditor from 18 to **20 rules (`BRAY001`–`BRAY020`)**: `BRAY019` (PE TLS directory pre-entry callback surface) and `BRAY020` (relaxed Mach-O code signing / ad-hoc / entitlement flags).
- Expanded MITRE ATT&CK `capa` inference from 16 to **20 rules (`CAPA001`–`CAPA020`)**: `CAPA017` (`T1074.001` archive/compression staging), `CAPA018` (`T1134` token/privilege manipulation), `CAPA019` (`T1115` clipboard access), and `CAPA020` (`T1027.002` PE TLS pre-entry surface).
- Added unit tests verifying all 6 new rules (`75/75` unit tests, `24/24 × 200` seeds = `4,800` adversarial cases).

## 4.0.0
- Added **Differential Patch & Security HTML Dossier** (`core/dossier.blood`: `build_dossier_diff_html`, `bray_dossier_diff_out`): zero-script, zero-CDN, strict CSP (`default-src 'none'; style-src 'unsafe-inline'`), full `html_escape` XSS protection, side-by-side 64-bin SVG entropy sparklines, mitigation delta, code similarity permille, section/import deltas, changed functions, and added/removed SARIF findings + MITRE ATT&CK capabilities.
- Enabled triple-ISA (`x86_64`, `aarch64`, `riscv64`) sandboxed string recovery inside `bray_dossier_out` (fixing missing `riscv`/`riscv64` branch).
- Added CLI `bloodray dossier <file> --baseline <base> [--format html|json]`, MCP `bray_dossier` optional `baseline` param, **20th zero-import WASM32 export `bray_dossier_diff`**, and **`Download Diff HTML Dossier`** button inside Browser Studio's `SARIF & Diff` tab.
- Added **`scripts/oracle_emulate_cross.py`** (`clang` + `ld.lld` triple-ISA emulation differential oracle across real `x86_64`, `aarch64`, and `riscv64` ELF64 XOR loops) and wired it into `.github/workflows/ci.yml`.
- Expanded unit tests (`74/74` tests, `24/24 × 200` seeds = `4,800` adversarial cases) and verified all **20 zero-import WASM32 exports**.

## 3.9.0
- Added **`core/emulate_rv64.blood` (`caps: []`, `deps: []`)**: zero-authority **sandboxed RISC-V RV64IM+C micro-emulator** supporting `zero`/`ra`/`sp`/`gp`/`tp`/`t0`–`t6`/`s0`–`s11`/`a0`–`a7` (`x0`–`x31` aliases, `zero` immutable), 64 KB virtual stack, 16 KB writable mirror, 64 KB read-only `.rodata` window, interprocedural `jal`/`jalr`/`c.jalr`/`ret` calls, `beq`/`bne`/`blt`/`bge`/`bltu`/`bgeu`/`c.beqz`/`c.bnez`, `auipc`/`lui`/`c.lui`, RV64I+M ALU (incl. 32-bit `*w` sign-extension and trap-free spec divide-by-zero semantics), compressed `c.li`/`c.mv`/`c.addi`/`c.addiw`/`c.addi4spn`/`c.addi16sp`/`c.lw`/`c.ld`/`c.sw`/`c.sd`/`c.lwsp`/`c.ldsp`/`c.swsp`/`c.sdsp`, and sign/zero-extending loads/stores.
- Upgraded dispatch (`run_emu_dispatch`, `bray_emulate_sec_arch`, `bray_emulate_func`), `emu_reg_names_for`, CLI (`bloodray emulate --raw --arch riscv64`), MCP `bray_emulate`, and `scripts/test_wasm_node.mjs` to **triple-ISA (`x86-64 SSE2` + `AArch64` + `RISC-V RV64IM+C`)** emulation.
- Added 1-click **`RV64 XOR`** demo button in Browser Studio (`web/index.html`) recovering `"rv64-ok!"` live offline with `0` host imports.
- Expanded unit and seeded property tests (`73/73` tests, `24/24 × 200` seeds = `4,800` adversarial cases).

## 3.8.0
- Added **19th zero-import WASM32 export `bray_dossier`** (`wasm/lib.blood` + `wasm/package.blood`) and **`Download HTML Dossier`** button in Browser Studio Overview (`web/index.html`) for 1-click offline XSS-safe HTML security dossiers.
- Added **15th MCP `2026-07-28` tool `bray_dossier`** (`cli/mcp_server.blood`, `format`: `"html"|"json"`), verified end-to-end in `scripts/test_mcp_stdio.py`.
- Expanded `scripts/test_wasm_node.mjs` to assert all **19 zero-import exports** including XSS-escaping checks on `bray_dossier`.

## 3.7.0
- Added **`core/dossier.blood` (`caps: []`, `deps: []`)** and CLI **`bloodray dossier <file> [--format html|json]`**: emits a single self-contained, zero-script, zero-CDN offline HTML binary intelligence dossier (strict `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, full HTML-entity escaping on every binary-derived string, inline 64-bin SVG entropy sparkline, mitigation scorecard, SARIF audit findings, ATT&CK `capa`, signatures, symbols, and dual-ISA sandbox-recovered strings).
- Expanded unit and seeded property tests (`71/71` tests, `23/23 × 200` seeds = `4,600` adversarial cases), including XSS-escape verification and fuzzing.

## 3.6.0
- Added **18th zero-import WASM32 export `bray_emulate_arch`** (`wasm/lib.blood`) exposing dual-ISA (`x86_64` SSE2 + `aarch64`) sandboxed micro-emulation directly in the browser and Node.
- Added 1-click **`ARM64 XOR`** demo button alongside **`x64 XOR`** in Browser Studio (`web/index.html`) — runs live AArch64 XOR payload recovery (`"arm64-ok!"`) offline with `0` host imports.
- Added optional `arch` argument support to MCP `bray_emulate` (`cli/mcp_server.blood`) and updated `scripts/test_wasm_node.mjs` to assert all 18 exports including live AArch64 emulation.

## 3.5.0
- Added **`core/emulate_a64.blood` (`caps: []`, `deps: []`)**: zero-authority **sandboxed AArch64 micro-emulator** supporting `x0`–`x30`/`sp`/`xzr`/`wzr` (with exact 32-bit zero-extension), `NZCV` flags, 64 KB virtual stack, 16 KB writable mirror, 64 KB read-only `.rodata` window, interprocedural `bl`/`ret` calls, `b.<cond>`/`cbz`/`cbnz`/`tbz`/`tbnz`, `adr`/`adrp`, `mov`/`movz`/`movn`/`movk`, ALU, and `ldrb`/`ldrh`/`ldr`/`strb`/`strh`/`str`/`stp`/`ldp` (incl. pre/post-index writeback!).
- Wired dual-ISA dispatch (`x86_64` + `aarch64`) into `bray_emulate_sec_arch`, `bray_emulate_func`, CLI (`bloodray emulate --raw --arch aarch64`), MCP, zero-import WASM, and Studio `Deobf` banner (`web/index.html`).
- Expanded unit and seeded property tests (`69/69` tests, `22/22 × 200` seeds = `4,400` adversarial cases).

## 3.4.0
- Expanded `core/ir.blood` (`lift_to_ir`) to **6-slot ABI call-argument recovery** (`rdi/rsi/rdx/rcx/r8/r9`, `x0`–`x5`, `a0`–`a5`).
- Added **register-to-register `mov` and `lea` `&stack` argument propagation**, cleared stale hints when an argument register is overwritten by an untracked memory load (turning `__fprintf_chk@plt(stderr, 0x1, ": %s");` into `__fprintf_chk@plt(stderr, 0x1, ": %s", rax);` and `strerror_r@plt(rdi, rsi, 0x400);` into `strerror_r@plt(rdi, &[rsp+0x8], 0x400);`), and fixed `#demoPie` initial class in `web/index.html` (`btn active` instead of `btn primary`).
- Expanded unit tests (`67/67` tests, `21/21 × 200` seeds = `4,200` adversarial cases).

## 3.3.0
- Upgraded `core/ir.blood` (`lift_to_ir`) to reuse cross-format `preview_ro_string` (removing duplicate ELF-only `ro_str_at`), unlocking **PE and Mach-O RO string literals** inside Micro-IR and structured decompilation.
- Added **4-slot ABI call-argument recovery** (`rdi/rsi/rdx/rcx`, `x0`–`x3`, `a0`–`a3`) covering RO strings, resolved symbols, integer immediates, self-zeroing `xor`/`eor`, and **AArch64 `ADRP + ADD` pairs** (e.g., `_write@stub(0x1, "ok-msg", 0x6, 0);`), clearing hints across calls, returns, and branches.
- Expanded unit tests (`66/66` tests, `21/21 × 200` seeds = `4,200` adversarial cases).

## 3.2.0
- Added **Mach-O `__TEXT.__stubs` symbol resolution** (`core/macho.blood` `resolve_macho_stubs`): parses `LC_DYSYMTAB` `indirectsymoff`/`nindirectsyms` and `S_SYMBOL_STUBS` (`flags & 0xff == 0x08`) `reserved1`/`reserved2` tables while preserving `nlist_64` indices and skipping `INDIRECT_SYMBOL_LOCAL`/`ABS`, emitting `<sym>@stub` `FUNC` symbols with HashDoS-safe `std.SecureMap` dedup.
- Upgraded `core/xrefs.blood` `preview_ro_string` to use `sym_vaddr_to_file_off`, unlocking **PE and Mach-O RO string previews** across `xrefs`, `ir`, `decompile`, and inline `disasm` annotations.
- Added **AArch64 `ADRP + ADD` page+offset xref pairing** (`parse_a64_adrp_add`) in `core/xrefs.blood` and `core/core.blood` (`annotate_insns`), emitting `adrp_data` xrefs with resolved symbols and RO string previews (cleared across calls/returns).
- Fixed Browser Studio demo button active-pill highlighting (`web/index.html` `setDemoActive`).
- Expanded unit and seeded property tests (`65/65` tests, `21/21 × 200` seeds = `4,200` adversarial cases).

## 3.1.0
- Added **interprocedural `.text` call execution**, **read-only `.rodata`/`.rdata`/`__TEXT.__const` virtual window** (`EMU_RO_CAP = 64 KB`), and **128-bit SSE2/AVX2 XMM vector emulation** (`movdqa`/`movdqu`/`movaps`/`movups`/`movapd`/`movupd`/`vmovdqa`/`vmovdqu`, `movd`/`movq`, `pshufd`, `pxor`, `vpxor`) to `core/emulate.blood` (`caps: []`, `deps: []`).
- Switched `bray_emulate_sec` to `sym_vaddr_to_file_off` so PE and Mach-O x86-64 binaries resolve code and `.rdata`/`__TEXT.__const` offsets uniformly alongside ELF.
- Verified differential emulation against real GCC `-O0` (`steps=236`), `-O1` (`steps=81`), and `-O2` `noinline` SSE2-vectorized (`movd`/`pshufd`/`movdqu`/`pxor`/`movups`, `steps=32`) XOR-loop ELFs — all three execute interprocedurally inside the sandbox and recover `"bloodray-elf-ok"` with `rax=0x62`.
- Expanded unit tests (`62/62` tests, `20/20 × 200` seeds = `4,000` adversarial cases).

## 3.0.0
- Added **`core/emulate.blood` (`caps: []`, `deps: []`)**: zero-authority **sandboxed x86-64 micro-emulator & stack/XOR string deobfuscator** with 16 GPRs (exact architectural 32-bit zero-extension and sub-register writes), flags (`zf`/`sf`/`cf`/`of`), 64 KB virtual stack, and 16 KB writable code/data mirror with dirty-byte tracking (zero syscalls, zero FFI, zero host memory access).
- Recovers both **stack-constructed strings** (`mov [rsp+...], imm`) and **in-place decrypted payloads** (`xor`/`add`/`sub`/`rol`/`ror` loops) across CLI (`bloodray emulate`), **14th MCP `2026-07-28` tool** (`bray_emulate`), **17th zero-import WASM32 export** (`bray_emulate`), and Browser Studio **`Deobf` tab (`e`)** with a 1-click **`XOR Shellcode` demo**.
- Expanded unit and seeded property tests (`61/61` tests, `20/20 × 200` seeds = `4,000` adversarial cases).

## 2.6.0
- Fixed stale WASM caching in Browser Studio (`web/index.html`): `fetch("bloodray.wasm", { cache: "no-cache" })` ensures Pages always revalidates the WASM binary against the loaded HTML version.
- Expanded MITRE ATT&CK capability inference (`core/capa.blood`) with `CAPA015` (`T1056.001` Input Capture / Keylogging) and `CAPA016` (`T1113` Screen Capture).
- Added offline **Download Inspect JSON** (Tab `1`) and **Download CAPA JSON** (Tab `9`) buttons in Browser Studio (`web/index.html`, zero `innerHTML`).
- Expanded unit tests (`59/59` tests, `19/19 × 200` seeds = `3,800` adversarial cases).

## 2.5.0
- Upgraded `core/diff.blood` with **function-level structural BinDiff** (`diff_common_funcs`): compares up to 64 common named `FUNC` symbols across ELF/PE/Mach-O binaries via per-function mnemonic 3-gram Jaccard similarity, emitting `unchanged_funcs` and `changed_funcs` (`name`, `addr_a`, `addr_b`, `size_a`, `size_b`, `similarity_permille`) in JSON, CLI text, and Browser Studio Tab `9`.
- Expanded unit tests (`58/58` tests, `19/19 × 200` seeds = `3,800` adversarial cases).

## 2.4.0
- Added **live-in ABI parameter inference** (`core/decompile_cfg.blood` `infer_abi_params`): performs `def/use` register scanning across System V AMD64 (`rdi, rsi, rdx, rcx, r8, r9`), AArch64 (`x0`–`x7`), and RISC-V (`a0`–`a7`) up to the first call/ret, emitting signatures like `fn sub_0x6b90(rdi, rsi)` and `fn sub_0x6a60(rdx)` while ignoring registers defined before use.
- Added **Export SVG** buttons for CFG (Tab `3`) and Call Graph (Tab `5`) plus **clickable `From` / `To` cross-reference jumps** into Disasm (Tab `6`) in the zero-upload Browser Studio (`web/index.html`, zero `innerHTML`).
- Expanded unit tests (`57/57` tests, `19/19 × 200` seeds = `3,800` adversarial cases).

## 2.3.0
- Added **PE IAT indirect-call & xref resolution** (`core/pe.blood` + `core/plt_got.blood`): maps IAT slot VAs to `DLL!Func` entries (`r_type: 9001`), lifting Windows indirect calls (`call qword ptr [rip+disp]`) as `KERNEL32.dll!CreateFileW();` in `ir`, `decompile`, `xrefs`, and `disasm`.
- Added **Mach-O `LC_FUNCTION_STARTS` (`cmd 0x26`)** ULEB128 delta-encoded stripped function recovery (`core/macho.blood` `parse_macho_func_starts`).
- Added **inline disassembly annotations** (`core/core.blood` `annotate_insns`): populates `ins.comment` across ELF/PE/Mach-O `disasm` (`--func` and section modes) with `<sym>@plt` targets, `-> <sym>@GOT` / `-> DLL!Func` references, and RO string previews (visible in both CLI text/JSON and Browser Studio `Note` column).
- Expanded unit and seeded property tests (`56/56` tests, `19/19 × 200` seeds = `3,800` adversarial cases).

## 2.2.0
- Added `core/plt_got.blood` (`caps: []`, `deps: []`): resolves ELF `.plt`, `.plt.got`, and Intel IBT `.plt.sec` indirect jump trampolines against `SHT_RELA`/`SHT_REL` GOT/PLT relocations (`R_X86_64_GLOB_DAT`/`JUMP_SLOT`, `R_386_*`, `R_AARCH64_*`, `R_RISCV_JUMP_SLOT`), synthesizing `<sym>@plt` `FUNC` symbols before `.eh_frame` so named PLT stubs win in `xrefs`, `callgraph`, `ir`, and `decompile` (`111/111` exact match vs GNU `objdump` on `/usr/bin/ls`).
- Upgraded `core/ir.blood` and `core/xrefs.blood` to resolve RIP-relative GOT slots (`<sym>@GOT`) on indirect calls (`__libc_start_main@GOT()`) and memory loads (`/* free@GOT */`).
- Fixed WASM32 function-scoped analysis (`core/wasm_fmt.blood` `wasm_func_body_range` / `disasm_wasm_func_body` + `core/core.blood` `disasm_by_arch`) so `--func` / Studio symbol clicks decode the real WASM bytecode body for that function index instead of misinterpreting the index as an x86-64 file offset.
- Added unit and seeded property tests for PLT/GOT and WASM32 function-scoped disasm (`53/53` tests, `18/18 × 200` seeds = `3,600` adversarial cases).

## 2.1.0
- Fixed PE Export Directory symbol resolution (`core/pe.blood`) to resolve real function RVAs via `AddressOfFunctions` + `AddressOfNameOrdinals` (instead of name string RVAs) and detect **PE Export Forwarders** (`sym_type: "FORWARDER"`, `"name -> target"`).
- Decoded exact Intel/GNU `objdump` SSE2 shift-immediate mnemonics (`psrlw`/`psraw`/`psllw`, `psrld`/`psrad`/`pslld`, `psrlq`/`psrldq`/`psllq`/`pslldq`) in `core/x86_64.blood`.
- Expanded MITRE ATT&CK capability inference (`core/capa.blood`) with `CAPA013` (`T1057` Process Discovery) and `CAPA014` (`T1105` Ingress Tool Transfer).
- Added 15th and 16th zero-import WASM32 exports (`bray_func_disasm`, `bray_func_decompile`) with byte-for-byte `CLI === WASM` parity checks and wired clickable `FUNC` rows in Browser Studio Overview (`web/index.html`) to jump straight into function-scoped `Pseudocode` or `Disasm`.
- Expanded unit tests (`50/50` tests, `17/17 × 200` seeds = `3,400` adversarial cases).

## 2.0.0
- Added **function-scoped analysis (`--func <name|demangled|0xVA>`)** across `disasm`, `cfg`, `ir`, `decompile`, and MCP (`bray_disasm`, `bray_cfg`, `bray_ir`), resolving exact function boundaries from ELF `.eh_frame`, Go `pclntab`, symbol tables, and WASM `name` sections (`resolve_symbol_range`).
- Added Mach-O `LC_VERSION_MIN_MACOSX` / `LC_VERSION_MIN_IPHONEOS` fallback in `core/macho.blood`.
- Added unit tests for `resolve_symbol_range` (`47/47` tests, `17/17 × 200` seeds = `3,400` adversarial cases).

## 1.9.0
- Upgraded `core/macho.blood` with `LC_UUID` (canonical dashed UUID -> `build_id`), `LC_LOAD_DYLINKER` (`interp`), and `LC_BUILD_VERSION` (platform + `minos` -> `abi_tag`).
- Upgraded `core/notes.blood` with ELF `.gnu_debuglink` recovery (debug file name + CRC32 -> `pdb_path`).
- Upgraded `core/pe.blood` with PE `Subsystem` + COFF `TimeDateStamp` metadata (`abi_tag`).
- Polished `core/decompile_cfg.blood` to summarize and omit unreachable padding/trap/data-only blocks after `return;`.
- Added unit tests for Mach-O `LC_UUID`/`LC_LOAD_DYLINKER`/`LC_BUILD_VERSION` and ELF `.gnu_debuglink` (`46/46` tests, `17/17 × 200` seeds = `3,400` adversarial cases).

## 1.8.0
- Added `core/decompile_cfg.blood`: pure-Blood (`caps: []`, `deps: []`) **Structured Control-Flow Decompiler** reconstructing indented `while`, `do-while`, `if`, and `if-else` C-like pseudocode directly from Dominators, Natural Loops (`core/cfg.blood`), and lifted Micro-IR (`core/ir.blood`), with clean condition inversion and redundant fallthrough suppression.
- Upgraded `core/ir.blood` to lift `inc`/`dec` to `+= 1;`/`-= 1;`.
- Added CLI `bloodray decompile <file>` / `bloodray ir <file> --structured` (`--format json|text`), **14th zero-import WASM32 export** `bray_decompile`, and Browser Studio `Structured (C) / Linear IR` toggle in Tab `4` (`Pseudocode`).
- Expanded unit and 200-seed `std.Tape` property fuzz tests (`44/44` tests, `17/17` properties = `3,400` adversarial cases).

## 1.7.1
- Fixed two self-scan false positives where `AWS-LC` (`core/signatures.blood`) and `OpenSSL ` (`core/audit.blood` `BRAY018` description) matched BloodRay's own `.rodata`; renamed labels/descriptions and added a regression check in `scripts/test_wasm_node.mjs`.
- Resolved all remaining `blood lint` advice notices (`@derive(Copy)` on `YaraByte`, `for ... else` in `eval_yara_condition`, `EhFrameAbi` struct in `core/eh_frame.blood`, `CapaSpec` struct in `core/capa.blood`) — **`0` errors, `0` warnings, `0` advice**.

## 1.7.0
- Added `core/capa.blood`: pure-Blood (`caps: []`, `deps: []`) MITRE ATT&CK behavioral capability inference engine (`CAPA001`–`CAPA012`: `T1055`, `T1620`, `T1059`, `T1071`, `T1562.001`, `T1027`, `T1547`, `T1555`, `T1082`, `T1573`, `T1036`, `T1140`) matching parsed imports, symbols, structured warnings/entitlements, entropy, and XOR-masked signatures with zero self-match false positives.
- Added `bloodray capa <file> [--format json|text]`, 13th MCP `2026-07-28` tool `bray_capa`, and 13th zero-import WASM32 export `bray_capa` (with byte-for-byte `CLI === WASM` parity gate in `scripts/test_wasm_node.mjs`).
- Added Inferred Behavioral Capabilities panel to Browser Studio (`web/index.html`, Tab `9`).
- Expanded unit and 200-seed `std.Tape` property fuzz tests (`42/42` tests, `16/16` properties = `3,200` adversarial cases).

## 1.6.0
- Added `core/eh_frame.blood`: pure-Blood (`caps: []`) DWARF `.eh_frame` CIE/FDE parser recovering exact stripped function start VAs and byte lengths across ELF and Mach-O (`"zR"` / `"zPLR"` augmentation, `DW_EH_PE_*` `absptr`/`uleb128`/`udata2`/`udata4`/`udata8`/`sleb128`/`sdata2`/`sdata4`/`sdata8` with `abs`/`pcrel`/`datarel` addressing, `std.SecureMap` HashDoS-safe dedup).
- Integrated recovered `.eh_frame` function boundaries into `inspect_bytes` (`info.symbols` with `bind: "EH_FRAME"`), automatically enriching Call Graph, CFG, Overview Symbols, and BinDiff on stripped C/C++/Rust/Blood binaries.
- Added `.eh_frame` recovery badge in Browser Studio (`web/index.html`) next to Go `pclntab`.
- Expanded unit and 200-seed `std.Tape` property fuzz tests (`40/40` tests, `15/15` properties = `3,000` adversarial cases).

## 1.5.0
- Upgraded `core/pe.blood` with pure-Blood (`caps: []`) PE **Authenticode `WIN_CERTIFICATE`** Security Directory (index 4, raw file offset) parsing: decodes `dwLength`, `wRevision`, and `wCertificateType` (`PKCS_SIGNED_DATA`, `TS_STACK_SIGNED`, `X509`, `EFI_PKCS115`, `EFI_GUID`), rejects out-of-bounds tables, and surfaces `authenticode` metadata and warnings.
- Upgraded `core/wasm_fmt.blood` with pure-Blood **WASM custom section metadata** parsing: extracts module name and function symbols from `name` subsections (`0`/`1`), parses `producers` tool/language provenance fields, and warns on `sourceMappingURL` / `.debug_*` custom sections.
- Added CLI `--demangle` flag across `inspect --format text`, `callgraph`, and `disasm` to demangle Itanium C++ (`_Z`), Rust legacy (`_ZN`), and Rust v0 (`_R`) symbols inline.
- Updated `core/emit_json.blood` and Browser Studio (`web/index.html`) Overview card with `authenticode`, `wasm_module_name`, and `wasm_producers`.
- Bumped `actions/upload-artifact` to `v7.0.2` (SHA-pinned) in `.github/workflows/release.yml` and added `web/bloodray.wasm` to `.gitignore`.
- Expanded unit and 200-seed `std.Tape` property fuzz tests (`36/36` tests, `14/14` properties = `2,800` adversarial cases).

## 1.4.0
- Upgraded `core/macho.blood` with a pure-Blood (`caps: []`) `LC_CODE_SIGNATURE` SuperBlob forensics parser: decodes `CodeDirectory` signing identifier and flags (`CS_ADHOC`, `CS_RUNTIME` Hardened Runtime, `CS_KILL`) plus embedded entitlements (`CSMAGIC_EMBEDDED_ENTITLEMENTS`) flagging risky capabilities (`get-task-allow`, `disable-library-validation`, `allow-unsigned-executable-memory`, `allow-dyld-environment-variables`, `allow-jit`).
- Added unit and 200-seed `std.Tape` property fuzz tests (`34/34` tests, `12/12` properties = `2,400` adversarial cases).

## 1.3.0
- Added `core/notes.blood`: pure-Blood (`caps: []`) ELF `PT_NOTE`/`SHT_NOTE` forensics parser extracting GNU Build-ID (`NT_GNU_BUILD_ID`), GNU ABI tag (`NT_GNU_ABI_TAG`), Go BuildID (`"Go"` type 4), FDO packaging metadata (`0xcafe1a7e`), and ELF Core note indicators (`NT_PRPSINFO`, `NT_AUXV`, `NT_FILE`).
- Upgraded `core/pe.blood` with PE **Rich Header** validation & XOR key extraction (`DanS`..`Rich`), **CodeView RSDS PDB path** recovery from the Debug Data Directory, and deterministic **`imphash_sha256`** (lowercased `dll.func` clustering hash, explicitly non-FIPS).
- Extended `BinaryInfo`, JSON/text emitters, and Browser Studio Overview card with `build_id`, `abi_tag`, `go_build_id`, `pdb_path`, `rich_xor_key`, and `imphash_sha256`.
- Added unit and 200-seed `std.Tape` property fuzz tests for ELF notes and PE Rich/RSDS/imphash parsing (`31/31` tests, `11/11` properties = `2,200` adversarial cases).

## 1.2.1
- Fixed `makeSyntheticElfArch` in Browser Studio (`web/index.html`) where 4 program headers (`0x40..0x120`) overlapped demo code written at `0x100`, corrupting `PT_GNU_PROPERTY`'s `filesz`/`memsz`/`align`; moved demo code and `e_entry` to `0x140`/`0x400140` so `ARM64 + BTI` now reports `IBT/BTI: ON` and `SHSTK/PAC: ON`.

## 1.2.0
- Browser Studio Pro (`web/index.html`): zero-CDN, zero-`innerHTML`, zero-upload interactive workbench upgrades:
  - Added Sugiyama-style layered topological layout (DFS back-edge cycle breaking, longest-path ranking, 2-pass barycenter ordering, curved loop back-edges, arrowheads) with a `Layered / Grid` toggle for CFG and layered DAG + arrowheads for Call Graph.
  - Added **Tab `0` (`YARA & Demangle`)** wired directly to zero-import WASM `bray_scan_yara` (editable multi-rule editor with live matched/unmatched offsets) and `bray_demangle` (Itanium C++, Rust legacy `_ZN`, and Rust v0 `_R` interactive samples).
  - Added built-in **`ARM64 + BTI`** (`EM_AARCH64` with `PT_GNU_PROPERTY`) and **`RISC-V RV64IMC`** demo ELF64 binaries so all 4 ISAs run in one click offline.
  - Added Go `pclntab` recovery badge and searchable auto-demangled Symbols table on Overview, plus auto-demangled names inside Call Graph nodes and table.

## 1.1.0
- Added `core/gopclntab.blood`: pure-Blood (`caps: []`) Go `pclntab` symbol recovery supporting Go 1.2–1.15 (`0xFFFFFFFB`), Go 1.16–1.17 (`0xFFFFFFFA`), Go 1.18–1.19 (`0xFFFFFFF0`), and Go 1.20+ (`0xFFFFFFF1`) across ELF (`.gopclntab`), Mach-O (`__gopclntab`), and bounded `.rodata`/`.rdata` fallback scans with HashDoS-safe `std.SecureMap` deduplication. Verified recovering 1,769 symbols from a real `-ldflags="-s -w"` stripped Go binary.
- Expanded `core/demangle.blood` with bounded, zero-panic Rust v0 (`_R...`, RFC 2603) demangling (crate roots, inherent/trait impls, generics, closures, shims, references/slices/tuples, and base62 backrefs) alongside Itanium C++ (`_Z...`) and Rust legacy (`_ZN...h<hash>E`).
- Upgraded `core/yara.blood` with a single- and multi-line YARA-subset rule file parser and evaluator (`scan --rules <file.yara>`) supporting hex wildcards, quoted literals, `ascii`/`wide`/`nocase`, comments, `any/all/none/N of them`, and `and`/`or`/`not` conditions with zero regex backtracking.
- Expanded `core/aarch64.blood` (logical immediate, unscaled/pre/post-index and register-offset load/store, AdvSIMD `movi`/vector ALU, `ldr q`, `fmov`) and added `scripts/oracle_cross_arch.py` (`aarch64` `70/70` valid, `riscv64` `45/45` valid via `clang-21` + GNU cross-`objdump` in CI).
- Added `--arch x86_64|aarch64|riscv64` override for `--raw` flat binary analysis across CLI and MCP.
- Expanded MCP stdio server (`cli/mcp_server.blood`) and zero-import WASM32 ABI (`wasm/lib.blood`) from 10 to 12 tools/exports (`bray_demangle`, `bray_scan_yara`).
- Promoted property fuzzing suite to 10 seeded `std.Tape` properties × 200 seeds (2,000 cases) and updated `action.yml` default release to `v1.1.0`.

## 1.0.1
- Browser Studio polish: render `IBT/BTI` and `SHSTK/PAC` badges as `N/A` on `wasm32` (since hardware CFI flags do not apply to WebAssembly) and added a 1-click `Copy Mermaid` button to the SVG CFG toolbar.

## 1.0.0
- Hardened release: promoted property fuzz gate to 200 seeds (`blood test --seeds 200`) including adversarial `demangle` and `yara` fuzzing.
- Expanded `scripts/test_wasm_node.mjs` to exercise all 10 zero-import WASM32 exports (`bray_inspect`, `bray_disasm`, `bray_cfg`, `bray_xrefs`, `bray_callgraph`, `bray_ir`, `bray_strings`, `bray_sigs`, `bray_audit`, `bray_diff`).
- Updated `action.yml` default version to `v1.0.0`.

## 0.9.0
- Added `core/demangle.blood`: iterative, bounds-checked Itanium C++ (`_Z...`) and Rust legacy (`_ZN...h<hash>E`) symbol demangler with Mach-O leading-underscore handling.
- Added `core/yara.blood`: bounded YARA-subset hex + wildcard (`??`) pattern scanner (`scan <file> --pattern "..."`) with zero regex backtracking.
- Updated `README.md` with measured local benchmark table, live Browser Studio link, MCP server setup, and GitHub Action usage.

## 0.8.0
- Added `cli/mcp_server.blood`: read-only stdio JSON-RPC 2.0 MCP (`2026-07-28`) server exposing 10 tools (`bray_inspect`, `bray_disasm`, `bray_cfg`, `bray_xrefs`, `bray_callgraph`, `bray_ir`, `bray_strings`, `bray_sigs`, `bray_audit`, `bray_diff`) inside `[.Fs, .Stdio, .Env]`.
- Added composite GitHub Action (`action.yml`) with SHA-256 checksum verification for automated SARIF 2.1.0 audits and optional baseline BinDiff gates.
- Added `scripts/test_mcp_stdio.py` (wired into CI) and `scripts/bench.py` for measured local throughput.

## 0.7.0
- Replaced initial web shell with full offline interactive Browser Studio (`web/index.html`, zero external CDNs, zero uploads, safe DOM construction with zero `innerHTML`).
- Added 1-click built-in sample binaries (`demo-pie.elf64`, `demo-weak.elf64`, `demo-add.wasm`, and self-scan `bloodray.wasm`), plus drag-and-drop Binary A / Compare Binary B.
- Added 9 interactive views with keyboard shortcuts (`1`–`9`, `/` search): Overview (scorecard + hoverable Canvas entropy heatmap), Disasm (clickable jump/call targets), interactive pan/zoom SVG CFG (dominators + highlighted natural loops), lifted Micro-IR Pseudocode, interactive SVG Call Graph (Tarjan SCC recursion), Xrefs, Strings & Signatures filter, paged Hex Dump, and SARIF 2.1.0 Audit (1-click download) + Side-by-Side BinDiff.
- Fixed `find_default_code_range` on sectionless ELFs to start disassembly at `e_entry` when mapped inside an executable `PT_LOAD` segment.

## 0.6.0
- Added `core/diff.blood`: structural BinDiff engine computing SHA-256 identity, size/entropy deltas, section table diffs, added/removed imports/exports/functions, mitigation posture changes, and mnemonic 3-gram Jaccard similarity (`0..1000` permille) using HashDoS-safe `std.SecureMap`.
- Added `diff <file_a> <file_b>` CLI subcommand and upgraded WASM `bray_diff` to full structural BinDiff JSON (`bloodray-diff/v1`).

## 0.5.0
- Added `core/ir.blood`: typed Micro-IR lifter and readable C-like pseudocode emitter across x86-64, AArch64, and RISC-V RV64IM+C with comparison-to-branch recovery, zero-idiom propagation (`xor reg, reg -> reg = 0`), and `.rodata` string hints.
- Added `core/audit.blood`: 18-rule binary security auditor (`BRAY001`–`BRAY018`) emitting OASIS SARIF 2.1.0 JSON for GitHub Code Scanning.
- Added `ir` / `decompile` and `audit` CLI subcommands, promoted WASM `bray_audit` to full SARIF 2.1.0, and added `bray_ir`.

## 0.4.0
- Added `core/aarch64.blood`: AArch64 fixed-32-bit decoder (branches, `bti`/`paciasp`/`autiasp`/`pacibsp`/`autibsp`, `svc`/`brk`/`hlt`, `adr`/`adrp` PC-rel targets, `movz`/`movk`/`movn`, ALU/logic/bitfield, `csel`/`csinc`, `madd`/`mul`, `ldp`/`stp`, `ldr`/`str`/literal) verified with unit and 100-seed property tests.
- Added `core/riscv64.blood`: RISC-V RV64IM + C (16-bit compressed) decoder (`c.nop`, `c.addi`, `c.addi4spn`, `c.addi16sp`, `c.li`, `c.lui`, `c.lw/ld/sw/sd`, `c.j`, `c.beqz/bnez`, `c.jr`/`ret`, `c.jalr`, `c.mv`, `c.add`, plus 32-bit RV64I & M-extension `mul`/`div`/`rem`, `auipc`, `jal`/`jalr`, `ecall`/`ebreak`).
- Dispatched `aarch64` and `riscv64` across ELF, PE, and Mach-O disassembly, CFG, xref, and call graph pipelines.

## 0.3.0
- Added `core/cfg.blood`: basic block leader recovery, multi-root iterative RPO DFS, Cooper-Harvey-Kennedy immediate dominators, natural loop detection (header/latch/body), multi-component McCabe cyclomatic complexity, and JSON/Graphviz DOT/Mermaid emitters.
- Added `core/xrefs.blood`: code and RIP-relative data cross-references with automatic `.rodata`/data NUL-terminated string preview and symbol resolution.
- Added `core/callgraph.blood`: inter-procedural call graph recovery with iterative Tarjan SCC direct/mutual recursion detection and JSON/Mermaid emitters.
- Added `cfg`, `xrefs`, `callgraph` CLI subcommands and `bray_cfg`, `bray_xrefs`, `bray_callgraph` zero-import WASM exports.

## 0.2.0
- Added PE32/PE32+ parser (`core/pe.blood`) with sections, RWX/overlay detection, ILT/IAT imports, exports, TLS directory warning, Authenticode table presence, and mitigation scoring (ASLR, HIGH_ENTROPY_VA, DEP, CFG, NO_SEH).
- Added Mach-O 64 (LE/BE) and Fat/Universal binary parser (`core/macho.blood`) with `LC_SEGMENT_64`, nested sections, dylibs, unsafe `LC_RPATH` checks, `LC_MAIN`, `LC_SYMTAB`, `LC_CODE_SIGNATURE`, and `LC_ENCRYPTION_INFO_64`.
- Added WebAssembly v1 parser and bytecode disassembler (`core/wasm_fmt.blood`) with 0-import authority audit and `0xFC` bulk-memory decoding; verified self-disassembling `bloodray.wasm`.
- Added ASCII + UTF-16LE string extractor and classifier (`core/strings.blood`) with boundary bleed guard across NUL-terminated ASCII strings.
- Added XOR-masked crypto/encoding/packer/compiler signature scanner (`core/signatures.blood`) preventing self-matching false positives.
- Added VEX2/VEX3 (AVX/AVX2/FMA/BMI1/BMI2) decoding to `core/x86_64.blood` and `-mavx2 -mfma -mbmi -mbmi2` verification in `scripts/oracle_x86_64.py`.
- Added `bray_strings` and `bray_sigs` WASM exports and `strings` / `sigs` CLI subcommands.

## 0.1.0
- Initial pure-Blood `0.0.28` zero-authority (`caps: []`, `deps: []`) foundation.
- ELF32/ELF64 (LE/BE) parser, `.gnu.property` (CET IBT/SHSTK, `x86-64-v2/v3/v4`, AArch64 BTI/PAC), `.dynamic`, `.dynsym`/`.symtab`, `RELA`/`REL`, `GLIBC_*` floor, entropy heatmap, and mitigation scoring.
- x86-64 Intel-syntax decoder including VEX2/VEX3 (AVX/AVX2/BMI1/BMI2), differentially verified against GNU `objdump`.
- CLI (`inspect`, `disasm`, `mitigations`, `hash`), reproducible 0-import `bloodray.wasm` (`CLI === WASM` byte-for-byte parity), compile-time capability leak controls, and offline browser shell.
