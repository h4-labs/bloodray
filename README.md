# bloodray

Zero-authority (`caps: []`, `deps: []`) offline reverse-engineering workbench and binary security platform written in pure Blood `0.0.28`.

- **Live Browser Studio (0 bytes uploaded, 0 WASM imports):** https://h4-labs.github.io/bloodray/
- **Releases:** https://github.com/h4-labs/bloodray/releases

```mermaid
flowchart LR
    B["ELF / PE / Mach-O / WASM"] --> C["bloodray_core (caps: [], deps: [])"]
    C --> P["Parsers + entropy + strings + sigs + YARA"]
    C --> D["x86-64 (+AVX2/BMI2) / AArch64 / RV64IM+C / WASM"]
    C --> A["CFG / dominators / loops / xrefs / SCC / Micro-IR / BinDiff / SARIF 2.1.0"]
    A --> CLI["CLI + 13-tool MCP 2026-07-28 ([.Fs, .Stdio, .Env])"]
    A --> W["bloodray.wasm (caps: [], 0 host imports)"]
    W --> Web["Offline Interactive Browser Studio"]
```

## Capabilities Matrix

| Layer | Supported |
|---|---|
| **Formats** | ELF32/ELF64 (LE/BE, `PT_NOTE`/`SHT_NOTE` build-id/ABI/Go BuildID/FDO/CORE), PE32/PE32+ (Rich Header, CodeView RSDS PDB, `imphash_sha256`, Authenticode `WIN_CERTIFICATE`), Mach-O 64 & Fat/Universal (`LC_CODE_SIGNATURE` SuperBlob & entitlements), WebAssembly v1 (`name`/`producers` custom sections) |
| **Architectures** | `x86-64` (incl. VEX2/VEX3 AVX/AVX2/BMI1/BMI2), `AArch64` (BTI/PAC, AdvSIMD/FP), `RISC-V RV64IM+C` (16-bit compressed), `WASM` bytecode |
| **Analysis** | Recursive/multi-root CFG, Cooper-Harvey-Kennedy dominators, natural loops, McCabe CC, RIP-rel xrefs + string previews, Tarjan SCC call graph, typed Micro-IR + C-like pseudocode, structural BinDiff (imports/sections/mitigations/3-gram Jaccard), stripped Go `pclntab` symbol recovery (Go 1.2–1.20+), stripped DWARF `.eh_frame` CIE/FDE function boundary recovery (`341/341` matched `readelf` on `/usr/bin/ls`) |
| **Security** | 18-rule OASIS SARIF 2.1.0 auditor (`BRAY001`–`BRAY018`), MITRE ATT&CK behavioral capability inference (`capa`: `CAPA001`–`CAPA012`), XOR-masked crypto/packer/compiler signatures (no self-match FPs), ASCII + UTF-16LE classified strings, multi-rule YARA-subset engine (hex wildcards, `wide`/`nocase`, boolean conditions), Itanium C++ / Rust legacy (`_ZN`) & v0 (`_R`) demangling |
| **Delivery** | Native CLI, 13-tool MCP `2026-07-28` stdio server, composite GitHub Action (`action.yml`), reproducible dual-build 0-import `bloodray.wasm` (`CLI === WASM` byte-for-byte), offline GitHub Pages Studio |

## Measured Local Performance (Linux x86-64, 1.03 MB self-ELF / 710 KB WASM)

Measured via `python3 scripts/bench.py ./bloodray ./web/bloodray.wasm` (median of 5 runs):

| Operation | Median Latency |
|---|---|
| `inspect` (1.03 MB ELF64) | 4.81 ms |
| `inspect` (710 KB `bloodray.wasm`) | 2.66 ms |
| `strings` (ASCII + UTF-16LE) | 2.12 ms |
| `disasm` (1,024 x86-64 insns) | 5.07 ms |
| `cfg` (1,024 insns, dominators + loops) | 5.49 ms |
| `xrefs` (1,024 insns + string previews) | 5.36 ms |
| `callgraph` (1,024 insns + Tarjan SCC) | 5.41 ms |
| `ir` (512 insns -> pseudocode) | 5.28 ms |
| `sigs` (XOR-masked scan) | 6.25 ms |
| `audit` (18-rule SARIF 2.1.0) | 8.97 ms |
| `diff` (1.03 MB ELF64 vs 710 KB WASM) | 11.77 ms |

## Verification Gates

Every pull request runs:
- `blood check` (`caps: []` / `deps: []` / `test_caps: []` enforced by compiler)
- `blood lint --json` (`0` errors, `0` warnings)
- `blood test` + `blood test --seeds 200` (42 unit tests; 16 `std.Tape` properties = 3,200 adversarial cases)
- `tests/run_leak_controls.sh` (10 negative controls rejected with `service_wiring`)
- `scripts/oracle_x86_64.py` (differential check vs GNU `objdump -d -M intel` on both default and `-mavx2 -mfma -mbmi -mbmi2` GCC builds)
- `scripts/oracle_cross_arch.py` (`clang-21` AArch64 + RISC-V RV64GC decode coverage + GNU cross-`objdump` boundary check in CI)
- `scripts/test_mcp_stdio.py` (MCP `2026-07-28` 13-tool stdio check)
- Reproducible dual-build `bloodray.wasm` SHA-256 + `scripts/test_wasm_node.mjs` (`0` host imports, all 13 exports, `CLI === WASM` parity incl. `capa`)
- `hashgraph-online/blood-scanner` (`v0.17.0` pinned SHA)

## CLI & MCP Usage

```sh
./bloodray inspect ./binary [--format json|text] [--demangle]
./bloodray disasm ./binary [--section .text] [--addr 0x1000] [--count 64] [--raw] [--arch x86_64|aarch64|riscv64]
./bloodray cfg ./binary --count 512 [--raw --arch aarch64] --format json|dot|mermaid
./bloodray xrefs ./binary --count 1024
./bloodray callgraph ./binary --count 2048 --format json|mermaid [--demangle]
./bloodray ir ./binary --count 64 --format text|json
./bloodray strings ./binary --min-len 6
./bloodray sigs ./binary
./bloodray scan ./binary (--pattern "4d 5a ?? 00" | --rules rules.yara)
./bloodray demangle "_RNvCs123_4core3foo"
./bloodray audit ./binary --format sarif|text
./bloodray capa ./binary --format json|text
./bloodray diff ./old.elf ./new.elf --format json|text
./bloodray mcp
```

### GitHub Action

```yaml
- uses: h4-labs/bloodray@v1.7.0
  with:
    target: dist/app
    baseline: prev/app
    sarif-file: bloodray.sarif.json
```

## Integrity Note

Blood `0.0.28` `std.crypto` is pre-alpha and unaudited. SHA-256 digests are used strictly as integrity and change-detection hashes, not FIPS compliance.

## License

Apache-2.0 — see [LICENSE](LICENSE).
