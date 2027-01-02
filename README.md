# bloodray

**A ~2 MB offline reverse-engineering workbench and decompiler in pure [Blood](https://github.com/anomalyco/blood) — inspect ELF, PE, Mach-O, and WASM binaries on the CLI or directly in your browser with zero bytes uploaded.**

**[Open Browser Studio](https://h4-labs.github.io/bloodray/)** · **[Releases](https://github.com/h4-labs/bloodray/releases/latest)** · **[Technical Reference](docs/REFERENCE.md)**

![bloodray browser studio running zero-upload inter-procedural taint analysis](docs/studio.png)

## Install in 10 Seconds

```bash
# Linux (x86_64 / arm64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/h4-labs/bloodray/main/install.sh | sh

# Homebrew (Linux x86_64 / arm64)
brew install h4-labs/tap/bloodray

# Or build from source with Blood 0.0.30
(cd cli && blood build --release -o ../bloodray)
```

## Quick Start

```bash
bloodray inspect ./app --demangle                  # headers, mitigations, sections, imports/exports
bloodray decompile ./app --func main               # structured pseudocode (x86-64, AArch64, RV64)
bloodray taint ./app --format sarif                # 4-hop inter-procedural taint with codeFlows
bloodray taint-diff ./old ./new --format svg       # visual + CI regression diff
bloodray dossier ./app --format html > report.html # standalone offline HTML report
bloodray mcp                                       # 17-tool stdio MCP server
```

## What It Does

- **Formats:** ELF32/64, PE32/32+ (`.pdata`, IAT, LoadConfig, Authenticode, CLR/.NET, TLS callbacks, Rich Header), Mach-O 64/Fat (code sigs & entitlements), and WebAssembly v1.
- **Disassembly & Decompilation:** `x86-64` (+AVX2/BMI2), `AArch64`, `RISC-V RV64IM+C`, and `WASM`, with dominators, loops, call graph (Tarjan SCC), BinDiff, and structured `if`/`while` pseudocode.
- **Security & Taint:** `34` SARIF audit rules, `27` ATT&CK capability rules, witness-carrying inter-procedural taint analysis (`CWE-78`/`134`/`120`/`427`/`190`/`94`), sandboxed triple-ISA micro-emulator for XOR/stack-string deobfuscation, and YARA-subset scanning.
- **Zero-Upload Browser Studio:** freestanding `bloodray.wasm` (`0` host imports) runs the analyzer client-side at [h4-labs.github.io/bloodray](https://h4-labs.github.io/bloodray/).
- **Isolated Core:** untrusted binaries are parsed inside `core/` and `wasm/` with `caps: []` and `deps: []` — enforced by the Blood compiler.

Full format breakdown, oracle verification gates, and every CLI flag live in [`docs/REFERENCE.md`](docs/REFERENCE.md).

## Performance (Linux x86-64)

Measured via `python3 scripts/bench.py ./bloodray ./web/bloodray.wasm` (median of 5 runs on a 1.76 MB ELF64 / 1.41 MB WASM):

| Operation | Median Latency |
|---|---:|
| `inspect` (1.41 MB WASM) | 3.97 ms |
| `inspect` (1.76 MB ELF64) | 8.25 ms |
| `strings` (ASCII + UTF-16LE) | 2.68 ms |
| `callgraph` (1,024 insns + Tarjan SCC) | 8.84 ms |
| `disasm` (1,024 x86-64 insns) | 10.14 ms |
| `ir` (512 insns to pseudocode) | 10.29 ms |
| `audit` (SARIF 2.1.0) | 18.47 ms |
| `diff` (1.76 MB ELF64 vs 1.41 MB WASM) | 20.29 ms |

## GitHub Action

```yaml
- uses: h4-labs/bloodray@v9.4.1
  with:
    target: dist/app
    baseline: prev/app
    sarif-file: bloodray.sarif.json
```

## Limitations

- Taint analysis is bounded (`4` hops) and conservative; it does not replace dynamic fuzzing or full symbolic execution on heavily obfuscated/virtualized malware.
- Prebuilt release archives currently target Linux `x86_64` and `arm64` (build from source with Blood `0.0.30` on macOS/Windows, or use the browser studio).
- Blood's `std.crypto` is pre-alpha and unaudited; SHA-256 digests are used strictly for integrity and change detection.

## License

Apache-2.0 — see [LICENSE](LICENSE).
