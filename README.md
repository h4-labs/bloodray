# bloodray

Zero-authority (`caps: []`, `deps: []`) offline reverse-engineering workbench and binary security analyzer written in pure Blood `0.0.28`.

```mermaid
flowchart LR
    B["Binary bytes (ELF32/64)"] --> C["bloodray_core (caps: [], deps: [])"]
    C --> P["Parser, symbols, relocs, entropy, mitigations"]
    C --> D["x86-64 Intel decoder"]
    C --> O["Canonical JSON / text emitters"]
    O --> CLI["CLI ([.Fs, .Stdio, .Env])"]
    O --> W["bloodray.wasm (caps: [], 0 host imports)"]
    W --> Web["Offline Browser Studio (GitHub Pages)"]
```

## Status (v0.1.0)

- **Formats:** ELF32 and ELF64 (little-endian and big-endian), headers, program headers, sections, `.gnu.property` (Intel CET IBT/SHSTK, `x86-64-v2/v3/v4`, AArch64 BTI/PAC), `.dynamic`, `.dynsym`/`.symtab`, `RELA`/`REL`, `GLIBC_*` version floor, per-section Shannon entropy & 64-bin heatmap.
- **Mitigations:** PIE, NX, Full/Partial RELRO, Stack Canary, `_FORTIFY_SOURCE` (`*_chk`), CET/IBT/SHSTK, RWX segments, unsafe RPATH/RUNPATH, stripped state, deterministic score/grade.
- **Disassembler:** x86-64 decoder with Intel formatter (legacy/REX prefixes, ModRM/SIB/disp8/disp32/RIP-relative, ALU, MOV/MOVABS/MOVZX/MOVSX/LEA/CMOVcc/SETcc, branches/calls, shifts/bitops, `endbr64`, multi-byte NOPs, `syscall`, common SSE/SSE2/`0F 38`/`0F 3A`), verified differentially against GNU `objdump -d -M intel`.
- **Delivery:** Native CLI (`caps: [.Fs, .Stdio, .Env]`), reproducible zero-import `bloodray.wasm` (`caps: []`, `CLI === WASM` byte-for-byte parity), and offline browser shell.
- **Integrity note:** Blood `0.0.28` `std.crypto` is pre-alpha and unaudited. SHA-256 digests are used strictly as integrity and change-detection hashes, not FIPS compliance.

## Build & Verify

```sh
blood check
blood lint --json
blood test
blood test --seeds 100
bash tests/run_leak_controls.sh
blood build main --release -o bloodray
(cd wasm && blood build --target wasm32-unknown-unknown --emit cdylib -o ../web/bloodray.wasm)
python3 scripts/oracle_x86_64.py ./bloodray
node scripts/test_wasm_node.mjs ./bloodray
```

## Usage

```sh
./bloodray inspect ./binary
./bloodray inspect ./binary --format text
./bloodray disasm ./binary --section .text --count 64
./bloodray disasm ./snippet.bin --raw --addr 0x1000
./bloodray mitigations ./binary
./bloodray hash ./binary
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
