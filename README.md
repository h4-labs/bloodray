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

## Status (v0.2.0)

- **Formats:**
  - **ELF32 / ELF64** (LE/BE): headers, program headers, sections, `.gnu.property` (Intel CET IBT/SHSTK, `x86-64-v2/v3/v4`, AArch64 BTI/PAC), `.dynamic`, `.dynsym`/`.symtab` (`std.SecureMap`), `RELA`/`REL`, `GLIBC_*` version floor, per-section Shannon entropy & 64-bin heatmap.
  - **PE32 / PE32+** (Windows COFF): DOS/COFF/Optional headers, sections, RWX & overlay detection, ILT/IAT `DLL!func` & ordinal imports, exports, TLS directory warning, Authenticode table presence, ASLR/DEP/CFG/HIGH_ENTROPY_VA/NO_SEH scoring.
  - **Mach-O 64 & Fat/Universal**: slices, `LC_SEGMENT_64` + nested sections, dylibs, `LC_RPATH` hijack checks, `LC_MAIN`, `LC_SYMTAB`, `LC_CODE_SIGNATURE`, `LC_ENCRYPTION_INFO_64`, MH_PIE/NX/canary scoring.
  - **WebAssembly v1**: full section table, exact 0-import authority audit, memory limits, custom sections, and bytecode disassembler (including `0xFC` bulk memory ops).
- **Disassemblers (4 Architectures):**
  - **x86-64** Intel decoder (legacy/REX + **VEX2/VEX3 AVX/AVX2/BMI1/BMI2**, ModRM/SIB/RIP-relative, ALU/MOV/LEA/CMOVcc/SETcc/branches/calls/SSE/SSE2/`0F 38`/`0F 3A`, `endbr64`, multi-byte NOPs, `syscall`), verified differentially against GNU `objdump -d -M intel` on both default and `-mavx2 -mfma -mbmi -mbmi2` GCC builds.
  - **AArch64 (ARM64)** fixed-32-bit decoder (branches, `bti`/`pac`/`aut`, `svc`/`brk`, `adr`/`adrp`, `movz`/`movk`/`movn`, ALU/logic/bitfield, `csel`, `mul`/`madd`, `ldp`/`stp`, `ldr`/`str`/PC-rel literal).
  - **RISC-V RV64IM + C** decoder (32-bit base + M-extension + 16-bit compressed instructions with ABI register names).
  - **WebAssembly bytecode** decoder (self-disassembles `bloodray.wasm`).
- **Strings & Signatures:** ASCII + UTF-16LE string extractor/classifier (`url`, `ip`, `path`, `registry`, `crypto`, `email`, `cmd`) and XOR-masked constant/packer/compiler signature scanner (AES S-boxes, SHA-256/512/1, MD5, ChaCha20, SipHash, CRC-32, Base64, UPX, PyInstaller, Go/Blood/Rust/AWS-LC/OpenSSL — zero self-matching false positives).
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
./bloodray disasm ./bloodray.wasm --count 32
./bloodray strings ./binary --min-len 6
./bloodray sigs ./binary
./bloodray cfg ./binary --count 512 --format mermaid
./bloodray xrefs ./binary --count 1024
./bloodray callgraph ./binary --count 2048 --format mermaid
./bloodray ir ./binary --count 64 --format text
./bloodray audit ./binary --format sarif
./bloodray diff ./old.elf ./new.elf --format text
./bloodray mitigations ./binary
./bloodray hash ./binary
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
