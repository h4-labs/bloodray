# Changelog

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
