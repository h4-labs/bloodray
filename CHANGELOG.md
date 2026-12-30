# Changelog

All notable changes to BloodRay are documented in this file.

## [0.1.0] - 2026-12-30

### Added
- Zero-authority (`caps: []`, `deps: []`) `bloodray_core` library, minimal-capability CLI (`[.Fs, .Stdio, .Env]`), and zero-import freestanding `wasm32-unknown-unknown` target.
- Bounds-checked LE/BE/LEB128 binary reader (`core/bytes_io.blood`), integrity SHA-256 (`core/sha256.blood`), and Shannon entropy analyzer (`core/entropy.blood`).
- Full ELF32/ELF64 (LE/BE) parser with program/section headers, symbol tables, dynamic tags, relocations, and security mitigations (`PIE`, `NX`, `RELRO`, `Canary`, `FORTIFY`, `CET/IBT/SHSTK`, `RPATH`/`RUNPATH`, `RWX`, stripped).
- Real x86-64 instruction decoder and Intel-syntax formatter (`core/x86_64.blood`) covering legacy/REX prefixes, ModRM/SIB/RIP-relative addressing, 1-byte and `0F` 2-byte opcodes, branches, calls, ALU, moves, shifts, bit ops, SSE basics, and control-flow classification.
- Differential oracle (`scripts/oracle_x86_64.py`) verifying decoded instructions against GNU `objdump -d -M intel`.
- Compile-time negative-control capability leak suite (`tests/run_leak_controls.sh`).
- CI, pinned-SHA `blood-scanner` (`v0.17.0`), GitHub Pages, Release, and Dependabot workflows.
