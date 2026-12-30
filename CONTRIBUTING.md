# Contributing to BloodRay

## Requirements

- Blood `0.0.28`
- `clang` and `lld` (for native builds and `wasm32-unknown-unknown`)
- `gcc`, `binutils` (`objdump`, `readelf`), `python3`, and `node` 22+ for differential oracles and WASM parity tests

## Verification Checklist

Every pull request runs:

1. `blood check` (0 errors)
2. `blood lint --json` (0 errors, 0 warnings)
3. `blood test` and `blood test --seeds 100`
4. `bash tests/run_leak_controls.sh`
5. `python3 scripts/oracle_x86_64.py ./bloodray`
6. Dual-build `bloodray.wasm` SHA-256 determinism check
7. `node scripts/test_wasm_node.mjs ./bloodray` (`0` host imports, `CLI === WASM` byte-for-byte parity)

## Core Invariants

- `core/` must stay `caps: []`, `deps: []`, `test_caps: []`.
- Never trap or panic on untrusted input bytes; every read uses bounds-checked helpers in `core/bytes_io.blood`.
- Use `std.SecureMap` for maps keyed on untrusted symbol, section, or string names.
- Never silently drop decoding errors; mark undecoded sequences explicitly with byte length and reason.
