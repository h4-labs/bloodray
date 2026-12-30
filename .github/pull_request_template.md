# Summary

<!-- Describe what this change does and why. -->

## Verification

- [ ] `blood check` and `blood lint --json` (0 errors, 0 warnings)
- [ ] `blood test` and `blood test --seeds 100`
- [ ] `bash tests/run_leak_controls.sh`
- [ ] Differential oracle (`scripts/oracle_x86_64.py`)
- [ ] Reproducible 0-import WASM32 + `CLI === WASM` parity
