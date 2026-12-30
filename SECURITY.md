# Security Policy

## Scope

BloodRay is a static binary parser, multi-architecture disassembler, analyzer, differ, and offline browser workbench written in pure Blood (`0.0.28`). It never executes analyzed binaries, makes zero network requests, and enforces compile-time `caps: []` zero-authority isolation on `core/` and `wasm/`.

- **Integrity hashes:** SHA-256 digests are used strictly for integrity and change detection, never for cryptographic authentication or signing.
- **No host execution:** The CLI uses only `[.Fs, .Stdio, .Env]`; `.Net`, `.Process`, `.Random`, `.Clock`, and `std.Unsafe` are rejected at compile time.
- **Zero-import WebAssembly:** `bloodray.wasm` declares zero host imports and runs identically inside a sandboxed `WebAssembly.instantiate(bytes, {})` instance.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories for `h4-labs/bloodray` rather than opening a public issue. Include a minimal synthetic reproducer, command, expected behavior, and observed output.
