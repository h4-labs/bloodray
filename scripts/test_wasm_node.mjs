import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = path.resolve(here, "..", "web", "bloodray.wasm");
const cliPath = process.argv[2] ? path.resolve(process.argv[2]) : null;

const raw = fs.readFileSync(wasmPath);
const mod = await WebAssembly.compile(raw);
const imps = WebAssembly.Module.imports(mod);
if (imps.length !== 0) {
  throw new Error(`expected 0 host imports, got ${JSON.stringify(imps)}`);
}
const inst = await WebAssembly.instantiate(mod, {});
const w = inst.exports;
if (typeof w.__wasm_call_ctors === "function") {
  w.__wasm_call_ctors();
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function callBuf(fnName, inputBytes, fname, sec, extraNum) {
  const fn = enc.encode(fname);
  const sb = sec !== undefined ? enc.encode(sec) : null;
  const inLen = Math.max(1, inputBytes.length);
  const fnLen = Math.max(1, fn.length);
  const sbLen = sb ? Math.max(1, sb.length) : 0;
  const inP = w.blood_alloc(inLen, 16) >>> 0;
  const fnP = w.blood_alloc(fnLen, 16) >>> 0;
  const sbP = sb ? (w.blood_alloc(sbLen, 16) >>> 0) : 0;
  let outCap = 262144;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    if (sb) new Uint8Array(w.memory.buffer, sbP, sb.length).set(sb);
    const invoke = () => {
      if (sb !== null) return w[fnName](inP, inputBytes.length, fnP, fn.length, sbP, sb.length, extraNum, outP, outCap);
      if (extraNum !== undefined) return w[fnName](inP, inputBytes.length, fnP, fn.length, extraNum, outP, outCap);
      return w[fnName](inP, inputBytes.length, fnP, fn.length, outP, outCap);
    };
    let n = invoke();
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 128;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = invoke();
    }
    if (n < 0) throw new Error(`${fnName} failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    if (!trapped) {
      w.blood_free(inP, inLen);
      w.blood_free(fnP, fnLen);
      if (sb) w.blood_free(sbP, sbLen);
      w.blood_free(outP, outCap);
    }
  }
}

function callDiff(a, b) {
  const pA = w.blood_alloc(Math.max(1, a.length), 16) >>> 0;
  const pB = w.blood_alloc(Math.max(1, b.length), 16) >>> 0;
  let outCap = 262144;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, pA, a.length).set(a);
    new Uint8Array(w.memory.buffer, pB, b.length).set(b);
    let n = w.bray_diff(pA, a.length, pB, b.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = -n + 128;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bray_diff(pA, a.length, pB, b.length, outP, outCap);
    }
    if (n < 0) throw new Error(`bray_diff failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    if (!trapped) {
      w.blood_free(pA, Math.max(1, a.length));
      w.blood_free(pB, Math.max(1, b.length));
      w.blood_free(outP, outCap);
    }
  }
}

console.log(`PASS [wasm-node 1]: 0 host imports verified (${raw.length} bytes)`);

// Exercise ALL 10 WASM exports inside zero-import sandbox
const loopCode = new Uint8Array([
  0xf3, 0x0f, 0x1e, 0xfa, // endbr64
  0x31, 0xc0,             // xor eax, eax
  0x83, 0xf8, 0x0a,       // cmp eax, 10
  0x7d, 0x04,             // jge +4
  0xff, 0xc0,             // inc eax
  0xeb, 0xf7,             // jmp -9
  0xc3,                   // ret
]);
const disRaw = JSON.parse(callBuf("bray_disasm", loopCode, "loop.bin", "raw", 64));
if (disRaw.instructions.length !== 7 || disRaw.instructions[0].mnemonic !== "endbr64") {
  throw new Error("unexpected bray_disasm raw output");
}
const cfgRaw = JSON.parse(callBuf("bray_cfg", loopCode, "loop.bin", "raw", 64));
if (cfgRaw.loop_count !== 1) throw new Error(`expected 1 loop, got ${cfgRaw.loop_count}`);
const cfgSvgRaw = callBuf("bray_cfg_svg", loopCode, "loop.bin", "raw", 64);
if (!cfgSvgRaw.includes("<svg ") || !cfgSvgRaw.includes('data-edge="loop_back"') || cfgSvgRaw.toLowerCase().includes("<script")) {
  throw new Error(`unexpected bray_cfg_svg output: ${cfgSvgRaw.slice(0, 200)}`);
}
const xrRaw = JSON.parse(callBuf("bray_xrefs", loopCode, "loop.bin", "raw", 64));
if (xrRaw.count < 2) throw new Error(`expected >= 2 xrefs, got ${xrRaw.count}`);
const cgRaw = JSON.parse(callBuf("bray_callgraph", loopCode, "loop.bin", "raw", 64));
if (cgRaw.node_count < 1) throw new Error("unexpected callgraph");
const irRaw = JSON.parse(callBuf("bray_ir", loopCode, "loop.bin", "raw", 64));
if (!irRaw.statements || irRaw.statements.length < 4) throw new Error("unexpected IR output");
const selfWasm = JSON.parse(callBuf("bray_inspect", raw, "bloodray.wasm"));
if (selfWasm.format !== "wasm32" || selfWasm.imports.length !== 0 || selfWasm.mitigations.grade !== "A") {
  throw new Error("unexpected self WASM inspect");
}
const selfDis = JSON.parse(callBuf("bray_disasm", raw, "bloodray.wasm", "code", 16));
if (!selfDis.instructions.length) throw new Error("self WASM disasm empty");
const selfStr = JSON.parse(callBuf("bray_strings", raw, "bloodray.wasm", undefined, 4));
if (!selfStr.count) throw new Error("self WASM strings empty");
const selfSig = JSON.parse(callBuf("bray_sigs", raw, "bloodray.wasm"));
if (selfSig.schema !== "bloodray-signatures/v1") throw new Error("unexpected sigs schema");
if ((selfSig.matches || []).some((m) => m.name === "Amazon-LC LibCrypto" || m.name === "TLS-OpenSSL-Banner")) {
  throw new Error(`self-scan signature false positive: ${JSON.stringify(selfSig.matches)}`);
}
const selfSarif = JSON.parse(callBuf("bray_audit", raw, "bloodray.wasm"));
if (selfSarif.version !== "2.1.0" || selfSarif.runs[0].tool.driver.rules.length !== 34) {
  throw new Error("unexpected SARIF audit");
}
const selfDiff = JSON.parse(callDiff(raw, raw));
if (!selfDiff.identical || selfDiff.code_similarity_permille !== 1000) {
  throw new Error("unexpected self diff");
}

function callDemangle(symStr) {
  const sb = enc.encode(symStr);
  const sP = w.blood_alloc(Math.max(1, sb.length), 16) >>> 0;
  let outCap = 4096;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  try {
    new Uint8Array(w.memory.buffer, sP, sb.length).set(sb);
    const n = w.bray_demangle(sP, sb.length, outP, outCap);
    if (n < 0) throw new Error(`bray_demangle failed ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } finally {
    w.blood_free(sP, Math.max(1, sb.length));
    w.blood_free(outP, outCap);
  }
}

function callYara(inputBytes, fname, rulesStr) {
  const fn = enc.encode(fname);
  const rb = enc.encode(rulesStr);
  const inP = w.blood_alloc(Math.max(1, inputBytes.length), 16) >>> 0;
  const fnP = w.blood_alloc(Math.max(1, fn.length), 16) >>> 0;
  const rbP = w.blood_alloc(Math.max(1, rb.length), 16) >>> 0;
  let outCap = 65536;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    new Uint8Array(w.memory.buffer, rbP, rb.length).set(rb);
    let n = w.bray_scan_yara(inP, inputBytes.length, fnP, fn.length, rbP, rb.length, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = -n + 128;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bray_scan_yara(inP, inputBytes.length, fnP, fn.length, rbP, rb.length, outP, outCap);
    }
    if (n < 0) throw new Error(`bray_scan_yara failed ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } finally {
    w.blood_free(inP, Math.max(1, inputBytes.length));
    w.blood_free(fnP, Math.max(1, fn.length));
    w.blood_free(rbP, Math.max(1, rb.length));
    w.blood_free(outP, outCap);
  }
}

const demOut = callDemangle("_RNvCs123_4core3foo");
if (demOut !== "core::foo") throw new Error(`unexpected bray_demangle: ${demOut}`);
const yaraOut = JSON.parse(callYara(raw, "bloodray.wasm", "rule wasm_hdr { strings: $a = { 00 61 73 6D } condition: $a }"));
if (yaraOut.rules_matched !== 1) throw new Error(`unexpected bray_scan_yara: ${JSON.stringify(yaraOut)}`);
const selfCapa = JSON.parse(callBuf("bray_capa", raw, "bloodray.wasm"));
const forbiddenTactics = new Set(["T1055", "T1059", "T1071", "T1547", "T1555", "T1620"]);
if (selfCapa.schema !== "bloodray-capa/v1" || (selfCapa.capabilities || []).some((c) => forbiddenTactics.has(c.technique_id))) {
  throw new Error(`unexpected dangerous capability on 0-import bloodray.wasm: ${JSON.stringify(selfCapa)}`);
}

const decompRaw = JSON.parse(callBuf("bray_decompile", loopCode, "loop.bin", "raw", 64));
if (decompRaw.schema !== "bloodray-decompile/v1" || !decompRaw.code.includes("while (") || !decompRaw.code.includes("eax += 1;")) {
  throw new Error(`unexpected bray_decompile output: ${JSON.stringify(decompRaw)}`);
}
const fdisMiss = JSON.parse(callBuf("bray_func_disasm", raw, "bloodray.wasm", "missing_sym", 16));
if (!fdisMiss.error || !fdisMiss.error.includes("not found")) {
  throw new Error(`unexpected bray_func_disasm miss: ${JSON.stringify(fdisMiss)}`);
}
const fdecMiss = JSON.parse(callBuf("bray_func_decompile", raw, "bloodray.wasm", "missing_sym", 16));
if (fdecMiss.schema !== "bloodray-decompile/v1" || !fdecMiss.code.includes("not found")) {
  throw new Error(`unexpected bray_func_decompile miss: ${JSON.stringify(fdecMiss)}`);
}
// Minimal valid ELF64 x86-64 containing loopCode at 0x400100 (offset 0x100)
const miniElf = new Uint8Array(0x200);
miniElf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
const mdv = new DataView(miniElf.buffer);
mdv.setUint16(16, 2, true); mdv.setUint16(18, 62, true); mdv.setUint32(20, 1, true);
mdv.setBigUint64(24, 0x400100n, true); mdv.setBigUint64(32, 64n, true);
mdv.setUint16(52, 64, true); mdv.setUint16(54, 56, true); mdv.setUint16(56, 1, true);
mdv.setUint32(64, 1, true); mdv.setUint32(68, 5, true);
mdv.setBigUint64(72, 0x100n, true); mdv.setBigUint64(80, 0x400100n, true);
mdv.setBigUint64(88, 0x400100n, true); mdv.setBigUint64(96, 0x80n, true);
mdv.setBigUint64(104, 0x80n, true); mdv.setBigUint64(112, 0x1000n, true);
miniElf.set(loopCode, 0x100);
const fdisHit = JSON.parse(callBuf("bray_func_disasm", miniElf, "mini.elf", "0x400100", 16));
if (!fdisHit.instructions.length || fdisHit.instructions[0].mnemonic !== "endbr64") {
  throw new Error(`unexpected bray_func_disasm hit: ${JSON.stringify(fdisHit)}`);
}
const fdecHit = JSON.parse(callBuf("bray_func_decompile", miniElf, "mini.elf", "0x400100", 32));
if (!fdecHit.code.includes("while (") || !fdecHit.code.includes("eax += 1;")) {
  throw new Error(`unexpected bray_func_decompile hit: ${JSON.stringify(fdecHit)}`);
}

const xorPlain = "https://bloodray.local/";
const xorStub = new Uint8Array([
  0x48, 0x8d, 0x35, 0x10, 0x00, 0x00, 0x00,
  0xb9, xorPlain.length, 0x00, 0x00, 0x00,
  0x80, 0x36, 0x5a,
  0x48, 0xff, 0xc6,
  0xff, 0xc9,
  0x75, 0xf6,
  0xc3,
  ...[...xorPlain].map((ch) => ch.charCodeAt(0) ^ 0x5a),
]);
const emuOut = JSON.parse(callBuf("bray_emulate", xorStub, "xor.bin", "raw", 512));
if (emuOut.schema !== "bloodray-emulate/v1" || !(emuOut.recovered_strings || []).some((s) => s.value === xorPlain)) {
  throw new Error(`unexpected bray_emulate output: ${JSON.stringify(emuOut)}`);
}

function callEmulateArch(inputBytes, fname, sec, arch, maxSteps) {
  const fn = enc.encode(fname);
  const sb = enc.encode(sec);
  const ab = enc.encode(arch);
  const inLen = Math.max(1, inputBytes.length);
  const fnLen = Math.max(1, fn.length);
  const sbLen = Math.max(1, sb.length);
  const abLen = Math.max(1, ab.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0;
  const fnP = w.blood_alloc(fnLen, 16) >>> 0;
  const sbP = w.blood_alloc(sbLen, 16) >>> 0;
  const abP = w.blood_alloc(abLen, 16) >>> 0;
  let outCap = 262144;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    new Uint8Array(w.memory.buffer, sbP, sb.length).set(sb);
    new Uint8Array(w.memory.buffer, abP, ab.length).set(ab);
    let n = w.bray_emulate_arch(inP, inputBytes.length, fnP, fn.length, sbP, sb.length, abP, ab.length, maxSteps, outP, outCap);
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 128;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bray_emulate_arch(inP, inputBytes.length, fnP, fn.length, sbP, sb.length, abP, ab.length, maxSteps, outP, outCap);
    }
    if (n < 0) throw new Error(`bray_emulate_arch failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    if (!trapped) {
      w.blood_free(inP, inLen);
      w.blood_free(fnP, fnLen);
      w.blood_free(sbP, sbLen);
      w.blood_free(abP, abLen);
      w.blood_free(outP, outCap);
    }
  }
}

const a64Stub = new Uint8Array([
  0x20, 0x01, 0x00, 0x10, 0x21, 0x01, 0x80, 0x52, 0x42, 0x0b, 0x80, 0x52,
  0x03, 0x00, 0x40, 0x39, 0x63, 0x00, 0x02, 0x4a, 0x03, 0x14, 0x00, 0x38,
  0x21, 0x04, 0x00, 0x71, 0x81, 0xff, 0xff, 0x54, 0xc0, 0x03, 0x5f, 0xd6,
  0x3b, 0x28, 0x37, 0x6c, 0x6e, 0x77, 0x35, 0x31, 0x7b,
]);
const a64Out = JSON.parse(callEmulateArch(a64Stub, "a64.bin", "raw", "aarch64", 512));
if (a64Out.arch !== "aarch64" || !(a64Out.recovered_strings || []).some((s) => s.value === "arm64-ok!")) {
  throw new Error(`unexpected bray_emulate_arch output: ${JSON.stringify(a64Out)}`);
}

const rv64Stub = new Uint8Array([
  0x17, 0x05, 0x00, 0x00, 0x13, 0x05, 0x45, 0x02, 0xa1, 0x45, 0x13, 0x06,
  0xa0, 0x05, 0x83, 0x46, 0x05, 0x00, 0xb3, 0xc6, 0xc6, 0x00, 0x23, 0x00,
  0xd5, 0x00, 0x05, 0x05, 0xfd, 0x15, 0xe3, 0x98, 0x05, 0xfe, 0x82, 0x80,
  0x28, 0x2c, 0x6c, 0x6e, 0x77, 0x35, 0x31, 0x7b,
]);
const rv64Out = JSON.parse(callEmulateArch(rv64Stub, "rv64.bin", "raw", "riscv64", 512));
if (rv64Out.arch !== "riscv64" || !(rv64Out.recovered_strings || []).some((s) => s.value === "rv64-ok!")) {
  throw new Error(`unexpected bray_emulate_arch riscv64 output: ${JSON.stringify(rv64Out)}`);
}

const dosHtml = callBuf("bray_dossier", miniElf, "<xss>.elf", undefined, 0);
if (dosHtml.toLowerCase().includes("<script") || !dosHtml.includes("&lt;xss&gt;.elf") || !dosHtml.includes("default-src 'none'")) {
  throw new Error(`unexpected bray_dossier HTML output: ${dosHtml.slice(0, 200)}`);
}
const dosJson = JSON.parse(callBuf("bray_dossier", miniElf, "mini.elf", undefined, 1));
if (dosJson.schema !== "bloodray-dossier/v1" || dosJson.format !== "elf64") {
  throw new Error(`unexpected bray_dossier JSON output: ${JSON.stringify(dosJson)}`);
}

function callDossierDiff(bytesA, fnameA, bytesB, fnameB, asJson) {
  const fa = enc.encode(fnameA);
  const fb = enc.encode(fnameB);
  const pA = w.blood_alloc(Math.max(1, bytesA.length), 16) >>> 0;
  const fA = w.blood_alloc(Math.max(1, fa.length), 16) >>> 0;
  const pB = w.blood_alloc(Math.max(1, bytesB.length), 16) >>> 0;
  const fB = w.blood_alloc(Math.max(1, fb.length), 16) >>> 0;
  let outCap = 262144;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  try {
    new Uint8Array(w.memory.buffer, pA, bytesA.length).set(bytesA);
    new Uint8Array(w.memory.buffer, fA, fa.length).set(fa);
    new Uint8Array(w.memory.buffer, pB, bytesB.length).set(bytesB);
    new Uint8Array(w.memory.buffer, fB, fb.length).set(fb);
    let n = w.bray_dossier_diff(pA, bytesA.length, fA, fa.length, pB, bytesB.length, fB, fb.length, asJson ? 1 : 0, outP, outCap);
    if (n < 0) {
      w.blood_free(outP, outCap);
      outCap = -n + 128;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bray_dossier_diff(pA, bytesA.length, fA, fa.length, pB, bytesB.length, fB, fb.length, asJson ? 1 : 0, outP, outCap);
    }
    if (n < 0) throw new Error(`bray_dossier_diff failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } finally {
    w.blood_free(pA, Math.max(1, bytesA.length));
    w.blood_free(fA, Math.max(1, fa.length));
    w.blood_free(pB, Math.max(1, bytesB.length));
    w.blood_free(fB, Math.max(1, fb.length));
    w.blood_free(outP, outCap);
  }
}

const ddosHtml = callDossierDiff(miniElf, "<base>.elf", raw, "<tgt>.wasm", false);
if (ddosHtml.toLowerCase().includes("<script") || !ddosHtml.includes("&lt;base&gt;.elf") || !ddosHtml.includes("&lt;tgt&gt;.wasm") || !ddosHtml.includes("default-src 'none'")) {
  throw new Error(`unexpected bray_dossier_diff HTML output: ${ddosHtml.slice(0, 200)}`);
}
const ddosJson = JSON.parse(callDossierDiff(miniElf, "base.elf", raw, "tgt.wasm", true));
if (ddosJson.schema !== "bloodray-dossier-diff/v1" || ddosJson.identical !== false) {
  throw new Error(`unexpected bray_dossier_diff JSON output: ${JSON.stringify(ddosJson)}`);
}

const taintWasm = JSON.parse(callBuf("bray_taint", raw, "bloodray.wasm", "code", 64));
if (taintWasm.schema !== "bloodray-taint/v1" || !Array.isArray(taintWasm.findings) || !Array.isArray(taintWasm.summaries)) {
  throw new Error(`unexpected bray_taint output: ${JSON.stringify(taintWasm)}`);
}
const taintSarifWasm = JSON.parse(callBuf("bray_taint_sarif", raw, "bloodray.wasm", "code", 64));
if (taintSarifWasm.version !== "2.1.0" || taintSarifWasm.runs[0].tool.driver.rules.length !== 6) {
  throw new Error(`unexpected bray_taint_sarif output: ${JSON.stringify(taintSarifWasm)}`);
}

console.log("PASS [wasm-node 2]: all 23 WASM exports verified (inspect/disasm/cfg/cfg_svg/xrefs/callgraph/ir/strings/sigs/audit/diff/demangle/scan_yara/capa/decompile/func_disasm/func_decompile/emulate/emulate_arch/dossier/dossier_diff/taint/taint_sarif)");

if (cliPath && fs.existsSync(cliPath)) {
  const cliBytes = fs.readFileSync(cliPath);
  const wasmInsJson = callBuf("bray_inspect", cliBytes, cliPath);
  const cliInsJson = execFileSync(cliPath, ["inspect", cliPath, "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmInsJson !== cliInsJson) {
    throw new Error(`CLI !== WASM inspect parity mismatch (wasm=${wasmInsJson.length}, cli=${cliInsJson.length})`);
  }
  console.log(`PASS [wasm-node 3]: CLI === WASM byte-for-byte inspect parity (${cliInsJson.length} bytes)`);

  const wasmDisJson = callBuf("bray_disasm", cliBytes, cliPath, ".text", 128);
  const cliDisJson = execFileSync(cliPath, ["disasm", cliPath, "--section", ".text", "--count", "128", "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmDisJson !== cliDisJson) {
    throw new Error(`CLI !== WASM disasm parity mismatch (wasm=${wasmDisJson.length}, cli=${cliDisJson.length})`);
  }
  console.log(`PASS [wasm-node 4]: CLI === WASM byte-for-byte disasm parity (${cliDisJson.length} bytes)`);

  const wasmAudit = callBuf("bray_audit", cliBytes, cliPath);
  const cliAudit = execFileSync(cliPath, ["audit", cliPath, "--format", "sarif"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmAudit !== cliAudit) {
    throw new Error(`CLI !== WASM SARIF audit parity mismatch (wasm=${wasmAudit.length}, cli=${cliAudit.length})`);
  }
  console.log(`PASS [wasm-node 5]: CLI === WASM byte-for-byte SARIF parity (${cliAudit.length} bytes)`);

  const wasmCapa = callBuf("bray_capa", cliBytes, cliPath);
  const cliCapa = execFileSync(cliPath, ["capa", cliPath, "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmCapa !== cliCapa) {
    throw new Error(`CLI !== WASM capa parity mismatch (wasm=${wasmCapa.length}, cli=${cliCapa.length})`);
  }
  console.log(`PASS [wasm-node 6]: CLI === WASM byte-for-byte capa parity (${cliCapa.length} bytes)`);

  const entryVa = JSON.parse(cliInsJson).entry;
  const wasmFDis = callBuf("bray_func_disasm", cliBytes, cliPath, entryVa, 64);
  const cliFDis = execFileSync(cliPath, ["disasm", cliPath, "--func", entryVa, "--count", "64", "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmFDis !== cliFDis) {
    throw new Error(`CLI !== WASM func_disasm parity mismatch (wasm=${wasmFDis.length}, cli=${cliFDis.length})`);
  }
  const wasmFDec = callBuf("bray_func_decompile", cliBytes, cliPath, entryVa, 64);
  const cliFDec = execFileSync(cliPath, ["decompile", cliPath, "--func", entryVa, "--count", "64", "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmFDec !== cliFDec) {
    throw new Error(`CLI !== WASM func_decompile parity mismatch (wasm=${wasmFDec.length}, cli=${cliFDec.length})`);
  }
  console.log(`PASS [wasm-node 7]: CLI === WASM byte-for-byte func_disasm+func_decompile parity (${entryVa})`);

  const wasmTaint = callBuf("bray_taint", cliBytes, cliPath, ".text", 128);
  const cliTaint = execFileSync(cliPath, ["taint", cliPath, "--section", ".text", "--count", "128", "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmTaint !== cliTaint) {
    throw new Error(`CLI !== WASM taint parity mismatch (wasm=${wasmTaint.length}, cli=${cliTaint.length})`);
  }
  const wasmTaintSarif = callBuf("bray_taint_sarif", cliBytes, cliPath, ".text", 128);
  const cliTaintSarif = execFileSync(cliPath, ["taint", cliPath, "--section", ".text", "--count", "128", "--format", "sarif"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmTaintSarif !== cliTaintSarif) {
    throw new Error(`CLI !== WASM taint_sarif parity mismatch (wasm=${wasmTaintSarif.length}, cli=${cliTaintSarif.length})`);
  }
  console.log(`PASS [wasm-node 8]: CLI === WASM byte-for-byte taint+taint_sarif parity (${cliTaint.length}/${cliTaintSarif.length} bytes)`);
}

{
  const na = enc.encode("base.bin"), nb = enc.encode("target.bin"), fj = enc.encode("json"), fsFmt = enc.encode("svg");
  const pA = w.blood_alloc(16, 16) >>> 0, pB = w.blood_alloc(16, 16) >>> 0;
  const pNA = w.blood_alloc(na.length, 16) >>> 0, pNB = w.blood_alloc(nb.length, 16) >>> 0;
  const pFJ = w.blood_alloc(fj.length, 16) >>> 0, pFS = w.blood_alloc(fsFmt.length, 16) >>> 0;
  let outCap = 65536, outP = w.blood_alloc(outCap, 16) >>> 0;
  try {
    new Uint8Array(w.memory.buffer, pNA, na.length).set(na);
    new Uint8Array(w.memory.buffer, pNB, nb.length).set(nb);
    new Uint8Array(w.memory.buffer, pFJ, fj.length).set(fj);
    new Uint8Array(w.memory.buffer, pFS, fsFmt.length).set(fsFmt);
    const n1 = w.bray_taint_diff(pA, 4, pNA, na.length, pB, 4, pNB, nb.length, pFJ, fj.length, 128, outP, outCap);
    if (n1 < 0) throw new Error(`bray_taint_diff json failed: ${n1}`);
    const tdObj = JSON.parse(dec.decode(new Uint8Array(w.memory.buffer, outP, n1)));
    if (tdObj.schema !== "bloodray-taint-diff/v1" || tdObj.version !== "9.4.0") {
      throw new Error(`unexpected taint_diff schema/version: ${JSON.stringify(tdObj)}`);
    }
    const n2 = w.bray_taint_diff(pA, 4, pNA, na.length, pB, 4, pNB, nb.length, pFS, fsFmt.length, 128, outP, outCap);
    if (n2 < 0) throw new Error(`bray_taint_diff svg failed: ${n2}`);
    const tdSvg = dec.decode(new Uint8Array(w.memory.buffer, outP, n2));
    if (!tdSvg.includes("<svg ") || tdSvg.includes("<script")) {
      throw new Error("invalid bray_taint_diff svg output");
    }
    const fSarif = enc.encode("sarif"), fJunit = enc.encode("junit"), fIntoto = enc.encode("intoto");
    const pFSa = w.blood_alloc(fSarif.length, 1) >>> 0, pFJu = w.blood_alloc(fJunit.length, 1) >>> 0, pFIt = w.blood_alloc(fIntoto.length, 1) >>> 0;
    try {
      new Uint8Array(w.memory.buffer, pFSa, fSarif.length).set(fSarif);
      new Uint8Array(w.memory.buffer, pFJu, fJunit.length).set(fJunit);
      new Uint8Array(w.memory.buffer, pFIt, fIntoto.length).set(fIntoto);
      const n3 = w.bray_taint_diff(pA, 4, pNA, na.length, pB, 4, pNB, nb.length, pFSa, fSarif.length, 128, outP, outCap);
      if (n3 < 0) throw new Error(`bray_taint_diff sarif failed: ${n3}`);
      const tdSarif = JSON.parse(dec.decode(new Uint8Array(w.memory.buffer, outP, n3)));
      if (tdSarif.version !== "2.1.0" || !Array.isArray(tdSarif.runs[0].results)) throw new Error("invalid bray_taint_diff sarif");
      const n4 = w.bray_taint_diff(pA, 4, pNA, na.length, pB, 4, pNB, nb.length, pFJu, fJunit.length, 128, outP, outCap);
      if (n4 < 0) throw new Error(`bray_taint_diff junit failed: ${n4}`);
      const tdJunit = dec.decode(new Uint8Array(w.memory.buffer, outP, n4));
      if (!tdJunit.includes('<testsuites name="bloodray-taint-diff"')) throw new Error("invalid bray_taint_diff junit");
      const n5 = w.bray_taint_diff(pA, 4, pNA, na.length, pB, 4, pNB, nb.length, pFIt, fIntoto.length, 128, outP, outCap);
      if (n5 < 0) throw new Error(`bray_taint_diff intoto failed: ${n5}`);
      const tdIt = JSON.parse(dec.decode(new Uint8Array(w.memory.buffer, outP, n5)));
      if (tdIt._type !== "https://in-toto.io/Statement/v1" || !/^[0-9a-f]{64}$/.test(tdIt.subject[0].digest.sha256)) {
        throw new Error("invalid bray_taint_diff intoto");
      }
    } finally {
      w.blood_free(pFSa, fSarif.length); w.blood_free(pFJu, fJunit.length); w.blood_free(pFIt, fIntoto.length);
    }
    console.log("PASS [wasm-node 9]: bray_taint_diff JSON+SVG+SARIF+JUnit+in-toto verified inside 0-import wasm32");
  } finally {
    w.blood_free(pA, 16); w.blood_free(pB, 16);
    w.blood_free(pNA, na.length); w.blood_free(pNB, nb.length);
    w.blood_free(pFJ, fj.length); w.blood_free(pFS, fsFmt.length);
    w.blood_free(outP, outCap);
  }
}

console.log("ALL BLOODRAY WASM32 NODE TESTS PASSED");
