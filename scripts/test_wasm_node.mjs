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

function callInspect(inputBytes, fname) {
  const fn = enc.encode(fname);
  const inLen = Math.max(1, inputBytes.length);
  const fnLen = Math.max(1, fn.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0;
  const fnP = w.blood_alloc(fnLen, 16) >>> 0;
  let outCap = 131072;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    let n = w.bray_inspect(inP, inputBytes.length, fnP, fn.length, outP, outCap);
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bray_inspect(inP, inputBytes.length, fnP, fn.length, outP, outCap);
    }
    if (n < 0) throw new Error(`bray_inspect failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    if (!trapped) {
      w.blood_free(inP, inLen);
      w.blood_free(fnP, fnLen);
      w.blood_free(outP, outCap);
    }
  }
}

function callDisasm(inputBytes, fname, sec, maxInsns) {
  const fn = enc.encode(fname);
  const sb = enc.encode(sec);
  const inLen = Math.max(1, inputBytes.length);
  const fnLen = Math.max(1, fn.length);
  const sbLen = Math.max(1, sb.length);
  const inP = w.blood_alloc(inLen, 16) >>> 0;
  const fnP = w.blood_alloc(fnLen, 16) >>> 0;
  const sbP = w.blood_alloc(sbLen, 16) >>> 0;
  let outCap = 131072;
  let outP = w.blood_alloc(outCap, 16) >>> 0;
  let trapped = false;
  try {
    new Uint8Array(w.memory.buffer, inP, inputBytes.length).set(inputBytes);
    new Uint8Array(w.memory.buffer, fnP, fn.length).set(fn);
    new Uint8Array(w.memory.buffer, sbP, sb.length).set(sb);
    let n = w.bray_disasm(inP, inputBytes.length, fnP, fn.length, sbP, sb.length, maxInsns, outP, outCap);
    if (n < 0) {
      const needed = -n;
      w.blood_free(outP, outCap);
      outCap = needed + 64;
      outP = w.blood_alloc(outCap, 16) >>> 0;
      n = w.bray_disasm(inP, inputBytes.length, fnP, fn.length, sbP, sb.length, maxInsns, outP, outCap);
    }
    if (n < 0) throw new Error(`bray_disasm failed with ${n}`);
    return dec.decode(new Uint8Array(w.memory.buffer, outP, n));
  } catch (err) {
    trapped = true;
    throw err;
  } finally {
    if (!trapped) {
      w.blood_free(inP, inLen);
      w.blood_free(fnP, fnLen);
      w.blood_free(sbP, sbLen);
      w.blood_free(outP, outCap);
    }
  }
}

console.log(`PASS [wasm-node 1]: 0 host imports verified (${raw.length} bytes)`);

// Disasm raw snippet inside 0-import WASM
const snippet = new Uint8Array([0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0xc3]);
const wasmDis = callDisasm(snippet, "snip.bin", "raw", 64);
const parsedDis = JSON.parse(wasmDis);
if (parsedDis.instructions.length !== 5 || parsedDis.instructions[0].mnemonic !== "endbr64") {
  throw new Error("unexpected WASM disasm: " + wasmDis);
}
console.log("PASS [wasm-node 2]: raw x86-64 disassembly inside 0-import WASM (5 insns)");

// Self-inspect and self-disassemble bloodray.wasm INSIDE bloodray.wasm!
const selfWasm = JSON.parse(callInspect(raw, "bloodray.wasm"));
if (selfWasm.format !== "wasm32" || selfWasm.imports.length !== 0 || selfWasm.mitigations.grade !== "A") {
  throw new Error("unexpected self WASM inspect: " + JSON.stringify(selfWasm.mitigations));
}
const selfDis = JSON.parse(callDisasm(raw, "bloodray.wasm", "code", 16));
if (!selfDis.instructions || selfDis.instructions.length === 0) {
  throw new Error("self WASM disassembly returned 0 instructions");
}
console.log(`PASS [wasm-node 3]: self-inspect + self-disasm bloodray.wasm (imports=0, exports=${selfWasm.exports.length}, insns=${selfDis.instructions.length})`);

if (cliPath && fs.existsSync(cliPath)) {
  const cliBytes = fs.readFileSync(cliPath);
  const wasmInsJson = callInspect(cliBytes, cliPath);
  const cliInsJson = execFileSync(cliPath, ["inspect", cliPath, "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmInsJson !== cliInsJson) {
    throw new Error(`CLI !== WASM inspect parity mismatch (wasm=${wasmInsJson.length}, cli=${cliInsJson.length})`);
  }
  console.log(`PASS [wasm-node 3]: CLI === WASM byte-for-byte inspect parity on self ELF (${cliInsJson.length} bytes)`);

  const wasmDisJson = callDisasm(cliBytes, cliPath, ".text", 128);
  const cliDisJson = execFileSync(cliPath, ["disasm", cliPath, "--section", ".text", "--count", "128", "--format", "json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  }).trim();
  if (wasmDisJson !== cliDisJson) {
    throw new Error(`CLI !== WASM disasm parity mismatch (wasm=${wasmDisJson.length}, cli=${cliDisJson.length})`);
  }
  console.log(`PASS [wasm-node 4]: CLI === WASM byte-for-byte disasm parity (${cliDisJson.length} bytes)`);
}

console.log("ALL BLOODRAY WASM32 NODE TESTS PASSED");
