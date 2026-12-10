import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const root = path.resolve(import.meta.dirname, '..');
const ISA_FEATURES = '+simd128,+bulk-memory,+nontrapping-fptoint,+sign-ext';

function findWasmOpt() {
  const candidates = [
    process.env.WASM_OPT,
    path.join(os.homedir(), '.local', 'bin', process.platform === 'win32' ? 'wasm-opt.exe' : 'wasm-opt'),
    'wasm-opt',
  ].filter(Boolean);
  for (const bin of candidates) {
    const chk = spawnSync(bin, ['--version'], { stdio: 'pipe' });
    if (chk.status === 0) return bin;
  }
  return null;
}

const wasmOptBin = findWasmOpt();
if (wasmOptBin) {
  console.log(`Using wasm-opt: ${wasmOptBin}`);
}

const manifestStats = {};

function buildCrate({ dir, artifact, outPath, rustflags, wasmOptLevel = '-O3' }) {
  const manifest = path.join(root, 'crates', dir, 'Cargo.toml');
  if (!fs.existsSync(manifest)) {
    throw new Error(`Missing Cargo.toml at ${manifest}`);
  }
  const outSrc = path.join(
    root,
    'crates',
    dir,
    'target',
    'wasm32-unknown-unknown',
    'release',
    artifact
  );
  const env = rustflags ? { ...process.env, RUSTFLAGS: rustflags } : { ...process.env };
  const res = spawnSync(
    'cargo',
    ['build', '--manifest-path', manifest, '--target', 'wasm32-unknown-unknown', '--release'],
    { cwd: root, stdio: 'inherit', env }
  );
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
  const outDst = path.join(root, outPath);
  fs.mkdirSync(path.dirname(outDst), { recursive: true });
  fs.copyFileSync(outSrc, outDst);

  let optNote = '';
  if (wasmOptBin && wasmOptLevel) {
    const preLen = fs.statSync(outDst).size;
    const tmpOpt = `${outDst}.opt.wasm`;
    const optRes = spawnSync(
      wasmOptBin,
      [
        wasmOptLevel,
        '--enable-simd',
        '--enable-bulk-memory',
        '--enable-nontrapping-float-to-int',
        '--enable-sign-ext',
        '--enable-mutable-globals',
        '--strip-debug',
        '--strip-producers',
        outDst,
        '-o',
        tmpOpt,
      ],
      { cwd: root, stdio: 'pipe' }
    );
    if (optRes.status === 0 && fs.existsSync(tmpOpt)) {
      fs.renameSync(tmpOpt, outDst);
      const postLen = fs.statSync(outDst).size;
      const pct = preLen > 0 ? (((preLen - postLen) / preLen) * 100).toFixed(1) : '0.0';
      optNote = ` (wasm-opt ${wasmOptLevel}: -${pct}%)`;
    } else {
      try { fs.unlinkSync(tmpOpt); } catch (_) {}
    }
  }

  const raw = fs.readFileSync(outDst);
  if (raw.length < 8 || raw[0] !== 0x00 || raw[1] !== 0x61 || raw[2] !== 0x73 || raw[3] !== 0x6d) {
    throw new Error(`Invalid Wasm magic bytes in ${outDst}`);
  }
  const br = zlib.brotliCompressSync(raw, {
    params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 11 },
  });
  manifestStats[outPath.replace(/\\/g, '/')] = { raw: raw.length, br11: br.length };
  console.log(`Built ${outPath}: ${raw.length} B raw | ${br.length} B Brotli-11${optNote}`);
}

// 1. Custom #![no_std] QF_BV Bit-Blaster + CDCL SAT Solver + independent LRAT Verifier
buildCrate({
  dir: 'vm-smt-wasm',
  artifact: 'vm_smt_wasm.wasm',
  outPath: path.join('public', 'smt.wasm'),
  wasmOptLevel: '-O3',
  rustflags: `-C target-feature=${ISA_FEATURES} -C link-arg=-zstack-size=32768`,
});

// 2. Custom #![no_std] Trace2FSM Hypervisor MMIO/DMA Classifier & Mealy FSM Learner
buildCrate({
  dir: 'vm-trace-wasm',
  artifact: 'vm_trace_wasm.wasm',
  outPath: path.join('public', 'trace.wasm'),
  wasmOptLevel: '-O3',
  rustflags: `-C target-feature=${ISA_FEATURES} -C link-arg=-zstack-size=16384`,
});

// 3. Cloudflare Worker Edge AOT .pcbm Header Validator & IEEE CRC32 Core
buildCrate({
  dir: 'vm-edge-wasm',
  artifact: 'vm_edge_wasm.wasm',
  outPath: path.join('src', 'edge.wasm'),
  wasmOptLevel: '-Oz',
  rustflags: `-C target-feature=${ISA_FEATURES} -C link-arg=-zstack-size=16384`,
});

fs.writeFileSync(
  path.join(root, 'public', 'wasm-manifest.json'),
  JSON.stringify(manifestStats, null, 2) + '\n',
  'utf8'
);
