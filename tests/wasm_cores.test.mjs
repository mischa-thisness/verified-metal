import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');

async function loadWasm(relPath) {
  const bytes = fs.readFileSync(path.join(ROOT, relPath));
  const { instance } = await WebAssembly.instantiate(bytes, {});
  return instance.exports;
}

test('public/smt.wasm: proves safe PCBM UNSAT+LRAT and kills 5/5 mutants + dynamic overflow', async () => {
  const ex = await loadWasm('public/smt.wasm');
  const readRes = () => new Uint32Array(ex.memory.buffer, ex.smt_result_ptr(), 20);

  // 1. Safe PCBM (all 5 guards active) -> UNSAT (0) + LRAT verified (1)
  assert.equal(ex.smt_solve_pcbm(262144, 1500, 1024, 4096, 0x1f), 0);
  const ok = readRes();
  assert.equal(ok[0], 0, 'status UNSAT');
  assert.equal(ok[9], 1, 'independent LRAT verifier passed');
  assert.ok(ok[3] > 500, `expected >500 CNF clauses, got ${ok[3]}`);
  assert.ok(ok[8] >= 5, `expected >=5 LRAT steps, got ${ok[8]}`);

  // 2. Five adversarial mutants must all return SAT (1) with exact rule IDs
  const mutants = [
    [0x1e, 1, 'Mutant01_UncheckedPacketLen'],
    [0x1d, 3, 'Mutant02_RogueMmioPoke'],
    [0x1b, 4, 'Mutant03_DmaRingAlias'],
    [0x17, 5, 'Mutant04_UnboundedBackEdge'],
    [0x0f, 2, 'Mutant05_CoordProjectionWrap'],
  ];
  for (const [flags, wantRule, label] of mutants) {
    assert.equal(ex.smt_solve_pcbm(262144, 1500, 1024, 4096, flags), 1, `${label} must return SAT`);
    assert.equal(readRes()[1], wantRule, `${label} violated rule mismatch`);
  }

  // 3. Dynamic overflow check: even with clamp enabled, clamping to 3072 B exceeds 2048 B tail reserve -> SAT!
  assert.equal(ex.smt_solve_pcbm(262144, 3072, 1024, 4096, 0x1f), 1, '3072 B clamp must overflow 2048 B tail');
  assert.equal(readRes()[1], 1, 'dynamic overflow must trigger ARENA_MEMORY_BOUNDS');
});

test('public/trace.wasm: classifies all 4 flagship silicon profiles and rejects injected barrier/DMA faults', async () => {
  const ex = await loadWasm('public/trace.wasm');
  const readStats = () => new Uint32Array(ex.memory.buffer, ex.trace_stats_ptr(), 12);

  for (const profileId of [0, 1, 2, 3]) {
    const cnt = ex.trace_load_profile(profileId, 0);
    assert.equal(cnt, 16);
    assert.equal(ex.trace_run_classifier(cnt), 1, `profile ${profileId} clean trace must validate`);
    const st = readStats();
    assert.equal(st[4], 5, `profile ${profileId} final state must be IRQ_ACK (5)`);
    assert.equal(st[5], 0, 'zero barrier violations');
    assert.equal(st[6], 0, 'zero iommu violations');
    assert.ok(st[2] >= 5, 'at least 5 distinct MMIO/IOMMU registers classified');
  }

  // Inject missing barrier before doorbell on ConnectX-7 -> must reject!
  const c1 = ex.trace_load_profile(1, 1);
  assert.equal(ex.trace_run_classifier(c1), 0);
  assert.ok(readStats()[5] >= 1, 'barrier violation must be caught');
  assert.equal(readStats()[4], 6, 'FSM must trap in FAULT (6)');

  // Inject rogue DMA alias into Stage-0 RAM on Intel NVMe -> must reject!
  const c2 = ex.trace_load_profile(2, 2);
  assert.equal(ex.trace_run_classifier(c2), 0);
  assert.ok(readStats()[6] >= 1, 'IOMMU violation must be caught');
  assert.equal(readStats()[4], 6, 'FSM must trap in FAULT (6)');
});

test('src/edge.wasm: validates canonical 72-byte PCBM v1 header + CRC32 and blocks unlocked DMA & bad CRC', async () => {
  const ex = await loadWasm('src/edge.wasm');
  const ptr = ex.scratch_ptr();
  const mem = new Uint8Array(ex.memory.buffer, ptr, 72);
  const dv = new DataView(ex.memory.buffer, ptr, 72);

  const writeHeader = (flags) => {
    mem.fill(0);
    mem.set([0x50, 0x43, 0x42, 0x4d], 0); // PCBM
    dv.setUint32(4, 1, true);
    dv.setUint32(8, 2, true); // AArch64
    dv.setUint32(12, 0, true); // entry_offset
    dv.setUint32(16, 65536, true); // text_size
    dv.setUint32(20, 4096, true); // proof_size
    dv.setUint32(24, 4096, true); // wcet_cycles
    dv.setUint32(28, flags, true); // cap_flags
    dv.setBigUint64(32, 0x80100000n, true); // arena_base
    dv.setBigUint64(40, 0x00040000n, true); // arena_size
    dv.setBigUint64(48, 0x90000000n, true); // mmio_base
    dv.setBigUint64(56, 0x00010000n, true); // mmio_size
    const crc = ex.crc32_ieee(64) >>> 0;
    dv.setUint32(64, crc, true);
    dv.setUint32(68, 0, true);
  };

  writeHeader(3); // DMA + IOMMU_LOCKED
  assert.equal(ex.validate_pcbm_header(32), 1, 'truncated 32-byte header must reject with code 1');
  assert.equal(ex.validate_pcbm_header(72), 0, 'valid 72-byte PCBM must pass');

  writeHeader(2); // DMA WITHOUT IOMMU lock
  assert.equal(ex.validate_pcbm_header(72), 7, 'unlocked DMA must reject with code 7');

  writeHeader(3);
  mem[64] ^= 0xff; // corrupt header CRC32
  assert.equal(ex.validate_pcbm_header(72), 8, 'corrupt CRC must reject with code 8');
});
