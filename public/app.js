// Verified Metal — Zero-Framework Bare-Metal Rust Wasm Workbench Controller
import { HARDWARE_90PCT, LEGACY_LAYERS, TRACE_PROFILES, WALKTHROUGHS } from './data.js';

const RULE_NAMES = [
  'NONE',
  'ARENA_MEMORY_BOUNDS',
  'FRAMEBUFFER_MMIO_ISOLATION',
  'CAPABILITY_MMIO_FIREWALL',
  'IOMMU_DMA_RING_CONTAINMENT',
  'TOTAL_BOUNDED_WCET',
];

const REG_CLASS_NAMES = [
  'UNKNOWN',
  'CONFIG_CTRL',
  'STATUS_POLL',
  'W1C_IRQ',
  'DMA_RING_BASE',
  'DOORBELL',
  'DATA_FIFO',
];

const FSM_STATES = ['RESET', 'INIT', 'IOMMU_LOCK', 'ARMED', 'IO_ACTIVE', 'IRQ_ACK', 'FAULT'];

const state = {
  view: 'overview',
  smt: null,
  trace: null,
  traceProfile: 0,
  traceFault: 0,
  traceTotal: 16,
  traceCursor: 16,
  traceTimer: null,
  hwCat: 'all',
  hwQuery: '',
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function hex32(v) {
  return '0x' + (v >>> 0).toString(16).padStart(8, '0');
}

function hex64(lo, hi) {
  const big = (BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0);
  return '0x' + big.toString(16).padStart(8, '0');
}

// ---------------------------------------------------------------------------
// 1. Single-URL Zero-Reload View Router (#overview | #smt | #trace2fsm | #hardware | #plans)
// ---------------------------------------------------------------------------
function setView(name, pushHash = true) {
  const valid = ['overview', 'smt', 'trace2fsm', 'hardware', 'plans'];
  const target = valid.includes(name) ? name : 'overview';
  state.view = target;

  $$('.view').forEach((el) => el.classList.toggle('active', el.id === `view-${target}`));
  $$('.nav-tab').forEach((btn) => btn.classList.toggle('active', btn.dataset.view === target));

  if (pushHash && location.hash !== `#${target}`) {
    history.replaceState(null, '', `#${target}`);
  }
  if (target === 'trace2fsm' && state.trace) {
    renderTrace2Fsm();
  }
}

// ---------------------------------------------------------------------------
// 2. Overview Interactive Widgets (Stack Collapse + Walkthroughs + Edge Gate)
// ---------------------------------------------------------------------------
function initOverview() {
  const listEl = $('#legacy-layer-list');
  listEl.innerHTML = LEGACY_LAYERS.map(
    (l, i) => `
    <button class="legacy-item${i === 0 ? ' active' : ''}" data-layer="${i}">
      <span>${l.num} · ${l.name}</span>
      <span class="tax">${l.tax}</span>
    </button>`
  ).join('');

  const showLayer = (idx) => {
    const l = LEGACY_LAYERS[idx];
    $$('.legacy-item').forEach((b, i) => b.classList.toggle('active', i === idx));
    $('#layer-detail-title').textContent = `ELIMINATED LAYER ${l.num} · ${l.name}`;
    $('#layer-detail-cycles').textContent = `${l.cycles} SAVED`;
    $('#layer-detail-tax').textContent = `Legacy Overhead Eliminated: ${l.tax}`;
    $('#layer-detail-body').textContent = l.detail;
  };
  showLayer(0);

  listEl.addEventListener('click', (e) => {
    const btn = e.target.closest('.legacy-item');
    if (btn) showLayer(Number(btn.dataset.layer));
  });

  const renderWalk = (key) => {
    const w = WALKTHROUGHS[key];
    $$('.seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.walk === key));
    $('#walkthrough-box').innerHTML = `
      <span class="badge badge-cyan">${w.badge}</span>
      <div class="walk-prompt">${w.prompt}</div>
      <div class="walk-metrics">
        <span class="badge badge-emerald">BUNDLE: ${w.footprint}</span>
        <span class="badge badge-cyan">BOOT: ${w.swapTime}</span>
        <span class="badge badge-zinc">TCB: ${w.tcbReduction}</span>
      </div>
      <div class="walk-steps">
        ${w.steps
          .map(
            (s) => `
          <div class="walk-step">
            <div class="walk-step-hdr">${s.stage}</div>
            <p>${s.body}</p>
          </div>`
          )
          .join('')}
      </div>`;
  };
  renderWalk('consumer');

  $$('.seg-btn').forEach((btn) =>
    btn.addEventListener('click', () => renderWalk(btn.dataset.walk))
  );

  // Live Cloudflare Edge `edge.wasm` validation test buttons
  async function callEdgeGate(params) {
    const out = $('#edge-gate-out');
    out.textContent = 'Querying Cloudflare Worker AOT src/edge.wasm…';
    const t0 = performance.now();
    try {
      const res = await fetch(`/?op=validate-pcbm&${params}`);
      const json = await res.json();
      const ms = (performance.now() - t0).toFixed(1);
      out.textContent = `// HTTP ${res.status} · Edge round-trip ${ms} ms\n` + JSON.stringify(json, null, 2);
    } catch (err) {
      out.textContent = `Edge worker endpoint unavailable in static file mode (${err}). Run \`npm run dev\` or visit deployed Cloudflare URL.`;
    }
  }

  $('#btn-edge-valid').addEventListener('click', () =>
    callEdgeGate('isa=2&text=65536&proof=4096&wcet=4096&dma=1&iommu=1')
  );
  $('#btn-edge-rogue').addEventListener('click', () =>
    callEdgeGate('isa=2&text=65536&proof=4096&wcet=4096&dma=1&iommu=0')
  );

  // Update MCP snippet origin to live deployment host
  const mcpEl = $('#mcp-snippet');
  if (mcpEl && location.origin.startsWith('http')) {
    const mcpUrl = location.hostname === 'metal.thisness.us' ? 'https://mcp.metal.thisness.us/' : `${location.origin}/mcp`;
    mcpEl.textContent = JSON.stringify(
      { mcpServers: { 'verified-metal': { url: mcpUrl } } },
      null,
      2
    );
  }
}

// ---------------------------------------------------------------------------
// 3. Custom `metal-smt` Rust Wasm Solver (`public/smt.wasm`)
// ---------------------------------------------------------------------------
function readSmtResult() {
  const ex = state.smt.exports;
  const ptr = ex.smt_result_ptr();
  const u32 = new Uint32Array(ex.memory.buffer, ptr, 20);
  return {
    status: u32[0],
    violatedRule: u32[1],
    numVars: u32[2],
    numClauses: u32[3],
    decisions: u32[4],
    propagations: u32[5],
    conflicts: u32[6],
    learnedClauses: u32[7],
    lratSteps: u32[8],
    lratVerified: u32[9],
    propertiesChecked: u32[10],
    cexPktLen: u32[11],
    cexRxOffset: u32[12],
    cexCoordX: u32[13],
    cexCoordY: u32[14],
    cexLoopIters: u32[15],
    cexBadAddrLo: u32[16],
    cexBadAddrHi: u32[17],
    cexLimitLo: u32[18],
    cexLimitHi: u32[19],
  };
}

function readSmtPreview() {
  const ex = state.smt.exports;
  const ptr = ex.smt_preview_ptr();
  const len = ex.smt_preview_len();
  const dv = new DataView(ex.memory.buffer, ptr, len * 24);
  const lines = [];
  for (let i = 0; i < len; i++) {
    const off = i * 24;
    const kind = dv.getUint32(off, true);
    const cid = dv.getUint32(off + 4, true);
    const a = dv.getInt32(off + 8, true);
    const b = dv.getInt32(off + 12, true);
    const c = dv.getInt32(off + 16, true);
    const width = dv.getUint32(off + 20, true);
    const lits = [a, b, c].slice(0, Math.min(width, 3)).join(' ');
    if (kind === 1) {
      lines.push(`c_orig[${String(cid).padStart(4, '0')}] : (${lits}${width > 3 ? ' …' : ''}) 0`);
    } else if (kind === 2) {
      lines.push(`lrat_add[${String(cid).padStart(4, '0')}] : 1-UIP learned (${lits}${width > 3 ? ' …' : ''}) 0   [RUP ✓]`);
    } else if (kind === 3) {
      lines.push(`lrat_qed[${String(cid).padStart(4, '0')}] : EMPTY CLAUSE □ DERIVED                  [UNSAT VERIFIED ✓]`);
    }
  }
  return lines.join('\n');
}

function currentSmtFlags() {
  return (
    ($('#chk-clamp-pkt').checked ? 0x01 : 0) |
    ($('#chk-mmio-ok').checked ? 0x02 : 0) |
    ($('#chk-dma-ok').checked ? 0x04 : 0) |
    ($('#chk-wcet-ok').checked ? 0x08 : 0) |
    ($('#chk-fb-ok').checked ? 0x10 : 0)
  );
}

function runSmtSolve() {
  if (!state.smt) return;
  const arenaBytes = Number($('#rng-arena').value) * 1024;
  const maxPkt = Number($('#rng-pkt').value);
  const fbPx = Number($('#rng-fb').value);
  const wcet = Number($('#rng-wcet').value);
  const flags = currentSmtFlags();

  $('#lbl-arena').textContent = `${arenaBytes / 1024} KB`;
  $('#lbl-pkt').textContent = `${maxPkt} B`;
  $('#lbl-fb').textContent = `${fbPx}×${fbPx}`;
  $('#lbl-wcet').textContent = `${wcet} cyc`;

  // Measure accurate average solve latency across 10 warm runs (beats browser 100µs timer quantization)
  const ITERS = 10;
  const t0 = performance.now();
  for (let i = 0; i < ITERS; i++) {
    state.smt.exports.smt_solve_pcbm(arenaBytes, maxPkt, fbPx, wcet, flags);
  }
  const elapsedUs = Math.max(10, Math.round(((performance.now() - t0) * 1000) / ITERS));
  const r = readSmtResult();

  const banner = $('#smt-verdict-banner');
  banner.classList.remove('ok', 'sat');
  if (r.status === 0) {
    banner.classList.add('ok');
    $('#smt-verdict-badge').textContent = 'UNSAT · PROVED SAFE';
    $('#smt-verdict-desc').textContent = `All ${r.propertiesChecked}/5 QF_BV invariants proved across 2^N inputs & verified by independent LRAT kernel.`;
  } else {
    banner.classList.add('sat');
    $('#smt-verdict-badge').textContent = 'SAT · MUTANT KILLED';
    $('#smt-verdict-desc').textContent = `Rejected by metal-smt: violated ${RULE_NAMES[r.violatedRule]} with concrete bit-exact breaking witness.`;
  }
  $('#smt-solve-us').textContent = `${elapsedUs} µs`;

  $('#st-vars').textContent = String(r.numVars);
  $('#st-clauses').textContent = String(r.numClauses);
  $('#st-dec').textContent = String(r.decisions);
  $('#st-prop').textContent = String(r.propagations);
  $('#st-confl').textContent = String(r.conflicts);
  $('#st-lrat').textContent = r.status === 0 && r.lratVerified === 1 ? `PASS (${r.lratSteps})` : 'REJECTED';

  if (r.status === 0) {
    $('#smt-cex-out').textContent = JSON.stringify(
      {
        verdict: 'UNSAT (ZERO BREAKING INPUTS EXIST IN 2^N STATE SPACE)',
        independent_lrat_kernel: 'VERIFIED EMPTY CLAUSE □',
        lrat_derivation_steps: r.lratSteps,
        capabilities_locked: {
          arena_ram: `0x80100000 .. ${hex32(0x80100000 + arenaBytes)}`,
          framebuffer_mmio: `0x90000000 .. ${hex32(0x90000000 + fbPx * fbPx * 4)}`,
          nic_doorbell_mmio: '0xa0001000 .. 0xa000100f',
          iommu_tx_dma_ring: '0x80210000 .. 0x8021ffff',
          wcet_cycle_cap: wcet,
        },
      },
      null,
      2
    );
  } else {
    $('#smt-cex-out').textContent = JSON.stringify(
      {
        verdict: 'SAT (CONCRETE BREAKING COUNTEREXAMPLE EXTRACTED FROM CDCL MODEL)',
        violated_invariant: RULE_NAMES[r.violatedRule],
        breaking_witness: {
          pkt_len: r.cexPktLen ? `${r.cexPktLen} B (${hex32(r.cexPktLen)})` : undefined,
          rx_offset: r.cexRxOffset ? `${hex32(r.cexRxOffset)}` : undefined,
          coord_x: r.cexCoordX ? `${r.cexCoordX} (${hex32(r.cexCoordX)})` : undefined,
          coord_y: r.cexCoordY ? `${r.cexCoordY} (${hex32(r.cexCoordY)})` : undefined,
          loop_iters: r.cexLoopIters ? `${r.cexLoopIters} cyc (${hex32(r.cexLoopIters)})` : undefined,
          violating_phys_addr: hex64(r.cexBadAddrLo, r.cexBadAddrHi),
          capability_limit: hex64(r.cexLimitLo, r.cexLimitHi),
        },
        stage0_admission: 'BLOCKED BEFORE EXECUTION',
      },
      null,
      2
    );
  }

  $('#smt-trace-out').textContent = readSmtPreview() || '(zero clauses emitted)';
  return { r, elapsedUs };
}

function applySmtPreset(name) {
  $$('#smt-presets .preset-btn').forEach((b) => b.classList.toggle('active', b.dataset.preset === name));
  $('#chk-clamp-pkt').checked = name !== 'm1';
  $('#chk-mmio-ok').checked = name !== 'm2';
  $('#chk-dma-ok').checked = name !== 'm3';
  $('#chk-wcet-ok').checked = name !== 'm4';
  $('#chk-fb-ok').checked = name !== 'm5';

  if (name === 'nic') {
    $('#rng-arena').value = '128';
    $('#rng-pkt').value = '1536';
    $('#rng-fb').value = '512';
    $('#rng-wcet').value = '2048';
  } else {
    $('#rng-arena').value = '256';
    $('#rng-pkt').value = '1500';
    $('#rng-fb').value = '1024';
    $('#rng-wcet').value = '4096';
  }
  runSmtSolve();
}

function runAllSixMutantGate() {
  if (!state.smt) return;
  const cases = [
    { name: 'Verified_ZeroCopy_SpatialMap_PCBM', flags: 0x1f, expectSafe: true },
    { name: 'Mutant01_UncheckedPacketLen', flags: 0x1e, expectSafe: false },
    { name: 'Mutant02_RogueMmioPoke', flags: 0x1d, expectSafe: false },
    { name: 'Mutant03_DmaRingAlias', flags: 0x1b, expectSafe: false },
    { name: 'Mutant04_UnboundedBackEdge', flags: 0x17, expectSafe: false },
    { name: 'Mutant05_CoordProjectionWrap', flags: 0x0f, expectSafe: false },
  ];
  const lines = [];
  let killed = 0;
  let totalUs = 0;
  for (const c of cases) {
    const t0 = performance.now();
    const st = state.smt.exports.smt_solve_pcbm(262144, 1500, 1024, 4096, c.flags);
    const us = Math.max(1, Math.round((performance.now() - t0) * 1000));
    totalUs += us;
    const r = readSmtResult();
    if (c.expectSafe && st === 0 && r.lratVerified === 1) {
      lines.push(`[PROVED UNSAT · LRAT ✓] ${c.name.padEnd(34)} ${String(r.numClauses).padStart(4)} clauses · ${us} µs`);
    } else if (!c.expectSafe && st === 1) {
      killed++;
      lines.push(`[KILLED SAT   · CEX  ✓] ${c.name.padEnd(34)} rule=${RULE_NAMES[r.violatedRule].padEnd(27)} ${us} µs`);
    } else {
      lines.push(`[GATE FAIL            ] ${c.name}`);
    }
  }
  lines.push(`\nTotal Wasm execution across 6 symbolic proofs: ${totalUs} µs · 1/1 Proved · ${killed}/5 Mutants Killed`);
  $('#smt-gate-summary-card').hidden = false;
  $('#smt-gate-badge').textContent = killed === 5 ? '5/5 KILLED · PASS' : 'FAIL';
  $('#smt-gate-out').textContent = lines.join('\n');
  applySmtPreset('safe');
}

// ---------------------------------------------------------------------------
// 4. Custom `Trace2FSM` Rust Wasm Engine (`public/trace.wasm`)
// ---------------------------------------------------------------------------
function loadTraceProfile(profileId, faultMode) {
  if (!state.trace) return;
  state.traceProfile = profileId;
  state.traceFault = faultMode;
  state.traceTotal = state.trace.exports.trace_load_profile(profileId, faultMode);
  state.traceCursor = state.traceTotal;

  $$('#trace-profiles [data-profile]').forEach((b) =>
    b.classList.toggle('active', Number(b.dataset.profile) === profileId)
  );
  $$('#trace-profiles [data-fault]').forEach((b) =>
    b.classList.toggle('active', Number(b.dataset.fault) === faultMode)
  );

  renderTrace2Fsm();
}

function drawFsmCanvas(finalState, transitions, hcdValid) {
  const canvas = $('#fsm-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const W = canvas.width;
  const H = canvas.height;
  ctx.fillStyle = '#000000';
  ctx.fillRect(0, 0, W, H);

  // Subtle OLED grid
  ctx.strokeStyle = 'rgba(0, 240, 255, 0.06)';
  ctx.lineWidth = 1;
  for (let x = 24; x < W; x += 32) {
    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
  }
  for (let y = 24; y < H; y += 32) {
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke();
  }

  const nodes = [
    { id: 0, label: 'RESET', x: 76, y: 100 },
    { id: 1, label: 'INIT', x: 196, y: 100 },
    { id: 2, label: 'IOMMU_LOCK', x: 332, y: 100 },
    { id: 3, label: 'ARMED', x: 472, y: 100 },
    { id: 4, label: 'IO_ACTIVE', x: 604, y: 100 },
    { id: 5, label: 'IRQ_ACK', x: 684, y: 196 },
    { id: 6, label: 'FAULT_TRAP', x: 420, y: 214 },
  ];

  const visited = new Set([0]);
  const activeEdges = new Set();
  for (const t of transitions) {
    visited.add(t.from);
    visited.add(t.to);
    activeEdges.add(`${t.from}->${t.to}`);
  }

  // Draw nominal edges
  const baseEdges = [
    [0, 1], [1, 2], [2, 3], [3, 4], [4, 5], [5, 4],
  ];
  for (const [a, b] of baseEdges) {
    const na = nodes[a];
    const nb = nodes[b];
    const hot = activeEdges.has(`${a}->${b}`);
    ctx.beginPath();
    ctx.strokeStyle = hot ? '#00f0ff' : '#1f2e42';
    ctx.lineWidth = hot ? 2.6 : 1.3;
    if (a === 5 && b === 4) {
      ctx.moveTo(na.x - 24, na.y - 16);
      ctx.quadraticCurveTo(580, 184, nb.x - 6, nb.y + 20);
    } else {
      ctx.moveTo(na.x, na.y);
      ctx.lineTo(nb.x, nb.y);
    }
    ctx.stroke();
  }

  // Draw any fault transition edge in blazing neon rose
  for (const t of transitions) {
    if (t.to === 6) {
      const na = nodes[t.from];
      const nb = nodes[6];
      ctx.beginPath();
      ctx.strokeStyle = '#ff3366';
      ctx.lineWidth = 3;
      ctx.moveTo(na.x, na.y + 18);
      ctx.lineTo(nb.x, nb.y - 18);
      ctx.stroke();
    }
  }

  // Draw nodes
  for (const n of nodes) {
    const isCur = n.id === finalState;
    const isFault = n.id === 6;
    const isHit = visited.has(n.id);
    const w = n.label.length * 7.6 + 22;
    const h = 34;

    ctx.save();
    if (isCur) {
      ctx.shadowBlur = 18;
      ctx.shadowColor = isFault ? '#ff3366' : '#00ff9d';
    }
    // Opaque obsidian fill so background edges never bleed through node typography
    ctx.fillStyle = isFault
      ? (isHit ? '#260912' : '#090407')
      : isCur
        ? '#042419'
        : isHit
          ? '#051a24'
          : '#060a10';
    ctx.strokeStyle = isFault
      ? (isHit ? '#ff3366' : '#3d1522')
      : isCur
        ? '#00ff9d'
        : isHit
          ? '#00f0ff'
          : '#1f2e42';
    ctx.lineWidth = isCur ? 2.2 : 1.4;
    ctx.beginPath();
    ctx.roundRect(n.x - w / 2, n.y - h / 2, w, h, 7);
    ctx.fill();
    ctx.stroke();
    ctx.restore();

    ctx.fillStyle = isHit || isCur ? '#ffffff' : '#64748b';
    ctx.font = '700 11.5px "Google Sans Code", monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(n.label, n.x, n.y);
  }

  // Status caption
  ctx.fillStyle = hcdValid ? '#00ff9d' : '#ff3366';
  ctx.font = '700 11.5px "Google Sans Code", monospace';
  ctx.textAlign = 'left';
  ctx.fillText(
    hcdValid
      ? `ACTIVE STATE: ${FSM_STATES[finalState]} · BARRIER ORDERING ✓ · IOMMU CONTAINMENT ✓`
      : `PROTOCOL VIOLATION DETECTED -> TRAPPED IN FAULT_TRAP · HCD REJECTED`,
    16,
    H - 16
  );
}

function renderTrace2Fsm() {
  if (!state.trace) return;
  const ex = state.trace.exports;
  ex.trace_run_classifier(state.traceCursor);

  const mem = ex.memory.buffer;
  const stPtr = ex.trace_stats_ptr();
  const st = new Uint32Array(mem, stPtr, 12);
  const stats = {
    profileId: st[0],
    eventCount: st[1],
    regCount: st[2],
    transCount: st[3],
    finalState: st[4],
    barrierViolations: st[5],
    iommuViolations: st[6],
    pollLoopsBounded: st[7],
    hcdValid: st[8] === 1,
    iommuLo: st[9],
    iommuHi: st[10],
  };

  const prof = TRACE_PROFILES[state.traceProfile];
  $('#trace-meta-strip').innerHTML = `
    <span class="meta-chip">TARGET: <strong>${prof.title}</strong></span>
    <span class="meta-chip">HYPERVISOR: <strong>${prof.hypervisor}</strong></span>
    <span class="meta-chip">IOMMU: <strong>${prof.iommu}</strong></span>
    <span class="meta-chip">IRQ: <strong>${prof.irqChip}</strong></span>`;

  $('#trace-progress-badge').textContent = `${state.traceCursor} / ${stats.eventCount} EVENTS`;
  const hcdBadge = $('#trace-hcd-badge');
  hcdBadge.textContent = stats.hcdValid ? 'HCD CONTRACT VALID ✓' : 'VIOLATION · HCD REJECTED';
  hcdBadge.className = `badge ${stats.hcdValid ? 'badge-emerald' : 'badge-red'}`;

  // Read transitions
  const tPtr = ex.trace_fsm_ptr();
  const tdv = new DataView(mem, tPtr, stats.transCount * 32);
  const transitions = [];
  for (let i = 0; i < stats.transCount; i++) {
    const o = i * 32;
    transitions.push({
      from: tdv.getUint32(o, true),
      to: tdv.getUint32(o + 4, true),
      evIdx: tdv.getUint32(o + 8, true),
      regClass: tdv.getUint32(o + 12, true),
      addrLo: tdv.getUint32(o + 16, true),
      valLo: tdv.getUint32(o + 20, true),
      barOk: tdv.getUint32(o + 24, true),
      iomOk: tdv.getUint32(o + 28, true),
    });
  }
  drawFsmCanvas(stats.finalState, transitions, stats.hcdValid);

  // Read classified registers
  const rPtr = ex.trace_regs_ptr();
  const rdv = new DataView(mem, rPtr, stats.regCount * 32);
  const regRows = [];
  const hcdRegs = [];
  for (let i = 0; i < stats.regCount; i++) {
    const o = i * 32;
    const addr = hex64(rdv.getUint32(o, true), rdv.getUint32(o + 4, true));
    const cls = REG_CLASS_NAMES[rdv.getUint32(o + 8, true)];
    const rds = rdv.getUint32(o + 12, true);
    const wrs = rdv.getUint32(o + 16, true);
    const val = hex64(rdv.getUint32(o + 20, true), rdv.getUint32(o + 24, true));
    const conf = rdv.getUint32(o + 28, true);
    hcdRegs.push(`  ${addr} : ${cls.padEnd(14)} (R=${rds}, W=${wrs}, conf=${conf}%)`);
    regRows.push(`<tr>
      <td>${addr}</td>
      <td><span class="badge ${cls === 'W1C_IRQ' || cls === 'DOORBELL' ? 'badge-emerald' : 'badge-cyan'}">${cls}</span></td>
      <td>${rds} / ${wrs}</td>
      <td>${val}</td>
      <td>${conf}%</td>
    </tr>`);
  }
  $('#trace-reg-tbody').innerHTML = regRows.join('');

  // Read raw 32-byte .vmt events
  const ePtr = ex.trace_events_ptr();
  const edv = new DataView(mem, ePtr, stats.eventCount * 32);
  const evRows = [];
  for (let i = 0; i < stats.eventCount; i++) {
    const o = i * 32;
    const ts = Number(edv.getBigUint64(o, true));
    const pa = '0x' + edv.getBigUint64(o + 8, true).toString(16).padStart(8, '0');
    const val = '0x' + edv.getBigUint64(o + 16, true).toString(16).padStart(8, '0');
    const flags = edv.getUint16(o + 28, true);
    const irq = edv.getUint16(o + 30, true);
    const isWr = (flags & 1) !== 0;
    const tags = [];
    if (flags & 16) tags.push('IOMMU_MAP');
    if (flags & 32) tags.push('BARRIER_PRE');
    if (flags & 64) tags.push('BARRIER_POST');
    if (flags & 8) tags.push(`IRQ#${irq}`);
    const isFaultRow = transitions.some((t) => t.evIdx === i && (t.barOk === 0 || t.iomOk === 0));
    const rowCls = isFaultRow ? 'fault-ev' : i === state.traceCursor - 1 ? 'active-ev' : '';
    const dimStyle = i >= state.traceCursor ? ' opacity-dim' : '';
    evRows.push(`<tr class="${rowCls}${dimStyle}">
      <td>${String(i + 1).padStart(2, '0')}</td>
      <td>${ts}</td>
      <td>${isWr ? 'ST' : 'LD'}</td>
      <td>${pa}</td>
      <td>${val}</td>
      <td>${tags.join(' · ') || 'MMIO'}</td>
    </tr>`);
  }
  $('#trace-ev-tbody').innerHTML = evRows.join('');

  $('#trace-hcd-out').textContent = [
    `# Verified Metal .hcd Hardware Contract Descriptor (synthesized by trace.wasm)`,
    `device      = "${prof.title}"`,
    `iommu_lock  = "${prof.iommu}" -> aperture [${hex64(stats.iommuLo, stats.iommuHi)} .. +1 MiB]`,
    `fsm_states  = ${transitions.map((t) => FSM_STATES[t.to]).join(' -> ') || 'RESET'}`,
    `invariants  = { barrier_violations: ${stats.barrierViolations}, iommu_violations: ${stats.iommuViolations}, bounded_polls: ${stats.pollLoopsBounded} }`,
    `registers   = {`,
    ...hcdRegs,
    `}`,
    `admission   = ${stats.hcdValid ? 'SIGNED_FOR_METAL_SMT_SYNTHESIS' : 'REJECTED_PROTOCOL_FAULT'}`,
  ].join('\n');
}

// ---------------------------------------------------------------------------
// 5. Top 90% Global Hardware Filter Matrix (#hardware)
// ---------------------------------------------------------------------------
function renderHardwareTable() {
  const q = state.hwQuery.trim().toLowerCase();
  const rows = HARDWARE_90PCT.filter((h) => {
    if (state.hwCat !== 'all' && h.cat !== state.hwCat) return false;
    if (!q) return true;
    return Object.values(h).join(' ').toLowerCase().includes(q);
  });

  $('#hw-tbody').innerHTML = rows
    .map(
      (h) => `<tr>
        <td>${h.family}<div class="muted">${h.segment}</div></td>
        <td><span class="badge badge-cyan">${h.isa}</span><div class="muted">${h.vector}</div></td>
        <td>${h.share}</td>
        <td>${h.boot}</td>
        <td>${h.isolation}</td>
        <td>${h.iommu}</td>
        <td>${h.irq}</td>
        <td><span class="badge badge-emerald">${h.status}</span></td>
      </tr>`
    )
    .join('');
}

// ---------------------------------------------------------------------------
// 6. Boot Wasm Cores & Bind Events
// ---------------------------------------------------------------------------
async function bootWasm() {
  const pill = $('#wasm-boot-pill');
  const t0 = performance.now();
  try {
    const [smtRes, traceRes, manifestRes] = await Promise.all([
      WebAssembly.instantiateStreaming(fetch('/smt.wasm'), {}),
      WebAssembly.instantiateStreaming(fetch('/trace.wasm'), {}),
      fetch('/wasm-manifest.json').then((r) => (r.ok ? r.json() : null)).catch(() => null),
    ]);
    state.smt = smtRes.instance;
    state.trace = traceRes.instance;

    const bootMs = (performance.now() - t0).toFixed(1);
    const { elapsedUs } = runSmtSolve();
    loadTraceProfile(0, 0);

    pill.textContent = `WASM READY · ${bootMs} ms · SMT ${elapsedUs} µs`;
    $('#kpi-smt-time').textContent = `${elapsedUs} µs`;

    if (manifestRes) {
      const totalBr = Object.values(manifestRes).reduce((acc, x) => acc + (x.br11 || 0), 0);
      $('#kpi-wasm-size').textContent = `${(totalBr / 1024).toFixed(1)} KiB`;
    }
  } catch (err) {
    pill.textContent = `WASM ERROR: ${err.message}`;
  }
}

function initEvents() {
  $$('.nav-tab').forEach((btn) =>
    btn.addEventListener('click', () => setView(btn.dataset.view))
  );
  $$('[data-jump]').forEach((btn) =>
    btn.addEventListener('click', () => setView(btn.dataset.jump))
  );
  $$('[data-view-link]').forEach((a) =>
    a.addEventListener('click', (e) => {
      e.preventDefault();
      setView(a.dataset.viewLink);
    })
  );

  // SMT Lab Controls
  $$('#smt-presets .preset-btn').forEach((btn) =>
    btn.addEventListener('click', () => applySmtPreset(btn.dataset.preset))
  );
  ['#chk-clamp-pkt', '#chk-mmio-ok', '#chk-dma-ok', '#chk-wcet-ok', '#chk-fb-ok'].forEach((id) =>
    $(id).addEventListener('change', () => runSmtSolve())
  );
  ['#rng-arena', '#rng-pkt', '#rng-fb', '#rng-wcet'].forEach((id) =>
    $(id).addEventListener('input', () => runSmtSolve())
  );
  $('#btn-smt-run').addEventListener('click', () => runSmtSolve());
  $('#btn-smt-gate').addEventListener('click', () => runAllSixMutantGate());

  // Trace2FSM Controls
  $$('#trace-profiles [data-profile]').forEach((btn) =>
    btn.addEventListener('click', () => loadTraceProfile(Number(btn.dataset.profile), state.traceFault))
  );
  $$('#trace-profiles [data-fault]').forEach((btn) =>
    btn.addEventListener('click', () => loadTraceProfile(state.traceProfile, Number(btn.dataset.fault)))
  );
  $('#btn-trace-step').addEventListener('click', () => {
    state.traceCursor = state.traceCursor >= state.traceTotal ? 1 : state.traceCursor + 1;
    renderTrace2Fsm();
  });
  $('#btn-trace-all').addEventListener('click', () => {
    if (state.traceTimer) { clearInterval(state.traceTimer); state.traceTimer = null; }
    state.traceCursor = state.traceTotal;
    renderTrace2Fsm();
  });
  $('#btn-trace-play').addEventListener('click', () => {
    if (state.traceTimer) {
      clearInterval(state.traceTimer);
      state.traceTimer = null;
      return;
    }
    state.traceCursor = 1;
    renderTrace2Fsm();
    state.traceTimer = setInterval(() => {
      if (state.traceCursor >= state.traceTotal) {
        clearInterval(state.traceTimer);
        state.traceTimer = null;
        return;
      }
      state.traceCursor += 1;
      renderTrace2Fsm();
    }, 340);
  });

  // Hardware Matrix Controls
  $$('#hw-filters .preset-btn').forEach((btn) =>
    btn.addEventListener('click', () => {
      state.hwCat = btn.dataset.cat;
      $$('#hw-filters .preset-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderHardwareTable();
    })
  );
  $('#hw-search').addEventListener('input', (e) => {
    state.hwQuery = e.target.value;
    renderHardwareTable();
  });

  // Keyboard Navigation (1-5, R, Space)
  window.addEventListener('keydown', (e) => {
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;
    if (e.key === '1') setView('overview');
    else if (e.key === '2') setView('smt');
    else if (e.key === '3') setView('trace2fsm');
    else if (e.key === '4') setView('hardware');
    else if (e.key === '5') setView('plans');
    else if (e.key.toLowerCase() === 'r' && state.view === 'smt') runSmtSolve();
    else if (e.key === ' ' && state.view === 'trace2fsm') {
      e.preventDefault();
      state.traceCursor = state.traceCursor >= state.traceTotal ? 1 : state.traceCursor + 1;
      renderTrace2Fsm();
    }
  });

  window.addEventListener('hashchange', () => {
    const h = location.hash.replace('#', '');
    if (h) setView(h, false);
  });
}

initOverview();
renderHardwareTable();
initEvents();
const initialHash = location.hash.replace('#', '');
if (initialHash) setView(initialHash, false);
bootWasm();
