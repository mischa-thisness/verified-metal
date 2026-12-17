/**
 * Verified Metal — Pure Single-URL Bare-Metal Cloudflare Worker (with AOT Edge Rust Wasm)
 *
 * Mirrors the `physproof-live` single-URL architecture:
 * - GET /                      -> OLED #000000 Product Showcase + Interactive Rust Wasm Workbench
 *                                 (strict no-unsafe-inline CSP + 103 Early Hints + Accept: text/markdown / json)
 * - GET /?op=validate-pcbm     -> Live AOT `edge.wasm` `.pcbm` header & IEEE CRC32 verifier at the Cloudflare Edge
 * - POST /mcp                  -> Strictly read-only Streamable HTTP Remote MCP Server (JSON-RPC 2.0, open CORS)
 * - GET /llms.txt              -> AI-agent concise architectural briefing
 * - GET /.well-known/agent.json-> A2A Agent discovery manifest
 */

import edgeWasmMod from './edge.wasm';

interface Env {
  ASSETS: Fetcher;
  VM_REPO?: string;
  VM_VERSION?: string;
}

const ASSET_REV = '0.3.0';

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');

const CORS_READONLY: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Mcp-Session-Id',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
};

const EARLY_HINTS = [
  `</app.css?v=${ASSET_REV}>; rel=preload; as=style`,
  '</fonts/google-sans-code-latin.woff2>; rel=preload; as=font; type=font/woff2; crossorigin',
  `</app.js?v=${ASSET_REV}>; rel=preload; as=script; crossorigin=anonymous`,
  '</smt.wasm>; rel=preload; as=fetch; crossorigin=anonymous',
  '</trace.wasm>; rel=preload; as=fetch; crossorigin=anonymous',
].join(', ');

let edgeInstancePromise: Promise<WebAssembly.Instance> | null = null;

function getEdgeInstance(): Promise<WebAssembly.Instance> {
  if (!edgeInstancePromise) {
    edgeInstancePromise = Promise.resolve(new WebAssembly.Instance(edgeWasmMod, {}));
  }
  return edgeInstancePromise;
}

interface EdgeExports {
  memory: WebAssembly.Memory;
  scratch_ptr(): number;
  scratch_cap(): number;
  crc32_ieee(len: number): number;
  validate_pcbm_header(len: number): number;
}

async function runEdgePcbmValidation(
  isaId: number,
  textBytes: number,
  proofBytes: number,
  wcetCycles: number,
  dmaEnabled: boolean,
  iommuLocked: boolean
) {
  const inst = await getEdgeInstance();
  const ex = inst.exports as unknown as EdgeExports;
  const ptr = ex.scratch_ptr();
  const mem = new Uint8Array(ex.memory.buffer, ptr, 72);
  const dv = new DataView(ex.memory.buffer, ptr, 72);
  mem.fill(0);

  mem[0] = 0x50; // 'P'
  mem[1] = 0x43; // 'C'
  mem[2] = 0x42; // 'B'
  mem[3] = 0x4d; // 'M'
  dv.setUint32(4, 1, true);
  dv.setUint32(8, isaId >>> 0, true);
  dv.setUint32(12, 0, true); // entry_offset
  dv.setUint32(16, textBytes >>> 0, true);
  dv.setUint32(20, proofBytes >>> 0, true);
  dv.setUint32(24, wcetCycles >>> 0, true);
  const flags = (iommuLocked ? 1 : 0) | (dmaEnabled ? 2 : 0) | (1 << 4);
  dv.setUint32(28, flags >>> 0, true);
  dv.setBigUint64(32, 0x80100000n, true); // arena_base
  dv.setBigUint64(40, 0x00040000n, true); // arena_size
  dv.setBigUint64(48, 0x90000000n, true); // mmio_base
  dv.setBigUint64(56, 0x00010000n, true); // mmio_size
  const crc = ex.crc32_ieee(64) >>> 0;
  dv.setUint32(64, crc, true);
  dv.setUint32(68, 0, true);

  const code = ex.validate_pcbm_header(72) >>> 0;
  const reasons: Record<number, string> = {
    0: 'VALID_PCBM_V1_ADMITTED',
    1: 'ERR_TRUNCATED_HEADER',
    2: 'ERR_BAD_MAGIC',
    3: 'ERR_UNSUPPORTED_VERSION',
    4: 'ERR_UNKNOWN_ISA_TARGET',
    5: 'ERR_BAD_TEXT_ALIGNMENT_OR_SIZE',
    6: 'ERR_BAD_PROOF_OR_WCET_CAP',
    7: 'ERR_DMA_WITHOUT_IOMMU_LOCK',
    8: 'ERR_CRC32_MISMATCH',
  };
  return {
    admitted: code === 0,
    code,
    verdict: reasons[code] ?? 'ERR_UNKNOWN',
    crc32: `0x${crc.toString(16).padStart(8, '0')}`,
    isa: isaId === 1 ? 'x86_64' : isaId === 2 ? 'AArch64' : isaId === 3 ? 'RV64GC' : 'UNKNOWN',
    text_bytes: textBytes,
    proof_bytes: proofBytes,
    wcet_cycles: wcetCycles,
    dma_enabled: dmaEnabled,
    iommu_locked: iommuLocked,
    engine: 'vm-edge-wasm (#![no_std] AOT Cloudflare Worker)',
  };
}

const LLMS_TXT = `# Verified Metal (v${ASSET_REV})
> Zero-OS intent-to-bare-metal formal state-machine synthesis, Trace2FSM hypervisor MMIO learning, custom Rust Wasm SMT (metal-smt), and Proof-Carrying Bare-Metal (.pcbm) execution targeting the top 90% of existing commercial, consumer, and networking silicon.

## Repository & Architecture
- GitHub: https://github.com/mischa-thisness/verified-metal
- Targets: x86_64 (Intel Core/Xeon, AMD Ryzen/EPYC), AArch64 (Apple Silicon M1-M4, Qualcomm Snapdragon X Elite & 8-series, AWS Graviton 3/4), 100G/400G NICs (NVIDIA ConnectX mlx5, Intel E810, Broadcom ONIE), and RV64GC.
- Three #![no_std] Rust Wasm Cores:
  1. public/smt.wasm   — Clean-room QF_BV Bit-Blaster + CDCL 1-UIP SAT Solver + Independent Linear LRAT/RUP Verifier
  2. public/trace.wasm — Hypervisor .vmt MMIO/DMA Trace Classifier + Mealy FSM / .hcd Synthesizer
  3. src/edge.wasm     — AOT Cloudflare Edge .pcbm Header Validator & IEEE 802.3 CRC32 Core
- Trust Boundary (TRUST.md): Neural synthesis models sit strictly outside the TCB. Only the <2,500 LoC Stage-0 resident monitor + independent LRAT checker + hardware IOMMU (Apple DART / ARM SMMUv3 / Intel VT-d / AMD-Vi) sit inside the TCB.
- Remote MCP (Read-Only, Zero Auth): POST /mcp (tools: vm_overview, vm_hardware_matrix, vm_smt_spec, vm_trace2fsm_plan, vm_trust_boundary)
`;

const OVERVIEW_JSON = {
  name: 'Verified Metal',
  version: ASSET_REV,
  repo: 'https://github.com/mischa-thisness/verified-metal',
  thesis:
    'Collapse the 40M-line legacy OS, driver, runtime, and networking stack on existing commercial and consumer hardware into <256 KB Proof-Carrying Bare-Metal (.pcbm) state machines verified by metal-smt (QF_ABV + LRAT) and governed by a <2,500 LoC Stage-0 monitor.',
  wasm_cores: [
    { name: 'smt.wasm', role: '#![no_std] QF_BV Bit-Blaster + CDCL 1-UIP SAT Solver + Independent LRAT Verifier' },
    { name: 'trace.wasm', role: '#![no_std] Trace2FSM .vmt MMIO/DMA Classifier & Mealy FSM Synthesizer' },
    { name: 'edge.wasm', role: '#![no_std] AOT Cloudflare Worker .pcbm Header Validator & IEEE CRC32' },
  ],
  top_90_hardware_families: [
    'Intel Core/Xeon & AMD Ryzen/EPYC (x86_64 · UEFI PK · EPT/NPT · VT-d/AMD-Vi · AVX-512)',
    'Apple Silicon M1-M4 (AArch64 · bputil + m1n1 EL2 · Stage-2 · Apple DART · NEON/SME)',
    'Qualcomm Snapdragon & ARM64 Cloud/Edge (AArch64 · AVB/UEFI EL2 · ARM SMMUv3 · GICv3 · SVE2)',
    '100G/400G NICs & RV64GC (ConnectX mlx5 · Intel E810 · Broadcom ONIE · Locked NAPOT PMP)',
  ],
  tcb: {
    ai_in_tcb: false,
    stage0_loc_cap: 2500,
    lrat_checker_loc_cap: 500,
    iommu_mandatory_for_dma: true,
    bootrom_exploits_used: false,
  },
};

const MCP_TOOLS = [
  {
    name: 'vm_overview',
    description: 'Return structured architecture summary, stack collapse metrics, and Rust Wasm cores for Verified Metal.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'vm_hardware_matrix',
    description: 'Return Top-90% global hardware target matrix (x86_64, Apple Silicon, Snapdragon/ARM64, 100G/400G NICs, RV64GC).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'vm_smt_spec',
    description: 'Return the custom metal-smt QF_ABV + CDCL + independent LRAT verifier architecture and build plan.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'vm_trace2fsm_plan',
    description: 'Return the custom Trace2FSM automated hypervisor MMIO/DMA trace learning & L* automaton build plan.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'vm_trust_boundary',
    description: 'Return the explicit TCB separation, mandatory IOMMU firewall rules, and owner-boot policy.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
];

async function handleMcp(request: Request): Promise<Response> {
  let body: { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }), {
      status: 400,
      headers: { 'Content-Type': 'application/json', ...CORS_READONLY },
    });
  }

  const id = body.id ?? null;
  const method = body.method ?? '';

  if (method === 'initialize') {
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'verified-metal-mcp', version: ASSET_REV },
        },
      }),
      { headers: { 'Content-Type': 'application/json', ...CORS_READONLY } }
    );
  }

  if (method === 'tools/list') {
    return new Response(JSON.stringify({ jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } }), {
      headers: { 'Content-Type': 'application/json', ...CORS_READONLY },
    });
  }

  if (method === 'tools/call') {
    const name = String((body.params as { name?: string } | undefined)?.name ?? '');
    const payloads: Record<string, unknown> = {
      vm_overview: OVERVIEW_JSON,
      vm_hardware_matrix: {
        coverage_target: 'Top 90%+ of global consumer, cloud server, and 100G/400G networking silicon',
        families: OVERVIEW_JSON.top_90_hardware_families,
        docs_url: 'https://github.com/mischa-thisness/verified-metal/blob/main/docs/HARDWARE_90PCT.md',
      },
      vm_smt_spec: {
        engine: 'metal-smt (crates/vm-smt-wasm -> public/smt.wasm)',
        layers: [
          'Layer 1: #![no_std] CDCL SAT Core (1-UIP learning, non-chronological backjump, VSIDS, RUP/LRAT recording)',
          'Layer 2: QF_BV Tseitin & AIG Bit-Blaster (exact adders, carry-out overflow, unsigned comparators)',
          'Layer 3: Disjoint Capability Array Partitioning (QF_ABV) + Abstract Interval Pre-Pass',
          'Layer 4: Independent <500 LoC Linear LRAT Proof Verifier (inside Stage-0 & browser Wasm)',
        ],
        docs_url: 'https://github.com/mischa-thisness/verified-metal/blob/main/docs/SMT_SOLVER_PLAN.md',
      },
      vm_trace2fsm_plan: {
        engine: 'Trace2FSM (crates/vm-trace-wasm -> public/trace.wasm)',
        phases: [
          'Phase 1: vmt-probe thin trap hypervisor (QEMU TCG/KVM, Apple Silicon EL2 Stage-2/m1n1, x86 VMX EPT / SVM NPT)',
          'Phase 2: Symbolic Register & DMA Ring Classifier (W1C_IRQ, STATUS_POLL, DOORBELL, DMA_RING_BASE, CONFIG_CTRL)',
          'Phase 3: Active Angluin L* Mealy Automaton Learner + Hardware Equivalence Oracle',
          'Phase 4: .hcd Hardware Contract Descriptor Compiler + Live Silicon Conformance Replay',
        ],
        docs_url: 'https://github.com/mischa-thisness/verified-metal/blob/main/docs/TRACE2FSM_PLAN.md',
      },
      vm_trust_boundary: {
        ...OVERVIEW_JSON.tcb,
        docs_url: 'https://github.com/mischa-thisness/verified-metal/blob/main/TRUST.md',
      },
    };
    const data = payloads[name];
    if (!data) {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${name}` } }),
        { status: 400, headers: { 'Content-Type': 'application/json', ...CORS_READONLY } }
      );
    }
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }] },
      }),
      { headers: { 'Content-Type': 'application/json', ...CORS_READONLY } }
    );
  }

  return new Response(
    JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } }),
    { status: 404, headers: { 'Content-Type': 'application/json', ...CORS_READONLY } }
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_READONLY });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if ((path === '/mcp' || (url.hostname === 'mcp.metal.thisness.us' && path === '/')) && request.method === 'POST') {
      return handleMcp(request);
    }

    if (path === '/llms.txt') {
      return new Response(LLMS_TXT, {
        headers: { 'Content-Type': 'text/markdown; charset=utf-8', 'Cache-Control': 'public, max-age=300', ...CORS_READONLY },
      });
    }

    if (path === '/.well-known/agent.json') {
      return new Response(
        JSON.stringify(
          {
            name: 'Verified Metal Observatory & Proof Workbench',
            description: OVERVIEW_JSON.thesis,
            url: url.origin,
            version: ASSET_REV,
            capabilities: { streaming: false, mcp: `${url.origin}/mcp` },
            skills: MCP_TOOLS.map((t) => ({ id: t.name, description: t.description })),
          },
          null,
          2
        ),
        { headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_READONLY } }
      );
    }

    // Pure Single-URL `/` multiplexer
    if (path === '/' || path === '/index.html') {
      const op = url.searchParams.get('op');
      if (op === 'validate-pcbm') {
        const isa = Number(url.searchParams.get('isa') ?? '2');
        const text = Number(url.searchParams.get('text') ?? '65536');
        const proof = Number(url.searchParams.get('proof') ?? '4096');
        const wcet = Number(url.searchParams.get('wcet') ?? '4096');
        const dma = url.searchParams.get('dma') !== '0';
        const iommu = url.searchParams.get('iommu') !== '0';
        const res = await runEdgePcbmValidation(isa, text, proof, wcet, dma, iommu);
        return new Response(JSON.stringify(res, null, 2), {
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...CORS_READONLY },
        });
      }

      const fmt = url.searchParams.get('format');
      const accept = request.headers.get('Accept') ?? '';
      if (fmt === 'md' || (accept.includes('text/markdown') && !accept.includes('text/html'))) {
        return new Response(LLMS_TXT, {
          headers: { 'Content-Type': 'text/markdown; charset=utf-8', 'Vary': 'Accept', ...CORS_READONLY },
        });
      }
      if (fmt === 'json' || (accept.includes('application/json') && !accept.includes('text/html'))) {
        return new Response(JSON.stringify(OVERVIEW_JSON, null, 2), {
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'Vary': 'Accept', ...CORS_READONLY },
        });
      }

      const assetRes = await env.ASSETS.fetch(new Request(new URL('/', url.origin)));
      const headers = new Headers(assetRes.headers);
      headers.set('Content-Type', 'text/html; charset=utf-8');
      headers.set('Content-Security-Policy', CSP_HEADER);
      headers.set('Link', EARLY_HINTS);
      headers.set('X-Content-Type-Options', 'nosniff');
      headers.set('X-Verified-Metal-Edge', 'vm-edge-wasm');
      return new Response(assetRes.body, { status: assetRes.status, headers });
    }

    // Static assets (CSS, JS, Wasm, Fonts, Retina Visuals)
    const assetRes = await env.ASSETS.fetch(request);
    const headers = new Headers(assetRes.headers);
    headers.set('X-Content-Type-Options', 'nosniff');
    if (path.endsWith('.wasm')) {
      headers.set('Content-Type', 'application/wasm');
      headers.set('Cache-Control', 'public, max-age=3600');
    }
    return new Response(assetRes.body, { status: assetRes.status, headers });
  },
};
