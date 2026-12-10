# Changelog

All notable changes to **Verified Metal** (`mischa-thisness/verified-metal`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-09

### Added
- **Three Clean-Room `#![no_std]` Rust → WebAssembly (`+simd128`) Cores (`8.9 KiB` Brotli-11 total):**
  - `crates/vm-smt-wasm/` (`public/smt.wasm`, `26,981 B` raw / `6,511 B` Br-11): Real `QF_BV` Bit-Blaster + CDCL 1-UIP SAT solver + independent linear-time `LRAT`/RUP proof verifier proving safe `.pcbm` bounds `UNSAT` and killing 5/5 adversarial mutants + dynamic overflows in `< 1 ms`.
  - `crates/vm-trace-wasm/` (`public/trace.wasm`, `5,458 B` raw / `2,118 B` Br-11): 32-byte `.vmt` hypervisor MMIO/DMA trace classifier (`W1C_IRQ`, `STATUS_POLL`, `DOORBELL`, `DMA_RING_BASE`, `CONFIG_CTRL`) + Mealy FSM inductor across Apple Silicon M4 `DCP`+`DART`, NVIDIA ConnectX-7 100GbE `mlx5`, Intel PCIe Gen5 `NVMe`, and Snapdragon X Elite `MDSS`+`SMMUv3`.
  - `crates/vm-edge-wasm/` (`src/edge.wasm`, `569 B` raw / `450 B` Br-11): AOT Cloudflare Worker `.pcbm` v1 header validator, IEEE 802.3 CRC32 checker, and mandatory DMA-requires-IOMMU-lock admission gate.
- **Zero-Framework `#000000` OLED-Neon Product Page & 5-View Proof Workbench (`public/`, `src/worker.ts`, `wrangler.jsonc`):** Built on the exact `physproof-live` single-URL Cloudflare Workers architecture (strict no-`unsafe-inline` CSP, `103 Early Hints`, `Accept: text/markdown`/`json` content negotiation, `/llms.txt`, `/.well-known/agent.json`, and strictly read-only Remote MCP on `POST /mcp`).
- **Custom Engineering Plans & Global Hardware Matrix:** Added [`docs/TRACE2FSM_PLAN.md`](docs/TRACE2FSM_PLAN.md), [`docs/SMT_SOLVER_PLAN.md`](docs/SMT_SOLVER_PLAN.md), and [`docs/HARDWARE_90PCT.md`](docs/HARDWARE_90PCT.md) covering >90% of global consumer, cloud server, and 100G/400G networking silicon.
- **WebGL2 Raymarched 3D Neon-Glass Hero & Live Workbench Showcases (`docs/assets/`):** Replaced wireframe hero with a 2x-supersampled WebGL2 raymarched electric-cyan & emerald plasma-tube + smoked-obsidian silicon sculpture (`hero-banner.png`, `social-preview.png`) plus real live captures (`showcase-overview.png`, `showcase-workbench.png`).
- **Automated Wasm Core & Rust CI Gate (`tests/wasm_cores.test.mjs`, `.github/workflows/ci.yml`):** Full CI verification across Rust unit tests, `wasm32-unknown-unknown` builds, TypeScript Worker typechecking, Node.js Wasm execution tests, and Python Z3/builtin symbolic mutant tests.

## [0.1.0] - 2026-12-09

### Added
- Initial Verified Metal architectural manifesto (`README.md`, `docs/ARCHITECTURE.md`), hardware & epistemic trust ledger (`TRUST.md`), reference Python `QF_BV` symbolic verifier & 5/5 mutant gate (`scripts/verify_pcbm_demo.py`), and initial `#000000` OLED visual suite.
