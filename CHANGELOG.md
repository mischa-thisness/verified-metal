# Changelog

All notable changes to **Verified Metal** (`mischa-thisness/verified-metal`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security & Verification Hardening
- **In-TCB `#![no_std]` Stage-0 `VCG -> CNF + VMP1 LRAT` Proof Gate & PhysProof Live Streamer (`DR-20261217-28F2` — `crates/stage0-lrat-check/src/vmp.rs`, `crates/vm-isa-rv64/src/{stage0_vcg,kernel}.rs`, `crates/vm-stage0/src/main.rs`, `crates/vm-integration/tests/full_stack_pipeline.rs`, `scripts/emit_physproof_live.py`, `src/worker.ts`, `tests/wasm_cores.test.mjs` — 2026-12-17):**
  - Closed the `VMP1` embedded-CNF forgery vector (`arXiv:2611.28704`) via `#![no_std]` `#![forbid(unsafe_code)]` zero-heap `vm_isa_rv64::stage0_vcg::emit_rv64_stage0_vcg_packed_cnf` and `stage0_lrat_check::verify_vmp_container_against_vcg_cnf_with_scratch`, requiring the packed original CNF inside `.proof` (`VMP1`) to match the M-mode VCG's deterministically derived 19-byte packed CNF byte-for-byte before `stage0-lrat-check` runs (deterministically rejecting forged dummy-CNF `[[1], [-1]]` payloads with `VmpError::ExpectedCnfMismatch` and unclamped/rogue-MMIO machine-code mutants with `Stage0VcgError::UnauthorizedMemoryWindow`).
  - Upgraded bare-metal `vm-stage0` (`STAGE0_VCG_OK` -> `STAGE0_LRAT_OK` -> `STAGE0_VERIFIED_BOOT` -> `VM_PCBM_OK` -> `PCBM_HALT_OK`) to embed and verify the full 270-byte `VMP1`-carrying `.pcbm` bundle (`verified_uart_packet_kernel_vmp_pcbm`), aligned `src/worker.ts` & `tests/wasm_cores.test.mjs` with the canonical 72-byte `.pcbm` v1 header in `vm-edge-wasm`, and added zero-dependency `scripts/emit_physproof_live.py` streaming live `Verified Metal` receipts across `https://physproof.thisness.us/#live`.

### Added
- **CI Bare-Metal `Stage-0` RV64GC QEMU Boot (`c9df614`, `.github/workflows/ci.yml`, `README.md`):** Installed `qemu-system-riscv` (`qemu-system-riscv64`) in GitHub Actions CI and gated every push/PR on booting the compiled `vm-stage0` ELF directly from reset vector `0x8000_0000` under `qemu-system-riscv64 -machine virt -bios none`, verifying all four serial proof-and-execution markers (`STAGE0_LRAT_OK`, `STAGE0_VERIFIED_BOOT`, `VM_PCBM_OK`, `PCBM_HALT_OK`).
- **2026-12-16 `llms.txt`, `AGENTS.md` Refresh & Visual Suite Update (`llms.txt`, `AGENTS.md`, `docs/assets/*.png`):** Added clean public-safe `llms.txt` documenting the committed `v0.3.0` 10-crate architecture, `4,120`-byte `Stage-0` RV64GC QEMU `virt` boot, 3 `#![no_std]` Rust Wasm cores, and production Cloudflare Workers domains (`metal.thisness.us`, `mcp.metal.thisness.us`); refreshed `AGENTS.md` from `v0.1.0` to committed `v0.3.0` with `npm run verify`, cross-target `#![no_std]` checks, and live QEMU CI gates alongside the 2026-12-16 visual suite update.

## [0.3.0] - 2026-12-09

### Added
- **Independent `#![no_std]` LRAT Proof Kernel (`crates/stage0-lrat-check/`):** Clean-room `392`-LoC `#![no_std]` `#![forbid(unsafe_code)]` zero-heap linear-time $O(|P|)$ slice + binary `LRAT` verifier (`Add` + `Delete`) compiling across host, `riscv64gc-unknown-none-elf`, and `wasm32-unknown-unknown` (`10/10` soundness & adversarial tamper tests).
- **General-Purpose `QF_ABV` SMT Solver (`crates/metal-smt/`):** Clean-room structurally hash-consed AIG, arbitrary `1..=64`-bit `QF_BV` (incl. Wallace 3:2 multiply), true `2WL` + 1-UIP + clause minimization + VSIDS binary heap + Luby CDCL SAT engine emitting exact binary `LRAT` proofs (`Add` + `Delete`), and lazy CEGAR disjoint Array theory (`12/12` tests in `0.41s`).
- **Real `RV64IM` Lifter, `.pcbm` Format & Bare-Metal `Stage-0` Monitor (`crates/vm-pcbm-format/`, `crates/vm-isa-rv64/`, `crates/vm-stage0/`, `scripts/build_stage0.mjs`):**
  - Canonical 72-byte `.pcbm` v1 binary codec (`7/7` tests).
  - Real 32-bit `RV64IM` + Zicsr decoder/encoder, cycle-accurate 8-entry locked NAPOT PMP emulator, and static CFG/WCET + 64-bit interval/provenance machine-code verifier rejecting **5/5 real binary machine-code mutants** (`12/12` tests).
  - Real bare-metal `riscv64gc-unknown-none-elf` `Stage-0` firmware (`4,120` bytes flat binary `stage0-rv64.bin`) running live `stage0-lrat-check` in M-mode (`STAGE0_LRAT_OK`), locking NAPOT PMP, scrubbing 29 GPRs, dropping to U-mode (`VM_PCBM_OK`), and booting live on `qemu-system-riscv64 -machine virt -bios none` in CI.
- **Real `Trace2FSM` Binary `.vmt` Codec, Active Angluin $L^*$ Learner & Importers (`crates/vmt-format/`, `crates/vm-trace-learn/`, `tools/vmt-qemu-capture/`):**
  - 32-byte `.vmt` v1 codec with byte-for-byte Python↔Rust IEEE CRC32 parity + `.hcd` TOML/JSON/`QF_ABV` SMT-LIB2 exporter (`4/4` tests).
  - Active Angluin $L^*$ + Rivest-Schapire suffix splitting + Chow W-Method equivalence oracle learning exact minimal FSMs for `VirtioNet` (`7` states), `NvmeQueue` (`8` states), and `AppleDcpDart` (`8` states) with `0` mismatches across `4,500` random traces (`6/6` tests), plus real QEMU & Asahi `m1n1` hypervisor trace log importers.
- **Full-Stack Cross-Track Integration (`crates/vm-integration/`):** Connects raw RV64IM binary lifting → `metal-smt` 64-bit `QF_BV` + binary `LRAT` → `.pcbm` → `stage0-lrat-check` → locked-PMP execution, plus $L^*$-learned `.hcd` IOMMU contract verification inside `metal-smt` (`4/4` tests).

## [0.2.0] - 2026-12-09

### Added
- Three clean-room `#![no_std]` Rust → WebAssembly (`+simd128`) cores (`vm-smt-wasm`, `vm-trace-wasm`, `vm-edge-wasm`, `8.9 KiB` Brotli-11 total) powering the companion single-URL Cloudflare Workers workbench (`https://metal.thisness.us/`) and read-only Remote MCP (`https://mcp.metal.thisness.us/`).
- Engineering build plans (`docs/TRACE2FSM_PLAN.md`, `docs/SMT_SOLVER_PLAN.md`) and Top-90% Global Hardware Target Matrix (`docs/HARDWARE_90PCT.md`).
- WebGL2 raymarched 2x-supersampled OLED-Neon hero & architecture visuals (`scripts/render_assets.py`).

## [0.1.0] - 2026-12-09

### Added
- Initial Verified Metal architectural manifesto (`README.md`, `docs/ARCHITECTURE.md`), hardware & epistemic trust ledger (`TRUST.md`), and reference Python `QF_BV` symbolic verifier & 5/5 mutant gate (`scripts/verify_pcbm_demo.py`).
