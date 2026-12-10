<!-- oled-neon:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="Verified Metal — Intent-to-Bare-Metal Formal State-Machine Synthesis, Custom Rust Wasm SMT & Trace2FSM" width="100%" />
</p>
<!-- oled-neon:hero:end -->

<p align="center">
  <a href="https://metal.thisness.us/"><img src="https://img.shields.io/badge/LIVE_WORKBENCH-metal.thisness.us-00FF9D?style=for-the-badge&logo=cloudflare&logoColor=white&labelColor=141418" alt="Live Workbench metal.thisness.us" /></a>
  <a href="https://mcp.metal.thisness.us/"><img src="https://img.shields.io/badge/REMOTE_MCP-mcp.metal.thisness.us-00F0FF?style=for-the-badge&labelColor=141418" alt="Remote MCP mcp.metal.thisness.us" /></a>
  <a href="https://github.com/mischa-thisness/verified-metal/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/mischa-thisness/verified-metal/ci.yml?branch=main&style=for-the-badge&label=CI_RUST_WASM_%26_SMT&labelColor=141418" alt="CI Proof & Mutant Gate" /></a>
  <a href="scripts/build_wasm.mjs"><img src="https://img.shields.io/badge/RUST_no__std-3_CORES_%C2%B7_8.9_KiB_Br11-F97316?style=for-the-badge&logo=rust&logoColor=white&labelColor=141418" alt="3 Rust Cores 8.9 KiB" /></a>
  <a href="docs/HARDWARE_90PCT.md"><img src="https://img.shields.io/badge/SILICON-TOP_90%25_GLOBAL-00F0FF?style=for-the-badge&labelColor=141418" alt="Top 90% Global Hardware" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/LICENSE-MIT-71717A?style=for-the-badge&labelColor=141418" alt="MIT License" /></a>
</p>

> **Collapsing the 40-million-line operating system, driver, runtime, and networking stack on existing commercial and consumer hardware.**
>
> **Verified Metal** compiles high-level human or infrastructure intent directly into **16–256 KB single-pass, zero-OS, mathematically verified bare-metal state machines (`.pcbm` — Proof-Carrying Bare-Metal bundles)**. Combining automated hypervisor MMIO/DMA trace learning (**`Trace2FSM`**), decidable **Total Bounded `VM-IR`**, our clean-room `#![no_std]` Rust **`metal-smt`** (`QF_ABV` Bit-Blaster + CDCL 1-UIP SAT engine + independent linear `LRAT` verifier), and a **`< 2,500`-LoC `Stage-0` monitor**, Verified Metal targets the **top 90%+ of existing silicon**: Intel/AMD `x86_64`, Apple Silicon (`M1`–`M4`), Qualcomm Snapdragon & `ARM64` cloud/edge, 100G/400G line-rate NICs (`ConnectX` / `E810` / `ONIE`), and `RV64GC`.
>
> *Companion interactive browser workbench (`smt.wasm` & `trace.wasm`) & read-only Remote MCP run live at [`metal.thisness.us`](https://metal.thisness.us/) and [`mcp.metal.thisness.us`](https://mcp.metal.thisness.us/).*

<p align="center">
  <a href="#core-rust-no_std-engines">Core Engines</a> ·
  <a href="#the-stack-collapse">Stack Collapse</a> ·
  <a href="#architecture--verification-signal-flow">Architecture</a> ·
  <a href="#custom-tooling-blueprints-trace2fsm--metal-smt">Tooling Plans</a> ·
  <a href="#top-90-global-hardware-matrix">Top 90% Silicon</a> ·
  <a href="#honest-trust-boundary">Trust Boundary</a> ·
  <a href="#build--verify">Build &amp; Verify</a> ·
  <a href="#repository-structure">Layout</a>
</p>

---

## Core Rust `#![no_std]` Engines

All core verification, trace classification, and admission logic is written in zero-heap `#![no_std]` Rust (tested natively via `cargo test` and compiled to `wasm32-unknown-unknown` with `+simd128,+bulk-memory,+nontrapping-fptoint,+sign-ext` + Binaryen `wasm-opt`, totaling **`8.9 KiB` Brotli-11**):

| Crate | Output Binary | Size (`Raw` / `Brotli-11`) | Engineering Role |
| :--- | :--- | :---: | :--- |
| [`crates/vm-smt-wasm/`](crates/vm-smt-wasm/) | `public/smt.wasm` | **`26,981 B` / `6,511 B`** (`-89.1%`) | Clean-room **`metal-smt`**: `QF_BV` Bit-Blaster (16-bit ripple-carry adders, carry-out overflow, unsigned comparators, ITE clamps) + **CDCL 1-UIP SAT solver** (non-chronological backjump, VSIDS, RUP proof recording) + **independent linear `LRAT`/RUP proof verifier** (`1,323` vars / `3,524` clauses solved in `< 1 ms`, killing 5/5 adversarial mutants + dynamic overflows). |
| [`crates/vm-trace-wasm/`](crates/vm-trace-wasm/) | `public/trace.wasm` | **`5,458 B` / `2,118 B`** (`-34.4%`) | Clean-room **`Trace2FSM`** binary 32-byte `.vmt` hypervisor MMIO/DMA classifier (`W1C_IRQ`, `STATUS_POLL`, `DOORBELL`, `DMA_RING_BASE`, `CONFIG_CTRL`) + deterministic Mealy FSM inductor (`RESET → INIT → IOMMU_LOCK → ARMED → IO_ACTIVE ↔ IRQ_ACK`) trapping missing barriers and Stage-0 DMA aliases. |
| [`crates/vm-edge-wasm/`](crates/vm-edge-wasm/) | `src/edge.wasm` | **`569 B` / `450 B`** (`-10.0%`) | AOT `.pcbm` v1 header validator, nibble-LUT **IEEE 802.3 CRC32**, and mandatory **DMA-requires-IOMMU-lock** hardware admission gate. |

---

## The Stack Collapse

<p align="center">
  <img src="docs/assets/stack-collapse.png" alt="The Stack Collapse — 9-Layer Legacy OS Sediment vs. Verified Metal Zero-OS Architecture" width="100%" />
</p>

| Metric | Legacy COTS OS + Container + Runtime Stack | Verified Metal (`.pcbm` + `Stage-0` Monitor) |
| :--- | :--- | :--- |
| **Trusted Computing Base (TCB)** | `~35M – 50M+` LoC (Kernel, drivers, UEFI runtime, libc, TLS, VM) | **`< 2,500` LoC** (`Stage-0` `< 500` LoC `LRAT` checker + IOMMU/MMU programmer) |
| **Artifact Footprint** | `250 MB – 8 GB` container / app bundle | **`16 KB – 256 KB`** native `.pcbm` (machine code + capability table + `LRAT` proof) |
| **Memory Model** | Dynamic heap (`malloc`/`free`/GC), page-fault churn | **Zero dynamic heap** (statically partitioned, non-aliasing fixed arenas) |
| **Network / I/O Data Path** | IRQ → `sk_buff` → Netfilter → Socket copy → Syscall → User copy | **Zero-copy direct DMA ring** (NIC/NVMe/Display ring ↔ fused state machine) |
| **Isolation Mechanism** | Runtime POSIX UIDs, seccomp, heavy guest VM page tables | **Pre-execution `QF_ABV` `UNSAT` proof + `LRAT`** + hardware IOMMU/Stage-2 locks |
| **Cold Boot / Workload Swap** | Seconds to minutes | **`< 5 ms`** linear-time `LRAT` check + bare-metal core jump |

---

<!-- oled-neon:arch:start -->
## Architecture & Verification Signal Flow

<p align="center">
  <img src="docs/assets/architecture.png" alt="Verified Metal Architecture — Intent to Trace2FSM to metal-smt CEGIS to Proof-Carrying Bare Metal" width="100%" />
</p>
<!-- oled-neon:arch:end -->

Full formal state-machine semantics ($\mathcal{M} = (S, I, O, s_0, \delta, \mathcal{C})$), total bounded decidability (bypassing Rice's Theorem), and `.pcbm` wire format live in [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md).

---

## Custom Tooling Blueprints: `Trace2FSM` & `metal-smt`

We are building **both core foundational engines from scratch inside this repository**:

### 1. Custom Hypervisor Trace Learning Plan — [**`docs/TRACE2FSM_PLAN.md`**](docs/TRACE2FSM_PLAN.md)
* **Phase 1 (`vmt-probe` Capture):** Uniform 32-byte `.vmt` binary trace stream captured across `QEMU` TCG/KVM plugins, Apple Silicon `EL2` Stage-2 (`m1n1`-class), and `x86_64` `VMX` EPT / `SVM` NPT hypervisor traps—mirroring `Apple DART`, `ARM SMMUv3`, and `Intel VT-d` / `AMD-Vi` PTE updates alongside MMIO reads/writes.
* **Phase 2 (Symbolic Classifier — Implemented in `crates/vm-trace-wasm/`):** Automatically tags `STATUS_POLL`, `W1C_IRQ`, `DMA_RING_BASE`, `DOORBELL`, and `CONFIG_CTRL` registers with zero datasheets and enforces barrier & IOMMU invariants.
* **Phase 3 (Active Angluin $L^*$ Learner):** Uses observation tables + differential equivalence oracles against QEMU twins and isolated test silicon to induce minimal deterministic Mealy FSMs $\mathcal{A}_{\text{dev}}$.
* **Phase 4 (`.hcd` Contract Compiler):** Emits signed Hardware Contract Descriptors feeding pre/post-conditions directly into `metal-smt`.

### 2. Custom `QF_ABV` SMT Solver Plan — [**`docs/SMT_SOLVER_PLAN.md`**](docs/SMT_SOLVER_PLAN.md)
* **Layer 1 (`#![no_std]` CDCL SAT Core — Implemented in `crates/vm-smt-wasm/`):** Zero-heap 1-UIP conflict learning, non-chronological backjumping, VSIDS activity, and native RUP/`LRAT` proof emission in `6.5 KB` Brotli-11.
* **Layer 2 (AIG Bit-Blaster — Implemented in `crates/vm-smt-wasm/`):** Exact BitVector adders, carry-out overflow wires, unsigned comparators, ITE clamps, and Tseitin CNF encoding.
* **Layer 3 (Disjoint Capability Arrays `QF_ABV`):** Exploits `.pcbm` static memory-region disjointness (`STAGE0`, `ARENA`, `RX_RING`, `TX_RING`, `MMIO`) with word-level interval/known-bits fast-paths and lazy Read-over-Write lemmas.
* **Layer 4 (Independent `< 500` LoC `LRAT` Checker — Implemented in `crates/vm-smt-wasm/`):** Zero-search $O(|P|)$ linear RUP verifier running in `Stage-0`—ensuring zero trust in neural synthesis **or** CDCL search heuristics.

---

## Top 90% Global Hardware Matrix

Detailed segment-by-segment breakdown in [**`docs/HARDWARE_90PCT.md`**](docs/HARDWARE_90PCT.md) — covering >90% of global consumer, cloud server, and internet forwarding silicon **with zero BootROM exploits**:

| Segment & Silicon Families | Segment Coverage | ISA & Vector | Owner Bare-Metal Admission | Isolation & Mandatory IOMMU |
| :--- | :---: | :--- | :--- | :--- |
| **Cloud & Enterprise `x86_64`:** Intel Xeon (`Sapphire`–`Granite Rapids`), AMD EPYC (`Zen 3`–`5`) | **~96% DC** | `x86_64` · `AVX-512` | Owner UEFI `PK` / `LinuxBoot` / `coreboot` | `EPT` / `NPT` + `MPK` · **Intel `VT-d` / `AMD-Vi`** |
| **Consumer PCs & Workstations:** Intel Core (`12th`–`15th`), AMD Ryzen, Apple Silicon (`M1`–`M4`), Snapdragon `X Elite` | **~95% PC** | `x86_64` / `AArch64` · `AVX2` / `NEON` / `SME` | UEFI `PK` · Native **`bputil` + `m1n1` `EL2`** (Macs) | `EPT` / `EL2` Stage-2 (`16 KB`) · **`VT-d` / Apple `DART` / `SMMUv3`** |
| **100G–800G Networking:** NVIDIA ConnectX-5/6/7/8 (`mlx5`), Intel `E810` (`ice`), Broadcom `bnxt` & `Tomahawk`/`Trident` | **~90%+ Net** | PCIe DMA + Host `AVX-512` / `SVE2` | Host `Stage-0` PCIe BAR · `ONIE` switches | Host `EPT`/`Stage-2` · **Mandatory `VT-d`/`SMMUv3` Ring Lock** |
| **Cloud ARM64, Edge & Open Silicon:** AWS Graviton 3/4, Ampere, Pixel/Unlocked Snapdragon, RPi 4/5, `RV64GC` | **~45% mobile** *(90% trace)* | `AArch64` (`SVE2`) · `RV64GC` (`RVV 1.0`) | `UEFI EL2` / `fastboot` `AVB` / `U-Boot` / `-bios none` | `EL2` Stage-2 / Locked **NAPOT `PMP` (`L=1`)** · **`SMMUv3` / `IOPMP`** |

---

## Honest Trust Boundary

Read [**`TRUST.md`**](TRUST.md) for the complete hardware and epistemic ledger:
* **Zero AI inside the TCB:** LLMs, CEGIS superoptimizers, and `Trace2FSM` learners are untrusted candidate oracles; every binary must pass `QF_ABV` `UNSAT` + independent `< 500`-LoC `LRAT` verification.
* **IOMMU mandatory for DMA:** No `.pcbm` binary touches a bus-mastering PCIe/SoC device unless `Stage-0` locks its IOMMU (`DART` / `SMMUv3` / `VT-d` / `AMD-Vi`) strictly to the workload's static ring pages.
* **Speculation hardening:** Single-tenant core pinning (SMT sibling parked), branchless constant-time selects (`cmov`/`csel`), and `lfence` / `csdb; dsb sy` fences at domain transitions.
* **Zero BootROM exploits:** Targets owner-enrollable Macs, PCs, servers, switches, unlocked ARM64 devices, and RISC-V systems; locked manufacturer-fused BootROMs are honestly documented out of scope.

---

## Build & Verify

### Prerequisites
* **Rust** (`rustup target add wasm32-unknown-unknown`) + optional Binaryen `wasm-opt`
* **Node.js 22+** and **npm**
* **Python 3.12+** (optional `z3-solver` for dual-engine differential parity + asset renderer)

```bash
npm install
npm run verify      # Runs: cargo test (3 #![no_std] crates) -> build:wasm (+simd128 + wasm-opt)
                    #       -> tsc --noEmit -> node --test tests/*.test.mjs -> Python Z3/BV 5/5 mutant gate

npm run dev         # Local Cloudflare Worker + browser workbench dev server
npm run deploy      # Deploy companion workbench to https://metal.thisness.us/
```

---

## Repository Structure

```text
verified-metal/
├── crates/
│   ├── vm-smt-wasm/               # #![no_std] Rust QF_BV Bit-Blaster + CDCL SAT + LRAT Verifier -> public/smt.wasm
│   ├── vm-trace-wasm/             # #![no_std] Rust Trace2FSM .vmt Classifier & Mealy Inductor -> public/trace.wasm
│   └── vm-edge-wasm/              # #![no_std] Rust .pcbm Header Validator & IEEE CRC32 Core -> src/edge.wasm
├── docs/
│   ├── ARCHITECTURE.md            # Formal bounded state-machine semantics & .pcbm wire spec
│   ├── TRACE2FSM_PLAN.md          # Custom automated hypervisor MMIO/DMA trace learning engineering plan
│   ├── SMT_SOLVER_PLAN.md         # Custom metal-smt QF_ABV + CDCL + independent LRAT solver build plan
│   ├── HARDWARE_90PCT.md          # Top 90% global silicon coverage matrix & owner-boot ledger
│   └── assets/                    # 2x-supersampled OLED-Neon hero & architecture blueprints
├── scripts/
│   ├── build_wasm.mjs             # Multi-crate Rust -> Wasm (+simd128 + wasm-opt) builder
│   ├── verify_pcbm_demo.py        # Dual Z3 / symbolic-BV verifier & 5/5 adversarial mutant gate
│   └── render_assets.py           # Reproducible WebGL2 raymarched OLED-Neon asset generator
├── src/ & public/                 # Ancillary Cloudflare Worker & browser workbench (metal.thisness.us)
├── tests/wasm_cores.test.mjs      # Automated Node.js Wasm execution tests across all 3 compiled cores
├── TRUST.md                       # Explicit TCB, IOMMU, speculation & BootROM trust boundary
└── CHANGELOG.md                   # Semantic version history
```

---

## License

Released under the [MIT License](LICENSE). Self-hosted `Google Sans Code` font included under SIL Open Font License 1.1.
