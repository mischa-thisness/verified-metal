<!-- oled-neon:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="Verified Metal — Intent-to-Bare-Metal Formal State-Machine Synthesis, Custom Rust Wasm SMT & Trace2FSM" width="100%" />
</p>
<!-- oled-neon:hero:end -->

<p align="center">
  <a href="https://metal.thisness.us/"><img src="https://img.shields.io/badge/LIVE_WORKBENCH-metal.thisness.us-00FF9D?style=for-the-badge&logo=cloudflare&logoColor=white&labelColor=141418" alt="Live Workbench metal.thisness.us" /></a>
  <a href="https://mcp.metal.thisness.us/"><img src="https://img.shields.io/badge/REMOTE_MCP-mcp.metal.thisness.us-00F0FF?style=for-the-badge&labelColor=141418" alt="Remote MCP mcp.metal.thisness.us" /></a>
  <a href="https://github.com/mischa-thisness/verified-metal/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/mischa-thisness/verified-metal/ci.yml?branch=main&style=for-the-badge&label=CI_RUST_WASM_%26_SMT&labelColor=141418" alt="CI Proof & Mutant Gate" /></a>
  <a href="scripts/build_wasm.mjs"><img src="https://img.shields.io/badge/RUST_no__std-3_WASM_CORES_%C2%B7_8.9_KiB_Br11-F97316?style=for-the-badge&logo=rust&logoColor=white&labelColor=141418" alt="3 Rust Wasm Cores 8.9 KiB" /></a>
  <a href="docs/HARDWARE_90PCT.md"><img src="https://img.shields.io/badge/SILICON-TOP_90%25_GLOBAL-00F0FF?style=for-the-badge&labelColor=141418" alt="Top 90% Global Hardware" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/LICENSE-MIT-71717A?style=for-the-badge&labelColor=141418" alt="MIT License" /></a>
</p>

> **Collapsing the 40-million-line operating system, driver, runtime, and networking stack on existing commercial and consumer hardware.**
>
> **Verified Metal** is an architecture, clean-room Rust `#![no_std]` WebAssembly verification workbench, and synthesis roadmap for compiling high-level human or infrastructure intent directly into **16–256 KB single-pass, zero-OS, mathematically verified bare-metal state machines (`.pcbm` — Proof-Carrying Bare-Metal bundles)**. Combining automated hypervisor MMIO/DMA trace learning (**`Trace2FSM`**), decidable **Total Bounded `VM-IR`**, our clean-room Rust **`metal-smt`** (`QF_ABV` Bit-Blaster + CDCL 1-UIP SAT engine + independent linear `LRAT` checker), and a **`< 2,500`-LoC `Stage-0` monitor**, Verified Metal targets the **top 90%+ of existing silicon**: Intel/AMD `x86_64`, Apple Silicon (`M1`–`M4`), Qualcomm Snapdragon & `ARM64` cloud/edge, 100G/400G line-rate NICs (`ConnectX` / `E810` / `ONIE`), and `RV64GC`.

<p align="center">
  <a href="#live-product-page--rust-wasm-proof-workbench">Web App &amp; Workbench</a> ·
  <a href="#three-rust--webassembly-cores-89-kib-brotli-11">3 Rust Wasm Cores</a> ·
  <a href="#the-stack-collapse">Stack Collapse</a> ·
  <a href="#architecture--verification-signal-flow">Architecture</a> ·
  <a href="#custom-tooling-blueprints-trace2fsm--metal-smt">Custom Tooling Plans</a> ·
  <a href="#top-90-global-hardware-matrix">Top 90% Hardware</a> ·
  <a href="#honest-trust-boundary">Trust Boundary</a> ·
  <a href="#build-verify--deploy-to-cloudflare-workers">Build &amp; Deploy</a>
</p>

---

<!-- oled-neon:showcase:start -->
## Live Product Page & Rust Wasm Proof Workbench

Live in production at [**`https://metal.thisness.us/`**](https://metal.thisness.us/) (Read-Only Remote MCP: [**`https://mcp.metal.thisness.us/`**](https://mcp.metal.thisness.us/)).

Built on the exact **zero-framework, single-URL `#000000` OLED + `#![no_std]` Rust Wasm + Cloudflare Workers** architecture of [`physproof-live`](https://github.com/mischa-thisness/physproof-live): zero React, zero bundlers, strict no-`unsafe-inline` CSP, read-only Streamable HTTP Remote MCP (`POST /mcp` & `https://mcp.metal.thisness.us/`), and **`8.9 KiB` Brotli-11** across all three compiled Rust WebAssembly engines.

<p align="center">
  <img src="docs/assets/showcase-overview.png" alt="Verified Metal — Live OLED-Neon Product Page & Interactive Stack Collapse" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/showcase-workbench.png" alt="Verified Metal — Live metal-smt CDCL/LRAT Wasm Solver Lab & Trace2FSM Hypervisor Mealy Automaton Workbench" width="100%" />
</p>
<!-- oled-neon:showcase:end -->

### Five Zero-Reload Single-URL Views (`1`–`5`, `R`, `Space`)

| View | Hash / Key | Live Capabilities |
| :--- | :---: | :--- |
| **`OVERVIEW`** | `#overview` · `1` | Product manifesto, interactive **9-layer Stack Collapse** inspector, side-by-side **Consumer Surface vs. 100G Line-Rate NIC** walkthroughs, and live **Cloudflare Edge `edge.wasm`** `.pcbm` header & IOMMU gate tester (`GET /?op=validate-pcbm`). |
| **`SMT LAB`** | `#smt` · `2` | Executes our clean-room **`public/smt.wasm`** (`#![no_std]` Rust `QF_BV` Bit-Blaster + CDCL 1-UIP SAT solver + independent linear `LRAT` checker) directly on your CPU: toggle all 5 capability guards, adjust physical arena/packet/framebuffer/WCET sliders, run the **6-test 5/5 Adversarial Mutant Gate**, and inspect real DIMACS CNF clauses & `LRAT` derivation steps. |
| **`TRACE2FSM`** | `#trace2fsm` · `3` | Executes **`public/trace.wasm`** live over 32-byte `.vmt` hypervisor MMIO/DMA streams across **Apple Silicon M4 (`DCP`+`DART`)**, **NVIDIA ConnectX-7 (`mlx5`)**, **Intel PCIe Gen5 `NVMe`**, and **Snapdragon X Elite (`MDSS`+`SMMUv3`)** — stepping events live onto a Neon Mealy FSM canvas, auto-classifying registers (`W1C_IRQ`, `STATUS_POLL`, `DOORBELL`, `DMA_RING_BASE`), injecting barrier/DMA faults, and emitting `.hcd` contracts. |
| **`HARDWARE 90%`** | `#hardware` · `4` | Interactive searchable & filterable matrix covering the top 90%+ of global server, desktop, laptop, mobile, and 100G/400G networking silicon—including exact owner-boot paths, hardware firewalls, and mandatory IOMMU controllers. |
| **`BLUEPRINTS & TRUST`** | `#plans` · `5` | Full build plans for custom `Trace2FSM` and `metal-smt` tooling, the explicit TCB ledger (AI strictly outside TCB), and copy-ready Remote MCP config (`POST /mcp`). |

---

### Three Rust → WebAssembly Cores (`8.9 KiB` Brotli-11 Total · Zero `wasm-bindgen`)

Every solver, classifier, and edge admission path runs in hand-tuned `#![no_std]` Rust compiled with `+simd128,+bulk-memory,+nontrapping-fptoint,+sign-ext` and Binaryen `wasm-opt`:

| Crate | Output Binary | Measured Size (`Raw` / `Brotli-11`) | Engineering Role |
| :--- | :--- | :---: | :--- |
| [`crates/vm-smt-wasm/`](crates/vm-smt-wasm/) | `public/smt.wasm` | **`26,981 B` / `6,511 B`** (`-89.1%`) | Clean-room `#![no_std]` `QF_BV` Bit-Blaster (16-bit ripple-carry adders, carry-out overflow, unsigned comparators, ITE clamps) + **CDCL 1-UIP SAT solver** (non-chronological backjump, VSIDS, RUP proof logging) + **independent linear `LRAT`/RUP kernel** (`1,323` vars / `3,524` clauses solved in `< 1 ms`, killing 5/5 mutants + dynamic overflows). |
| [`crates/vm-trace-wasm/`](crates/vm-trace-wasm/) | `public/trace.wasm` | **`5,458 B` / `2,118 B`** (`-34.4%`) | Clean-room `#![no_std]` **`.vmt` 32-byte hypervisor MMIO/DMA trace engine** classifying `W1C_IRQ`, `STATUS_POLL`, `DOORBELL`, `DMA_RING_BASE`, and `CONFIG_CTRL`, inducing deterministic Mealy FSMs (`RESET → INIT → IOMMU_LOCK → ARMED → IO_ACTIVE ↔ IRQ_ACK`), and trapping missing barriers or Stage-0 DMA aliases. |
| [`crates/vm-edge-wasm/`](crates/vm-edge-wasm/) | `src/edge.wasm` | **`569 B` / `450 B`** (`-10.0%`) | AOT Cloudflare Worker Edge Wasm core enforcing `.pcbm` v1 magic/alignment, nibble-LUT **IEEE 802.3 CRC32**, and the mandatory **DMA-requires-IOMMU-lock** hardware admission rule directly at the edge. |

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
* **Phase 2 (Symbolic Classifier — Live in `crates/vm-trace-wasm/`):** Automatically tags `STATUS_POLL`, `W1C_IRQ`, `DMA_RING_BASE`, `DOORBELL`, and `CONFIG_CTRL` registers with zero datasheets and enforces barrier & IOMMU invariants.
* **Phase 3 (Active Angluin $L^*$ Learner):** Uses observation tables + differential equivalence oracles against QEMU twins and isolated test silicon to induce minimal deterministic Mealy FSMs $\mathcal{A}_{\text{dev}}$.
* **Phase 4 (`.hcd` Contract Compiler):** Emits signed Hardware Contract Descriptors feeding pre/post-conditions directly into `metal-smt`.

### 2. Custom `QF_ABV` SMT Solver Plan — [**`docs/SMT_SOLVER_PLAN.md`**](docs/SMT_SOLVER_PLAN.md)
* **Layer 1 (`#![no_std]` CDCL SAT Core — Live in `crates/vm-smt-wasm/`):** Zero-heap 1-UIP conflict learning, non-chronological backjumping, VSIDS activity, and native RUP/`LRAT` proof emission in `6.5 KB` Brotli-11.
* **Layer 2 (AIG Bit-Blaster — Live in `crates/vm-smt-wasm/`):** Exact BitVector adders, carry-out overflow wires, unsigned comparators, ITE clamps, and Tseitin CNF encoding.
* **Layer 3 (Disjoint Capability Arrays `QF_ABV`):** Exploits `.pcbm` static memory-region disjointness (`STAGE0`, `ARENA`, `RX_RING`, `TX_RING`, `MMIO`) with word-level interval/known-bits fast-paths and lazy Read-over-Write lemmas.
* **Layer 4 (Independent `< 500` LoC `LRAT` Checker — Live in `crates/vm-smt-wasm/`):** Zero-search $O(|P|)$ linear RUP verifier running in `Stage-0` and in-browser Wasm—ensuring zero trust in neural synthesis **or** CDCL search heuristics.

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

## Build, Verify & Deploy to Cloudflare Workers

### Prerequisites
* **Rust** (`rustup target add wasm32-unknown-unknown`) + optional Binaryen `wasm-opt`
* **Node.js 22+** and **npm**
* **Python 3.12+** (optional `z3-solver` for dual-engine differential parity + asset renderer)

### Local Build, Full Verification Gate & Dev Server

```bash
npm install
npm run verify      # Runs: cargo test (3 crates) -> build:wasm (3 Wasm cores + wasm-opt)
                    #       -> tsc --noEmit -> node --test tests/*.test.mjs -> Python 5/5 mutant gate

npm run dev         # Launches local Cloudflare Worker + AOT edge.wasm + OLED Workbench
```

### Deploy Live to Cloudflare Workers

```bash
npx wrangler login  # Authenticate once with Cloudflare (or set CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID)
npm run deploy      # Deploys single-URL Worker, AOT src/edge.wasm, public/*.wasm & Remote MCP (/mcp)
```

To bind a custom domain (e.g., `metal.thisness.us`), add a `"routes"` entry to `wrangler.jsonc` with `"custom_domain": true` before running `npm run deploy`.

---

## Repository Structure

```text
verified-metal/
├── crates/
│   ├── vm-smt-wasm/               # #![no_std] Rust QF_BV Bit-Blaster + CDCL SAT + LRAT Verifier -> public/smt.wasm
│   ├── vm-trace-wasm/             # #![no_std] Rust Trace2FSM .vmt Classifier & Mealy Inductor -> public/trace.wasm
│   └── vm-edge-wasm/              # #![no_std] Rust Cloudflare Edge .pcbm Header + CRC32 Core -> src/edge.wasm
├── src/
│   ├── worker.ts                  # Pure single-URL Cloudflare Worker (strict CSP, /mcp, /llms.txt, AOT edge.wasm)
│   └── edge.wasm                  # Compiled 569 B AOT edge Wasm core
├── public/
│   ├── index.html, app.css, app.js, data.js   # Zero-framework #000000 OLED Product Page + 5-View Workbench
│   ├── smt.wasm, trace.wasm, wasm-manifest.json
│   └── fonts/google-sans-code-latin.woff2     # Self-hosted variable monospace UI font (SIL OFL 1.1)
├── docs/
│   ├── ARCHITECTURE.md            # Formal bounded state-machine semantics & .pcbm wire spec
│   ├── TRACE2FSM_PLAN.md          # Custom automated hypervisor MMIO/DMA trace learning engineering plan
│   ├── SMT_SOLVER_PLAN.md         # Custom metal-smt QF_ABV + CDCL + independent LRAT solver build plan
│   ├── HARDWARE_90PCT.md          # Top 90% global silicon coverage matrix & owner-boot ledger
│   └── assets/                    # 2x-supersampled WebGL2 raymarched neon hero, architecture & live showcases
├── scripts/
│   ├── build_wasm.mjs             # Multi-crate Rust -> Wasm (+simd128 + wasm-opt) builder
│   ├── verify_pcbm_demo.py        # Dual Z3 / symbolic-BV verifier & 5/5 adversarial mutant gate
│   └── render_assets.py           # Reproducible WebGL2 raymarched OLED-Neon asset generator
├── tests/wasm_cores.test.mjs      # Automated Node.js Wasm execution tests across all 3 compiled cores
├── wrangler.jsonc                 # Cloudflare Workers + Static Assets deployment config
├── TRUST.md                       # Explicit TCB, IOMMU, speculation & BootROM trust boundary
└── CHANGELOG.md                   # Semantic version history
```

---

## License

Released under the [MIT License](LICENSE). Self-hosted `Google Sans Code` font included under SIL Open Font License 1.1.
