<!-- oled-neon:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="Verified Metal — Intent-to-Bare-Metal Formal State-Machine Synthesis, Custom QF_ABV SMT & Trace2FSM" width="100%" />
</p>
<!-- oled-neon:hero:end -->

<p align="center">
  <a href="https://github.com/mischa-thisness/verified-metal/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/mischa-thisness/verified-metal/ci.yml?branch=main&style=for-the-badge&label=CI_10_CRATES_%26_QEMU_BOOT&labelColor=141418" alt="CI 10 Crates & QEMU Boot" /></a>
  <a href="crates/vm-stage0/"><img src="https://img.shields.io/badge/STAGE--0_RV64GC-4%2C120_B_%C2%B7_LIVE_LRAT-00FF9D?style=for-the-badge&labelColor=141418" alt="Stage-0 RV64GC 4,120 B Live LRAT" /></a>
  <a href="crates/metal-smt/"><img src="https://img.shields.io/badge/METAL--SMT-QF__ABV_%2B_2WL_%2B_LRAT-00F0FF?style=for-the-badge&labelColor=141418" alt="metal-smt QF_ABV + 2WL + LRAT" /></a>
  <a href="crates/vm-trace-learn/"><img src="https://img.shields.io/badge/TRACE2FSM-ACTIVE_L*_%2B_m1n1_%2B_QEMU-F97316?style=for-the-badge&labelColor=141418" alt="Trace2FSM Active L* + m1n1 + QEMU" /></a>
  <a href="https://metal.thisness.us/"><img src="https://img.shields.io/badge/WORKBENCH-metal.thisness.us-00FF9D?style=for-the-badge&logo=cloudflare&logoColor=white&labelColor=141418" alt="Live Workbench" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/LICENSE-MIT-71717A?style=for-the-badge&labelColor=141418" alt="MIT License" /></a>
</p>

> **Collapsing the 40-million-line operating system, driver, runtime, and networking stack on existing commercial and consumer hardware.**
>
> **Verified Metal** compiles high-level intent directly into **single-pass, zero-OS, mathematically verified bare-metal state machines (`.pcbm` — Proof-Carrying Bare-Metal bundles)** backed by **10 clean-room, zero-external-dependency Rust crates**: a **`392`-LoC `#![no_std]` `#![forbid(unsafe_code)]` linear-time `LRAT` proof verifier (`stage0-lrat-check`)**, a full programmable **`QF_ABV` + `2WL` CDCL SMT solver (`metal-smt`)**, a **real 32-bit `RV64IM` machine-code lifter + locked-PMP emulator (`vm-isa-rv64`)**, a **`4,120`-byte bare-metal `riscv64gc-unknown-none-elf` `Stage-0` monitor (`vm-stage0`)**, and a real **Active Angluin $L^*$ + Rivest-Schapire + QEMU/`m1n1` peripheral learner (`vm-trace-learn`)**.
>
> *Ancillary browser workbench (`smt.wasm` & `trace.wasm`) & read-only Remote MCP run live at [`metal.thisness.us`](https://metal.thisness.us/) and [`mcp.metal.thisness.us`](https://mcp.metal.thisness.us/).*

<p align="center">
  <a href="#ten-clean-room-rust-crates-zero-external-dependencies">10 Rust Crates</a> ·
  <a href="#the-stack-collapse">Stack Collapse</a> ·
  <a href="#architecture--verification-signal-flow">Architecture</a> ·
  <a href="#bare-metal-stage-0-boot-qemu-virt">Stage-0 Bare-Metal Boot</a> ·
  <a href="#top-90-global-hardware-matrix">Top 90% Silicon</a> ·
  <a href="#honest-trust-boundary">Trust Boundary</a> ·
  <a href="#build--verify">Build &amp; Verify</a>
</p>

---

## Ten Clean-Room Rust Crates (Zero External Dependencies)

Every solver, proof checker, binary format, ISA lifter, active $L^*$ learner, and bare-metal monitor in this repository is built **clean-room in pure Rust with zero third-party Cargo crates**:

| Track | Crate | Target / Mode | Engineering Role & Verified Metrics |
| :---: | :--- | :--- | :--- |
| **Core TCB** | [`crates/stage0-lrat-check/`](crates/stage0-lrat-check/) | `#![no_std]` · `#![forbid(unsafe_code)]` · Host / `RV64GC` / `Wasm` | **`392` code LoC** zero-heap linear-time $O(\|P\|)$ hint-directed slice & binary `LRAT` proof verifier (`Add` + `Delete`, strict RUP + `□` derivation, `10/10` soundness & tamper tests). |
| **Track 2** | [`crates/metal-smt/`](crates/metal-smt/) | `std` + `stage0-lrat-check` | Programmable **`QF_ABV` SMT solver**: hash-consed AIG, arbitrary `1..=64`-bit `QF_BV` (incl. Wallace 3:2 multiply), true **`2WL` + 1-UIP + VSIDS + Luby CDCL** with native binary `LRAT` emission (`Add` + `Delete`), and lazy CEGAR disjoint Array theory (`12/12` tests in `0.41s`; 64-bit RAM/MMIO/IOMMU proofs in `0.28–2.25 ms`). |
| **Track 1** | [`crates/vm-pcbm-format/`](crates/vm-pcbm-format/) | `#![no_std]` · Host / `RV64GC` | Canonical 72-byte little-endian `.pcbm` v1 wire format (`PCBM`, ISA, capability flags, mandatory `CAP_IOMMU_LOCKED` on DMA, non-overlapping Arena/MMIO windows, dual IEEE 802.3 CRC32s; `7/7` tests). |
| **Track 1** | [`crates/vm-isa-rv64/`](crates/vm-isa-rv64/) | `#![no_std]` core + `std` | Real 32-bit `RV64IM` + Zicsr decoder/encoder, cycle-accurate **8-entry locked NAPOT PMP (`L=1`, `W^X`)** emulator, and static CFG/WCET + 64-bit interval/provenance machine-code verifier killing **5/5 real binary machine-code mutants** (`12/12` tests). |
| **Track 1** | [`crates/vm-stage0/`](crates/vm-stage0/) | `#![no_std]` `riscv64gc-unknown-none-elf` | Real bare-metal **`4,120`-byte** (`4.02 KiB`) M-mode firmware monitor: parses `.pcbm`, runs **`stage0-lrat-check`** live in M-mode (`STAGE0_LRAT_OK`), programs locked NAPOT PMP, scrubs 29 GPRs, drops via `mret` into U-mode `.pcbm` (`VM_PCBM_OK`), and traps completion `ECALL` (`PCBM_HALT_OK`). |
| **Track 3** | [`crates/vmt-format/`](crates/vmt-format/) | `#![no_std]` · Host / `Wasm` | Canonical 32-byte `.vmt` v1 hypervisor MMIO/DMA trace binary codec (byte-for-byte CRC32 parity with Python `tools/vmt-qemu-capture/`) + `.hcd` Hardware Contract Descriptor TOML/JSON/`QF_ABV` SMT-LIB2 exporter (`4/4` tests). |
| **Track 3** | [`crates/vm-trace-learn/`](crates/vm-trace-learn/) | `std` + `vmt-format` | Real **Active Angluin $L^*$ Mealy learner** (prefix/suffix observation table + Rivest-Schapire $O(\log k)$ suffix split + Chow W-Method equivalence oracle) + **QEMU & Asahi `m1n1` trace importers** — learns exact minimal FSMs for `VirtioNet` (`7` states), `NvmeQueue` (`8` states), and `AppleDcpDart` (`8` states), verified with `0` mismatches across `4,500` random traces / `79,441` steps (`6/6` tests). |
| **Bridge** | [`crates/vm-integration/`](crates/vm-integration/) | Full-Stack Cross-Track | Wires all 3 tracks end-to-end: lifts real RV64IM binary obligations into `metal-smt` 64-bit `QF_BV` + binary `LRAT` → packs `.pcbm` → verifies via `stage0-lrat-check` → boots on locked-PMP RV64IM (`VM_PCBM_OK`) + proves $L^*$-learned `.hcd` IOMMU contracts in `metal-smt` (`4/4` tests in `0.01s`). |
| **Wasm (×3)** | `vm-smt-wasm` · `vm-trace-wasm` · `vm-edge-wasm` | `#![no_std]` `wasm32-unknown-unknown` (`+simd128`) | Ancillary browser & Cloudflare Edge Wasm cores (`6,511 B` + `2,118 B` + `450 B` = **`8.9 KiB` Brotli-11**) powering [`metal.thisness.us`](https://metal.thisness.us/). |

---

## Bare-Metal `Stage-0` Boot (`QEMU virt`)

Build the flat bare-metal RISC-V monitor (`4,120` bytes including embedded `.pcbm` payload and live `stage0-lrat-check` kernel) and boot it directly from reset vector `0x8000_0000` with zero BIOS and zero OS:

```bash
npm run build:stage0
qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio \
  -kernel crates/vm-stage0/target/riscv64gc-unknown-none-elf/release/vm-stage0
```

Verified serial console output (gated on every push in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```text
STAGE0_LRAT_OK
STAGE0_VERIFIED_BOOT
VM_PCBM_OK
PCBM_HALT_OK
```

---

## The Stack Collapse

<p align="center">
  <img src="docs/assets/stack-collapse.png" alt="The Stack Collapse — 9-Layer Legacy OS Sediment vs. Verified Metal Zero-OS Architecture" width="100%" />
</p>

| Metric | Legacy COTS OS + Container + Runtime Stack | Verified Metal (`.pcbm` + `Stage-0` Monitor) |
| :--- | :--- | :--- |
| **Trusted Computing Base (TCB)** | `~35M – 50M+` LoC (Kernel, drivers, UEFI runtime, libc, TLS, VM) | **`< 2,500` LoC** (`392`-LoC `stage0-lrat-check` + `330`-LoC `vm-stage0` monitor) |
| **Artifact Footprint** | `250 MB – 8 GB` container / app bundle | **`4.1 KB`** bare-metal `Stage-0` · **`16–256 KB`** `.pcbm` bundles |
| **Memory Model** | Dynamic heap (`malloc`/`free`/GC), page-fault churn | **Zero dynamic heap** (statically partitioned, non-aliasing fixed arenas) |
| **Network / I/O Data Path** | IRQ → `sk_buff` → Netfilter → Socket copy → Syscall → User copy | **Zero-copy direct DMA ring** (NIC/NVMe/Display ring ↔ fused state machine) |
| **Isolation Mechanism** | Runtime POSIX UIDs, seccomp, heavy guest VM page tables | **Pre-execution `QF_ABV` `UNSAT` proof + `LRAT`** + hardware IOMMU/PMP/Stage-2 locks |

---

<!-- oled-neon:arch:start -->
## Architecture & Verification Signal Flow

<p align="center">
  <img src="docs/assets/architecture.png" alt="Verified Metal Architecture — Intent to Trace2FSM to metal-smt CEGIS to Proof-Carrying Bare Metal" width="100%" />
</p>
<!-- oled-neon:arch:end -->

Detailed specifications live in:
* [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) — Total bounded $\mathcal{M} = (S, I, O, s_0, \delta, \mathcal{C})$ execution semantics & `.pcbm` format.
* [**`docs/SMT_SOLVER_PLAN.md`**](docs/SMT_SOLVER_PLAN.md) — Clean-room `metal-smt` (`QF_ABV` + `2WL` CDCL + `LRAT`) architecture.
* [**`docs/TRACE2FSM_PLAN.md`**](docs/TRACE2FSM_PLAN.md) — Automated hypervisor MMIO/DMA trace capture & Active $L^*$ learning plan.
* [**`docs/HARDWARE_90PCT.md`**](docs/HARDWARE_90PCT.md) — Segment-by-segment Top-90% global silicon coverage matrix.

---

## Top 90% Global Hardware Matrix

Verified Metal targets silicon that powers on today using **owner-authorized boot chains (zero BootROM exploits)** — full breakdown in [**`docs/HARDWARE_90PCT.md`**](docs/HARDWARE_90PCT.md):

| Segment & Silicon Families | Segment Coverage | ISA & Vector | Owner Bare-Metal Admission | Isolation & Mandatory IOMMU |
| :--- | :---: | :--- | :--- | :--- |
| **Cloud & Enterprise `x86_64`:** Intel Xeon (`Sapphire`–`Granite Rapids`), AMD EPYC (`Zen 3`–`5`) | **~96% DC** | `x86_64` · `AVX-512` | Owner UEFI `PK` / `LinuxBoot` / `coreboot` | `EPT` / `NPT` + `MPK` · **Intel `VT-d` / `AMD-Vi`** |
| **Consumer PCs & Workstations:** Intel Core (`12th`–`15th`), AMD Ryzen, Apple Silicon (`M1`–`M4`), Snapdragon `X Elite` | **~95% PC** | `x86_64` / `AArch64` · `AVX2` / `NEON` / `SME` | UEFI `PK` · Native **`bputil` + `m1n1` `EL2`** (Macs) | `EPT` / `EL2` Stage-2 (`16 KB`) · **`VT-d` / Apple `DART` / `SMMUv3`** |
| **100G–800G Networking:** NVIDIA ConnectX-5/6/7/8 (`mlx5`), Intel `E810` (`ice`), Broadcom `bnxt` & `Tomahawk`/`Trident` | **~90%+ Net** | PCIe DMA + Host `AVX-512` / `SVE2` | Host `Stage-0` PCIe BAR · `ONIE` switches | Host `EPT`/`Stage-2` · **Mandatory `VT-d`/`SMMUv3` Ring Lock** |
| **Cloud ARM64, Edge & Open Silicon:** AWS Graviton 3/4, Ampere, Pixel/Unlocked Snapdragon, RPi 4/5, `RV64GC` | **~45% mobile** *(90% trace)* | `AArch64` (`SVE2`) · `RV64GC` (`RVV 1.0`) | `UEFI EL2` / `fastboot` `AVB` / `U-Boot` / `-bios none` | `EL2` Stage-2 / Locked **NAPOT `PMP` (`L=1`)** · **`SMMUv3` / `IOPMP`** |

---

## Honest Trust Boundary

Read [**`TRUST.md`**](TRUST.md) for the complete hardware and epistemic ledger:
* **Zero AI inside the TCB:** LLMs, CEGIS superoptimizers, and `Trace2FSM` learners sit strictly outside the TCB; every `.pcbm` binary must pass `metal-smt` `UNSAT` + independent `stage0-lrat-check` linear proof verification.
* **IOMMU mandatory for DMA:** Enforced in both `vm-pcbm-format` (`CAP_DMA_ENABLED` requires `CAP_IOMMU_LOCKED`) and `Stage-0` hardware firewall programming (`DART` / `SMMUv3` / `VT-d` / `AMD-Vi`).
* **Speculation hardening:** Single-tenant core pinning (SMT sibling parked), branchless constant-time selects (`cmov`/`csel`), and `lfence` / `csdb; dsb sy` fences at domain boundaries.
* **Zero BootROM exploits:** Locked manufacturer-fused BootROMs sit outside legal owner key enrollment and are documented honestly out of scope.

---

## Build & Verify

### Prerequisites
* **Rust** (`rustup target add wasm32-unknown-unknown riscv64gc-unknown-none-elf`) + `llvm-objcopy` + optional `wasm-opt` & `qemu-system-riscv64`
* **Node.js 22+** and **Python 3.12+** (optional `z3-solver` for differential parity)

```bash
npm install
npm run verify      # Runs: all 10 Rust crate test suites + 3 Wasm core builds + bare-metal Stage-0 RV64GC build
                    #       + Worker tsc check + compiled Wasm execution tests + Python Z3 & .vmt capture gates
```

---

## License

Released under the [MIT License](LICENSE).
