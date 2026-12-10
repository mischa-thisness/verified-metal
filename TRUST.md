# Trust Boundary & Hardware Epistemic Ledger (`TRUST.md`)

**Verified Metal** eliminates the legacy operating system, driver stack, language runtime, and container layers on **existing commercial and consumer silicon** (`x86_64`, `AArch64`, `RV64GC`). Running mathematically verified bare-metal state machines on commercial off-the-shelf (COTS) processors requires an explicit, zero-handwaving separation between **what is mathematically proved** and **what physical hardware mechanisms remain in the Trusted Computing Base (TCB)**.

---

## 1. Zero Trust in Neural Synthesis (AI Outside the TCB)

| Component | In TCB? | Epistemic Role |
| :--- | :---: | :--- |
| **Intent-to-Capability LLM (`ICC`)** | **No** | Translates user/operator goals into candidate formal specifications and least-privilege hardware capability manifests (`MMIO`, `DMA`, `IRQ`, `Network` endpoints). |
| **Neural Binary & CEGIS Synthesizer** | **No** | Searches microarchitectural instruction sequences (`x86_64`, `AArch64`, `RV64GC`) and proposes inductive invariants. Untrusted oracle. |
| **Hypervisor Trace Learner (`Trace2FSM`)** | **No** | Infers candidate peripheral Mealy/Moore register automata from Stage-2/EPT/NPT MMIO & IOMMU traps. Validated against live hardware conformance traces before freezing into hardware contracts. |
| **`QF_ABV` SMT Refutation + Proof Checker** | **Yes** | Exhaustively checks every bounded state transition across $2^N$ symbolic inputs (`BitVec` + `Array` memory/MMIO semantics) and emits machine-checkable proof certificates (`Alethe` / `LRAT` / `Lean 4` kernel). |
| **`Stage-0` Resident Firmware Monitor** | **Yes** | `< 2,500` LoC verified `#![no_std]` / assembly monitor executing at highest privilege (`EL2`/`EL3` on ARM64, `VMX Root`/`Ring 0` on x86_64, `M-mode` on RV64GC). Verifies proof certificates, programs IOMMU/MMU/PMP hardware firewalls, and hot-swaps bare-metal workloads. |

---

## 2. Commercial Hardware Realities & Enforcement Boundaries

Unlike clean-slate academic RTL cores, existing commercial chips exhibit **out-of-order speculative execution**, **autonomous PCIe/SoC DMA masters**, **undocumented peripheral registers**, and **cryptographic BootROM locks**. Verified Metal handles each explicitly:

### A. Memory & Peripheral Isolation (`MMIO` + `RAM`)
- **Static Proof Layer:** Every Proof-Carrying Bare-Metal (`PCBM`) binary uses static fixed-size memory arenas (zero dynamic heap allocation) and total bounded execution loops (no backward branches without strictly decreasing lexicographic ranking witnesses). Every computed load/store address is proved in `QF_ABV` to land strictly within authorized arena and MMIO windows.
- **Hardware Defense-in-Depth:** Because cosmic-ray bit flips and undocumented silicon errata exist on COTS dies, `Stage-0` redundantly enforces the proved capability envelope in hardware:
  - **`AArch64` (Apple Silicon / Snapdragon / Neoverse):** Stage-2 translation tables (`VTCR_EL2` / `VTTBR_EL2`) mapping *only* the workload's proved physical pages and authorized 4 KB/16 KB MMIO pages.
  - **`x86_64` (Intel / AMD):** Extended Page Tables (`EPT`) / Nested Page Tables (`NPT`) + Memory Protection Keys (`MPK` / `PKRU`) + `SMAP`/`SMEP`.
  - **`RV64GC`:** Locked NAPOT Physical Memory Protection (`pmpcfg` `L=1` + `W^X`) + `Sv39`/`Sv48` page tables.

### B. Autonomous DMA Containment (`IOMMU` Mandatory)
A bare-metal binary authorized to program a NIC, NVMe controller, or GPU command ring could otherwise instruct a DMA engine to overwrite `Stage-0` monitor RAM.
- **Hard Rule:** No `PCBM` workload is granted raw MMIO write access to a DMA-capable peripheral unless the corresponding hardware **IOMMU** is active and locked by `Stage-0` to the workload's static DMA ring buffers:
  - **Apple Silicon:** Apple `DART` (Device Address Resolution Table) per-stream page tables.
  - **Qualcomm Snapdragon / ARM64 Server:** ARM `SMMUv3` stream tables.
  - **Intel / AMD `x86_64`:** Intel `VT-d` (`DMAR`) / AMD-Vi I/O page tables.
  - **RISC-V:** `riscv-iommu` (`iopmp`).

### C. Speculative Execution & Microarchitectural Side Channels
Commercial out-of-order cores (`Firestorm`/`Avalanche`/`Everest`, `Oryon`, `Zen 5`, `Lion Cove`) speculate past bounds checks and share caches across SMT threads.
- **Mitigation Contract:**
  1. **No co-tenant SMT sharing:** Cores running high-confidentiality `PCBM` state machines run single-tenant (`SMT` sibling parked by `Stage-0`).
  2. **Branchless / Speculation-Hardened Codegen:** Cryptographic and cross-trust parser transitions enforce constant-time bitvector selection (`cmov` / `csel` / bitwise masks, zero secret-dependent branches or memory indices) plus architecturally mandated speculation barriers (`lfence` on x86_64, `csdb` + `dsb sy; isb` on AArch64) at capability domain transitions.

### D. Silicon Root of Trust & Bootloader Admission
Verified Metal operates strictly within owner-controlled boot chains:
- **Supported Today Without Exploits:**
  - **Intel / AMD `x86_64` Servers, PCs & Whitebox Switches:** Owner-enrolled UEFI Secure Boot Platform Key (`PK`), `coreboot`, or `LinuxBoot`.
  - **Apple Silicon Macs (`M1`–`M4`):** Native Apple owner-authorized custom kernel boot (`bputil` Permissive Policy via `m1n1` chainload—zero exploits required).
  - **Unlocked `AArch64` Mobile & Edge (`Snapdragon` / `Pixel` / `OpenWrt` / `ONIE` switches):** `fastboot` / `AVB` custom root key / `U-Boot` FIT verified boot.
  - **`RV64GC` Hardware & `QEMU`/`KVM` Emulation:** OpenSBI / direct reset-vector `-bios none` bare-metal admission.
- **Out of Scope:** Bypassing locked consumer BootROMs (e.g., locked iOS SecureROM or fused carrier bootloaders) where the device owner is denied cryptographic key enrollment by the manufacturer.
