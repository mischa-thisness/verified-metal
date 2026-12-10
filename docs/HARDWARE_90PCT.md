# Top 90% Global Hardware Target Matrix (`HARDWARE_90PCT.md`)

Verified Metal is engineered for **existing commercial, consumer, and networking silicon that powers on today**—not theoretical clean-slate chips. Over 90% of global general-purpose compute, consumer surfaces, cloud servers, and internet packet forwarding runs across just **four silicon families** and **three CPU ISAs** (`x86_64`, `AArch64`, `RV64GC`).

This document maps exact boot admission paths, hardware memory firewalls, mandatory IOMMU DMA containment, interrupt routers, SIMD/vector pipelines, and real-world owner bootability across the top 90% of global hardware.

---

## 1. Global Coverage Summary by Market Segment

| Market Segment | Target Silicon Families | Est. Segment Coverage | CPU ISA | Owner Bare-Metal Admission (Zero Exploits) |
| :--- | :--- | :---: | :---: | :--- |
| **Cloud Servers & Enterprise Data Centers** | Intel Xeon (`Sapphire`/`Emerald`/`Granite Rapids`), AMD EPYC (`Milan`/`Genoa`/`Turin`), AWS Graviton 3/4, Ampere Altra/AmpereOne | **~96%** | `x86_64` · `AArch64` | Owner UEFI Secure Boot `PK` · `LinuxBoot` · `coreboot` · Bare-metal Metal instances |
| **Desktops, Workstations & Laptops** | Intel Core (`12th`–`15th` Gen / Ultra), AMD Ryzen (`Zen 3`/`4`/`5`), Apple Silicon Macs (`M1`/`M2`/`M3`/`M4`), Qualcomm Snapdragon `X Elite` | **~95%** | `x86_64` · `AArch64` | Owner UEFI `PK` (x86 & WoA) · Native Apple `bputil` + `m1n1` `EL2` (Macs) |
| **High-Speed Internet & DC Networking** | NVIDIA/Mellanox ConnectX-5/6/7/8 (`mlx5`), Intel E810 (`ice`) & X710 (`i40e`), Broadcom `BCM575xx` & Tomahawk/Trident/Jericho (`ONIE`), AWS ENA | **~90%+** | Host `x86_64`/`AArch64` + PCIe DMA | PCIe BAR + `VT-d`/`AMD-Vi`/`SMMUv3` direct queue rings · `ONIE` whitebox switches |
| **Mobile, Edge & SBC Compute** | Unlocked Snapdragon (`8 Gen 2/3/Elite`), Google Tensor (Pixel), MediaTek/ARMv8-A boards, Raspberry Pi 4/5 (`BCM2711`/`RP1`), `RV64GC` (`StarFive`/`SpacemiT`) | **~45% owner-unlockable** *(~90% silicon coverage via `Trace2FSM`; locked carrier/iOS BootROMs noted honestly below)* | `AArch64` · `RV64GC` | `fastboot` / Custom `AVB` Root Key · `U-Boot` FIT · OpenSBI / `-bios none` |

---

## 2. Detailed Silicon Family Specifications

### Family A — `x86_64` Commercial Servers, Workstations & Consumer PCs
- **Silicon Covered:** Intel Core (`Alder`/`Raptor`/`Meteor`/`Lunar`/`Arrow Lake`), Intel Xeon (`Ice`/`Sapphire`/`Emerald`/`Granite Rapids`), AMD Ryzen (`Zen 3`/`4`/`5`), AMD EPYC (`7003`/`9004`/`9005`).
- **Boot & `Stage-0` Entry:** Owner-enrolled UEFI Secure Boot Platform Key (`PK`), `coreboot`, or `LinuxBoot` directly transitioning out of `ExitBootServices()` into `VMX Root` / `Ring 0` `Stage-0` monitor.
- **Memory & MMIO Isolation:** Intel `EPT` (Extended Page Tables) / AMD `NPT` (Nested Page Tables) with `4 KB` / `2 MB` granules + Memory Protection Keys (`MPK` / `PKRU`) + `SMEP` / `SMAP`.
- **Mandatory DMA Firewall:** **Intel `VT-d`** (parsed from ACPI `DMAR` table) / **AMD-Vi** (parsed from ACPI `IVRS` table) locking every PCIe Bus:Device.Function (`BDF`) strictly to the workload's static DMA ring pages.
- **Interrupt & Speculation Contract:** `x2APIC` + `MSI-X` posted interrupts routed straight to pinned physical core; SMT sibling parked for high-confidentiality state machines; `cmov` branchless selects + `lfence` at domain boundaries.
- **Key Peripherals (`Trace2FSM` Targets):** Standard `PCIe` Gen4/Gen5 BARs, `NVMe` Submission/Completion Queues (`SQ`/`CQ`), `xHCI` USB rings, UEFI `GOP` / Intel `Xe` / AMD `RDNA` display scanout framebuffers, Intel/Realtek/Mellanox NICs.
- **Vector Superoptimization Target:** `AVX2` (universal baseline) and `AVX-512` (`Zen 4/5`, Xeon) for line-rate crypto (`ChaCha20`, `AES-NI`, `VPCLMULQDQ`) and vector rasterization.

### Family B — Apple Silicon (`M1` / `M2` / `M3` / `M4` Macs)
- **Silicon Covered:** `t8103` (`M1`), `t600x` (`M1 Pro/Max/Ultra`), `t8112` (`M2`), `t602x` (`M2 Pro/Max/Ultra`), `t8122`/`t603x` (`M3` family), `t8132`/`t604x` (`M4` family).
- **Boot & `Stage-0` Entry:** **100% owner-authorized with zero exploits** via Apple's native `bputil` Permissive Security Policy loading an `m1n1`-class `EL2` bare-metal `Stage-0` monitor directly from the Mach-O custom kernel slot.
- **Memory & MMIO Isolation:** ARMv8.6-A `EL2` Stage-2 translation tables (`16 KB` native page granule) mapping only the workload's static arena and authorized `16 KB` MMIO pages.
- **Mandatory DMA Firewall:** **Apple `DART`** (Device Address Resolution Table) per-peripheral IOMMU page tables programmed exclusively by `Stage-0`.
- **Interrupt & Speculation Contract:** **Apple `AIC` / `AIC2`** (Apple Interrupt Controller) + Fast IPIs; `csel` branchless selects + `csdb; dsb sy; isb` speculation fences.
- **Key Peripherals (`Trace2FSM` Targets):** `DCP` (Display Coprocessor), `ANS2` (Apple NVMe Storage), `USB4`/`Thunderbolt` `DART`-backed controllers, `AGX` GPU command queues, `SMC` power/thermal mailbox.
- **Vector Superoptimization Target:** Wide 4-pipe `ARM NEON` (128-bit) and `SME` matrix extensions (`M4`).

### Family C — Qualcomm Snapdragon & Commercial `ARM64` (Mobile, WoA Laptops, Cloud Servers)
- **Silicon Covered:**
  - *Consumer / Edge:* Qualcomm Snapdragon `8 Gen 2` / `8 Gen 3` / `8 Elite`, Snapdragon `X Elite` / `X Plus` (`Oryon` cores), Google Tensor (`G3`/`G4`), Raspberry Pi 4/5 (`Cortex-A72`/`A76` + `RP1`).
  - *Cloud / Server:* AWS Graviton 3 / Graviton 4 (`Neoverse V1`/`V2`), Ampere Altra / AmpereOne, NVIDIA Grace (`Neoverse V2`).
- **Boot & `Stage-0` Entry:** UEFI `EL2` entry on ARM64 servers & Snapdragon `X Elite` laptops; unlocked `fastboot` + custom Android Verified Boot (`AVB`) root key on developer/Pixel/edge handsets; `U-Boot` FIT verified boot on SBCs & routers.
- **Memory & MMIO Isolation:** ARMv8/v9 `EL2` Stage-2 MMU (`4 KB` or `64 KB` pages).
- **Mandatory DMA Firewall:** **ARM `SMMUv3`** Stream Tables & Context Descriptors locked by `Stage-0`.
- **Interrupt & Speculation Contract:** Standard **ARM `GICv3` / `GICv4`** with `ITS` (Interrupt Translation Service) delivering LPIs directly into pinned cores.
- **Key Peripherals (`Trace2FSM` Targets):** Qualcomm `MDSS` display pipeline, `UFS` storage queues, `QMP` RPMh power mailboxes, `PCIe` Wi-Fi/NVMe, `VirtIO` / `ENA` cloud rings.
- **Vector Superoptimization Target:** `ARM NEON` + `SVE` / `SVE2` scalable vectors (`Neoverse V1/V2`, Snapdragon `8 Gen 3/Elite`).

### Family D — Line-Rate Commercial Networking & `RV64GC` Open Hardware
- **Networking Silicon (~90% of Internet & Cloud Backbone):**
  - **NVIDIA / Mellanox ConnectX-5 / 6 / 7 / 8 (`mlx5`):** 25G–400G/800G Work Queue Elements (`WQE`) & Completion Queue Elements (`CQE`) over PCIe Gen4/Gen5 + `BlueField` DPU ARM64 cores.
  - **Intel `E810` (`ice`) & `X710`/`XL710` (`i40e`):** 10G–100G descriptor rings + `DDP` hardware parser queues.
  - **Broadcom NetXtreme (`bnxt`) & Whitebox Switch ASICs (`Tomahawk` / `Trident` / `Jericho`):** `ONIE`-bootable switches running bare-metal control/telemetry planes directly over PCIe/SDK register apertures.
  - **Cloud Virtualized NICs:** `AWS ENA`, `VirtIO-Net` split/packed virtqueues (primary Phase 1 emulation & cloud bring-up target).
- **Open `RV64GC` Silicon & Emulation Twins:**
  - `QEMU virt` (`RV64GC` + `VirtIO-Net` + `VirtIO-GPU` + `NVMe`), SiFive / StarFive `JH7110`, SpacemiT `K1` (`RVV 1.0`), and Tenstorrent / `PhysProof-SoC` verified RTL cores.
  - **Hardware Isolation:** Locked `NAPOT` Physical Memory Protection (`pmpcfg` `L=1`, `W^X`) + `Sv39`/`Sv48` + `riscv-iommu` / `IOPMP` + `PLIC`/`AIA`.

---

## 3. Honest Coverage Ceiling: The Remaining ~10%

Verified Metal explicitly documents what sits *outside* legal, zero-exploit owner boot today:
1. **Manufacturer-Fused Consumer BootROMs:** Locked iPhones/iPads (`iOS SecureROM`), locked carrier Android handsets without bootloader unlock, and locked game consoles enforce vendor-only cryptographic signatures in mask ROM. Verified Metal does **not** rely on BootROM exploits; once hardware vendors expose owner-key enrollment (as Apple already does on Macs via `bputil` and Intel/AMD do via UEFI `PK`), the identical `Stage-0` + `.pcbm` stack drops straight in.
2. **Closed-Firmware Baseband & GPU Shader Microcontrollers:** Cellular modems and proprietary GPU GSP firmware remain isolated behind IOMMU firewalls (`DART`/`SMMUv3`/`VT-d`) while host CPU, NIC, NVMe, and Display pipelines collapse into Verified Metal first.
