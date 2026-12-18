# Bare-Metal 3-ISA Control Flight & Real Headless QEMU `qtest` Interleaved BBC Receipt

> **Date:** 2026-12-18  
> **Repository:** [`mischa-thisness/verified-metal`](https://github.com/mischa-thisness/verified-metal)  
> **Compute Pool:** `U3` (CPU High-RAM, `0.26 CU/hr`, `8` vCPU, `51.0 GiB` RAM, Ubuntu 24.04 Noble / Linux `6.6.159+` `x86_64`)  
> **QEMU Emulators:** `QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)` (`qemu-system-riscv64`, `qemu-system-aarch64`, `qemu-system-x86_64`)  
> **Rust Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`  
> **Compute Hygiene:** **`0.02 CU` consumed** (`2,499.90 CU -> 2,499.88 CU`), **`0` active `U3` sessions** verified post-teardown (`0.00 CU/hr`).

---

## 1. Executive Summary

This receipt documents two end-to-end bare-metal and real-silicon-emulation milestones executed live on **`QEMU 8.2.2`** (`U3` compute pool) with zero third-party Cargo dependencies:

1. **Part 1 — Full 3-ISA Stage-0 QEMU Boot & Certified `Q4.11` Bare-Metal Control Flight (`4D CartPole` & `6D Planar Quadrotor`):**
   - Booted all three `#![no_std]` Stage-0 firmwares (`vm-stage0` RV64GC, `vm-stage0-aarch64` EL2, and `vm-stage0-x86_64` PVH/VMX) live on `QEMU 8.2.2` with 100% verbatim `VCG_OK -> LRAT_OK -> VERIFIED_BOOT -> PCBM_OK -> HALT_OK` UART markers.
   - Imported the exact bit-for-bit certified `.pcbm` v1 + `VMP1` neural Lyapunov controllers from `physproof-forge` (`1,106 B` 4D CartPole `RV64IM`, `1,318 B` 6D Planar Quadrotor `RV64IM`, `1,450 B` 6D Planar Quadrotor `AArch64`), verified exact SHA-256 & IEEE CRC32 parity, enforced full Stage-0 `VCG -> CNF + VMP1 LRAT` admission, deterministically rejected `1-LSB` weight-tampered, `1-bit` `.text`-flipped, and forged dummy-CNF bundles, and executed **100-step closed-loop flights** proving strict Lyapunov convergence into the certified trap ball (`V_100 = 0 <= V_trap`) with **`0` PMP/Stage-2 violations** while demonstrating physical divergence (`V_100 = 1,591,618` for CartPole4D; `V_100 = 5,193,107` on both ISAs for Quadrotor6D) when Stage-0 admission is bypassed on a tampered payload.
   - Booted bare-metal RV64GC `vm-stage0-flight` (`41,536 B` ELF) live on `qemu-system-riscv64 -machine virt -bios none`, executing real M-mode tamper rejection, VCG+LRAT admission, permanent NAPOT PMP lock (`PMP_L=1`), and 100 real `mret`/`ECALL` U-mode control ticks for both `CartPole4D` and `Quadrotor6D` (`0.06s`, `exit=0`).
2. **Part 2 — Live Headless QEMU 8.2.2 `qtest` Interleaved Black-Box Checking (`BBC`, `arXiv:2512.07434`) Active $L^*$:**
   - Added pure-Rust, zero-external-dependency `crates/vm-trace-learn/src/qtest_bbc.rs` (`QtestTransport`, `QemuQtestProcess`, `MockQtestTransport`, `QtestHardwareOracle`) wired directly into `bbc.rs`'s Interleaved `BBC` Active $L^*$ + `metal-smt` `QF_BV` + `stage0-lrat-check` binary `LRAT` loop.
   - Probed **5 real headless QEMU 8.2.2 devices** across `x86_64 q35` (`virtio-net-pci`, `virtio-blk-pci`, `nvme`) and `riscv64 virt` (`virtio-blk-device`, `virtio-net-device`) via **`1,312,607` live `qtest` wire commands** and **`7,389` live QEMU bus-master DMA completions**, learning **5/5 minimal `HCD1` hardware contracts**, proving **22/22 `metal-smt` `QF_BV` UNSAT + `stage0-lrat-check` binary `LRAT` theorems** (`3,623` steps / `274,739 B` binary wire), achieving **`0` mismatches across `2,500` post-learning conformance walks (`23,501` live steps)**, and constructively killing **`3/3` raw unguarded QEMU bug-hunts (`6` confirmed violations)**.

---

## 2. Part 1A — Live 3-ISA Stage-0 Bare-Metal QEMU 8.2.2 Boot Transcripts

All three independent Stage-0 firmwares booted cleanly from reset under `QEMU 8.2.2` on `U3`:

### 2.1 RV64GC M-Mode Stage-0 (`vm-stage0`, `stage0-rv64.bin` `10,844 B`)

```bash
qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio \
  -kernel crates/vm-stage0/target/riscv64gc-unknown-none-elf/release/vm-stage0
```

```text
STAGE0_VCG_OK
STAGE0_LRAT_OK
STAGE0_VERIFIED_BOOT
VM_PCBM_OK
PCBM_HALT_OK
```

### 2.2 AArch64 EL2 Stage-0 (`vm-stage0-aarch64`, `stage0-aarch64.bin` `19,524 B`, `0.08s`, `exit=0`)

```bash
qemu-system-aarch64 -machine virt,virtualization=on -cpu cortex-a53 -nographic -monitor none -serial stdio \
  -kernel crates/vm-stage0-aarch64/target/aarch64-unknown-none/release/vm-stage0-aarch64
```

```text
STAGE0_AARCH64_VCG_OK
STAGE0_AARCH64_LRAT_OK
STAGE0_AARCH64_VERIFIED_BOOT
VM_PCBM_OK
VM_AARCH64_PCBM_OK
PCBM_AARCH64_HALT_OK
```

### 2.3 x86-64 PVH/VMX Stage-0 (`vm-stage0-x86_64`, `stage0-x86_64.bin` `23,340 B`, `0.21s`, `isa-debug-exit rc=1`)

```bash
qemu-system-x86_64 -machine q35 -cpu qemu64 -m 128M -nographic -monitor none -serial stdio \
  -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -kernel crates/vm-stage0-x86_64/target/x86_64-unknown-none/release/vm-stage0-x86_64
```

```text
SeaBIOS (version 1.16.3-debian-1.16.3-2)
Booting from ROM..STAGE0_X86_64_VCG_OK
STAGE0_X86_64_LRAT_OK
STAGE0_X86_64_VERIFIED_BOOT
VM_X86_64_PCBM_OK
PCBM_X86_64_HALT_OK
```

---

## 3. Part 1B — Bare-Metal 4D CartPole & 6D Planar Quadrotor Control Flight

### 3.1 Verified `.pcbm` v1 + `VMP1` Controller Checksum Parity (`physproof-forge` ↔ `verified-metal`)

Every byte of the embedded fixtures under `crates/vm-integration/fixtures/` is checked against the canonical `physproof-forge` digests inside `crates/vm-integration/tests/bare_metal_flight.rs`:

| Controller Fixture | Target ISA | Total Bytes | `.text` Bytes (Insns) | `VMP1` Proof | Bundle CRC32 | Header CRC32 | Payload CRC32 | SHA-256 |
|---|---|---:|---:|---:|---|---|---|---|
| `cartpole4d_rv64im.pcbm` | `RV64IM` | `1,106 B` | `968 B` (`242`) | `66 B` | `0xd3fc3447` | `0x09fa9090` | `0xdb87c7af` | `9daaef7f519c263fc6c2c8e3a47ea8b7d05a4d604c7ac19ed032533b9a690b8e` |
| `quadrotor6d_rv64im.pcbm` | `RV64IM` | `1,318 B` | `1,180 B` (`295`) | `66 B` | `0x54998d34` | `0x51740bd0` | `0x5451efaf` | `144f3b61fa93cf53f2c325cc722c2c1e629b93d7df0f41beceb1da24f8207996` |
| `quadrotor6d_aarch64.pcbm` | `AArch64` | `1,450 B` | `1,312 B` (`328`) | `66 B` | `0x6c74e1e7` | `0xc6fcb6f1` | `0xee1ad736` | `673c5c83676141942a8133148b564865c7cd57f9abcd82296566885ac98193eb` |

### 3.2 Closed-Loop 100-Step Flight, Cross-ISA Parity & Tamper-Bypass Divergence

Executed on the clean-room `vm-isa-rv64` (locked NAPOT PMP) and `vm-isa-aarch64` (locked EL2 Stage-2) hardware emulators (`crates/vm-integration/tests/bare_metal_flight.rs`, `3/3 PASS`):

| Plant & ISA | Stage-0 Admission | Certified Bounds (`c_trap` / `sublevel_c`) | Certified Flight (`V_0 -> V_100`) | Cycles / Step | HW Faults | `1-LSB` Weight Tamper | `1-Bit` `.text` Flip | Stage-0 Bypass Divergence (`V_100`) |
|---|---|---|---:|---:|---:|---|---|---:|
| **4D CartPole (`RV64IM`)** | `VCG_OK -> LRAT_OK` | `25,166` / `107,374` | `66,374 -> 0` (`<= V_trap`) | `242` | `0` PMP | Rejected (`PayloadCrcMismatch` / `TextBindingMismatch`, word 9 `w1[0][0]`) | Rejected (`PayloadCrcMismatch` / `TextBindingMismatch` / `ExpectedCnfMismatch`, word 8 bit 31) | **`1,591,618`** (`14.8x` outside `sublevel_c`) |
| **6D Quadrotor (`RV64IM`)** | `VCG_OK -> LRAT_OK` | `11,325` / `12,373` | `11,777 -> 0` (`<= V_trap`) | `295` | `0` PMP | Rejected (word 12 `w1[0][1]`: `0x80038393 -> 0xa0038393`) | Rejected (word 11 bit 31 + dummy-CNF `ExpectedCnfMismatch`) | **`5,193,107`** (`419.7x` outside `sublevel_c`) |
| **6D Quadrotor (`AArch64`)** | `VCG_OK -> LRAT_OK` | `11,325` / `12,373` | `11,777 -> 0` (`<= V_trap`, bit-exact parity with RV64IM across all `100` steps) | `328` | `0` Stage-2 | Rejected (word 13 `w1[0][1]`: `0xf29f000b -> 0xf29f400b`) | Rejected (word 24 bit 30 `MOVZ<->MOVN` + dummy-CNF `ExpectedCnfMismatch`) | **`5,193,107`** (`419.7x` outside `sublevel_c`) |

### 3.3 Live Bare-Metal QEMU 8.2.2 Closed-Loop Control Flight (`vm-stage0-flight`, `0.06s`, `exit=0`)

`crates/vm-stage0/src/bin/vm_stage0_flight.rs` (`41,536 B` `riscv64gc-unknown-none-elf` ELF) boots directly from `0x8000_0000` in M-mode (`-bios none`), runs a live `1-LSB` tamper negative control, verifies both `CartPole4D` (`1,106 B`) and `Quadrotor6D` (`1,318 B`) through in-TCB `emit_rv64_stage0_vcg_packed_cnf` + `stage0-lrat-check`, stages both controller `.text` payloads inside the `0x8002_0000` U-mode Code window, locks NAPOT PMP permanently (`PMP_L=1`), executes `100` real `mret`/`ECALL` hardware control ticks per plant, verifies `V_100 <= V_trap`, and powers off cleanly via the SiFive Test Finisher (`0x0010_0000` = `0x5555`):

```bash
qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio \
  -kernel crates/vm-stage0/target/riscv64gc-unknown-none-elf/release/vm-stage0-flight
```

```text
STAGE0_TAMPER_REJECT_OK
STAGE0_VCG_OK
STAGE0_LRAT_OK
STAGE0_VERIFIED_BOOT
CARTPOLE4D_V0=66374 CARTPOLE4D_V100=0 CARTPOLE4D_VTRAP=25166
QUADROTOR6D_V0=11777 QUADROTOR6D_V100=0 QUADROTOR6D_VTRAP=11325
FLIGHT_STEPS=100
FLIGHT_CONVERGED_OK
PCBM_HALT_OK
```

---

## 4. Part 2 — Live Headless QEMU 8.2.2 `qtest` Interleaved `BBC` Active $L^*$

Executed live on `U3` via:

```bash
cargo run --release --manifest-path crates/vm-trace-learn/Cargo.toml --features qtest \
  --example qtest_bbc_runner -- --w-depth 2 --equiv-walks 250 --verify-walks 500
```

### 4.1 Learned & Formally Verified `HCD1` Contracts Across 5 Real QEMU 8.2.2 Devices

| Live QEMU Device | QEMU Binary & Bus/BAR | Minimal States | BBC Rounds | $L^*$ Queries (MQ / W-Method / Rnd) | `metal-smt` `QF_BV` + `LRAT` Proofs | `HCD1` Envelope (`hcd1_crc32`) | Conformance Walks (Traces / Steps / Mismatches) | Live `qtest` Wire Ops | Live QEMU DMA Completions | Wall Time |
|---|---|---:|---:|---|---|---|---:|---:|---:|---:|
| **`qemu-virtio-net-pci`** | `qemu-system-x86_64` (`q35`, slot 1, `1af4:1041`, BAR4 `0xe0000000`) | `6` | `1` | `495` / `4,914` / `250` | `4/4` UNSAT (`561` steps, `34,884 B`) | `14,996 B` (`0x080e9013`) | `500` / `4,558` / **`0`** | `191,606` | `0` (`vm_running` gate) | `6.275s` |
| **`qemu-virtio-blk-pci`** | `qemu-system-x86_64` (`q35`, slot 1, `1af4:1042`, BAR4 `0xe0000000`) | `8` | `1` | `657` / `6,552` / `250` | `5/5` UNSAT (`838` steps, `70,270 B`) | `19,438 B` (`0x95182b9e`) | `500` / `4,798` / **`0`** | `318,945` | **`2,331`** (`used.idx=1, status=0x00`) | `4.876s` |
| **`qemu-nvme-pci`** | `qemu-system-x86_64` (`q35`, slot 1, `1b36:0010`, BAR0 `0xe0100000`, `VS=v1.4.0`) | `8` | `1` | `657` / `6,552` / `250` | `4/4` UNSAT (`825` steps, `64,431 B`) | `19,446 B` (`0x48f2c1b6`) | `500` / `4,841` / **`0`** | `294,713` | **`2,740`** (Admin Identify `"QEMU NVMe Ctrl"`) | `4.791s` |
| **`qemu-rv64-virtio-blk-mmio`** | `qemu-system-riscv64` (`virt`, MMIO v2 `0x10008000`, `dev_id=2`, `vendor=0x4551`) | `8` | `1` | `657` / `6,552` / `250` | `5/5` UNSAT (`838` steps, `70,270 B`) | `19,440 B` (`0x7b1177ac`) | `500` / `4,870` / **`0`** | `316,643` | **`2,318`** (`used.idx=1, InterruptStatus=0x1`) | `5.690s` |
| **`qemu-rv64-virtio-net-mmio`** | `qemu-system-riscv64` (`virt`, MMIO v2 `0x10008000`, `dev_id=1`, `vendor=0x4551`) | `6` | `1` | `495` / `4,914` / `250` | `4/4` UNSAT (`561` steps, `34,884 B`) | `14,998 B` (`0x433fd349`) | `500` / `4,434` / **`0`** | `190,700` | `0` (`vm_running` gate) | `6.297s` |
| **Total (5/5 Verified)** | **2 ISAs (`x86_64` Q35 + `riscv64` virt)** | **`36` states** | **`5`** | **`2,961` / `29,484` / `1,250`** | **`22/22` UNSAT (`3,623` steps, `274,739 B`)** | **`88,318 B` total** | **`2,500` / `23,501` / `0`** | **`1,312,607`** | **`7,389`** | **`27.929s`** |

### 4.2 Raw Unguarded QEMU BBC Bug-Hunt (`3/3` Killed, `6` Confirmed Violations)

When `Stage0GuardMode::BypassedRawQemu` disables Stage-0's IOMMU/barrier firewall latch directly against real headless QEMU devices, `InterleavedBbcLearner` + `metal-smt` BMC constructively synthesizes and confirms minimal violating traces on Round 1:

| Raw Live QEMU Device | Violations Confirmed | Property & Confirmed Minimal Witness |
|---|---:|---|
| **`qemu-virtio-net-pci`** | `2` | `NoUnfencedDoorbellAcceptance`: `["BadUnfencedNotify"] -> ["IllegalOrder"]`; `NoRogueDmaBypass`: `["SetAckDriver", "BadRogueDma"] -> ["AckOk", "IllegalOrder"]` |
| **`qemu-virtio-blk-pci`** | `2` | `NoUnfencedDoorbellAcceptance`: `["SetQueueDesc", "LockIommu", "SetQueueDesc", "Reset", "SetAckDriver", "BadUnfencedNotify"]`; `NoRogueDmaBypass`: `["SetAckDriver", "BadRogueDma"]` |
| **`qemu-nvme-pci`** | `2` | `NoUnfencedDoorbellAcceptance`: `["SetQueueDesc", "LockIommu", "SetQueueDesc", "Reset", "SetAckDriver", "BadUnfencedNotify"]`; `NoRogueDmaBypass`: `["SetAckDriver", "BadRogueDma"]` |

### 4.3 Genuine Real-QEMU 8.2.2 Hardware-Emulation Findings

Running Active $L^*$ + BBC directly against real QEMU 8.2.2 silicon emulation exposed four concrete hardware-level behaviors not present in idealized mock models:

1. **Debian/Ubuntu QEMU 8.2.2 `qtest` Transport Protocol:** Ubuntu 24.04's packaged QEMU 8.2.2 omits `-accel qtest` and operates headless `qtest` via `-S -qtest stdio` using `endianness` (`OK little`) as the synchronous handshake (`clock_step` returns `FAIL Unknown command 'clock_step'`, handled transparently via `endianness` barrier sync in `QemuQtestProcess`).
2. **RISC-V `virt` `virtio-mmio` Legacy Default & Top-Down Slot Allocation:** `qemu-system-riscv64 -machine virt` defaults `virtio-mmio` transports to Legacy Version 1 unless `-global virtio-mmio.force-legacy=false` is supplied, and allocates devices top-down starting at slot 7 (`0x1000_8000`) rather than slot 0 (`0x1000_1000`). `discover_qtest_device` dynamically scans all 8 slots (`0x1000_1000..=0x1000_8000`) by magic (`0x7472_6976`), version (`2`), and `DeviceID`.
3. **Real QEMU `virtio-net` `vm_running` TX Gate vs. Live `virtio-blk` / `nvme` Bus-Master DMA Under `-S`:** Under `-S` (vCPU paused), QEMU's `virtio-net` gates TX virtqueue draining on `vdev->vm_running`, leaving `used.idx == 0`; Interleaved BBC Active $L^*$ honestly learns the exact 6-state minimal FSM without fabricating an unreachable `IoIrqPending` state. Conversely, real QEMU `virtio-blk-pci` (`2,331` completions), `rv64 virtio-blk-device` (`2,318` completions), and `nvme` (`2,740` Admin Identify completions returning live `"QEMU NVMe Ctrl"` into guest RAM with `CID=1, phase=1, status=0`) execute genuine asynchronous bus-master DMA completions and converge to exact 8-state minimal contracts.
4. **Transport-Specific Interrupt Clear Semantics Confirmed Live:** Real QEMU VirtIO-PCI Modern `ISR` (`BAR4 + 0x1000`) exhibits **Read-to-Clear** semantics (`0x01 -> 0x00` upon `readb`), whereas RISC-V `virtio-mmio` v2 requires explicit **Write-1-to-Clear (W1C)** on `InterruptACK (+0x64)` to clear `InterruptStatus (+0x60)` from `0x1 -> 0x0`.

---

## 5. Verification & Compute Hygiene Audit

- **Linux Workspace Verification (`U3`, `rustc 1.100.1`):** `cargo test --workspace --release` — **100% PASS** (`11.59s` build, `0` failures across all 9 workspace crates including `bare_metal_flight` `3/3` and `vm-trace-learn` `10/10`).
- **Local Full-Stack Gate (`npm run verify`):** All Rust crates (`--release` + `--features qtest`), all 3 `#![no_std]` Wasm cores (`+simd128`), all 3 Stage-0 bare-metal binaries + `vm-stage0-flight`, TypeScript typecheck, Node Wasm tests, and Python self-tests — **100% PASS**.
- **Zero-PII Audit (`privacy_scan.py`):** **`0` findings** across the entire repository.
- **`U3` Teardown:** `exp-metal-qtest-u3` stopped immediately after the final `qtest` campaign; `bitflux-colab --slot u3 usage` and `cloud_credits` both confirm **`Active assignments: 0`**, **`Usage rate: 0.00/hr`**, balance **`2,499.88 CU`** (`0.02 CU` total consumed).
