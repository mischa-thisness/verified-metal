# Custom Automated Hypervisor Trace Learning (`Trace2FSM`) — Engineering Build Plan

Modern consumer and commercial hardware converges on just three CPU ISAs (`x86_64`, `AArch64`, `RV64GC`), yet fragments across **thousands of undocumented Memory-Mapped I/O (MMIO) peripherals and autonomous DMA engines** (Apple Silicon `DCP`/`AIC`/`ANS`/`AGX`/`DART`, Qualcomm Snapdragon `MDSS`/`UFS`/`QMP`/`SMMUv3`, Intel/AMD chipsets, and 100G/400G SmartNICs).

**`Trace2FSM`** is Verified Metal's custom, zero-datasheet hardware discovery pipeline. Rather than hand-writing millions of lines of C/Rust Linux drivers over multi-year reverse-engineering cycles, `Trace2FSM` traps an existing vendor driver inside a thin bare-metal hypervisor, records every electrical/register boundary interaction, classifies every MMIO register and DMA ring symbolically, and induces a **mathematically checkable Mealy Finite-State Machine (`.hcd` Hardware Contract Descriptor)** that our CEGIS synthesizer compiles directly into bare-metal `.pcbm` binaries.

---

## 1. End-to-End Pipeline Architecture

```text
  [ Vendor OS / Binary Driver ]
               │   MMIO Load/Store · IRQ · IOMMU PTE Write
               ▼
  Phase 1: Thin Trap Hypervisor (vmt-probe)
           ARM64 EL2 Stage-2 (m1n1-class) | x86_64 VMX EPT / SVM NPT | QEMU TCG/KVM Twin
               │   Compact Binary Trace Stream (.vmt, 32 B/record, CRC32 framed)
               ▼
  Phase 2: Symbolic Register & DMA Ring Classifier (vm-trace-wasm / trace2fsm-classify)
           Taint & Poll Detection (Fuzzware/uEmu-class) + DMA Pointer Pair Induction (DICE-class)
               │   Typed Register Map (W1C_IRQ | STATUS_POLL | DOORBELL | DMA_BASE | FIFO | CTRL)
               ▼
  Phase 3: Active L* Mealy Automaton Learner (trace2fsm-learn)
           Angluin L* Observation Tables + Hardware Equivalence Oracle + Counterexample Replay
               │   Minimized Peripheral Mealy FSM A_dev = (Q, q0, Sigma_in, Sigma_out, delta, lambda)
               ▼
  Phase 4: Hardware Contract Compiler & Live Silicon Conformance Gate (.hcd)
           Emits QF_ABV SMT Pre/Post-Conditions + Stage-0 IOMMU Rules + Live Hardware Replay Tests
```

---

## 2. Phase-by-Phase Engineering Specification

### Phase 1 — `vmt-probe`: Multi-Platform Hypervisor Trace Capture
**Goal:** Record 100% lossless, cycle-ordered hardware boundary traces from both emulated (`QEMU`) and physical (`x86_64` / `Apple Silicon` / `Snapdragon`) targets without modifying the guest vendor OS.

1. **Uniform Binary Trace Format (`.vmt` v1 — 32 bytes/event, zero allocation):**
   - `timestamp_ns: u64` (monotonic `CNTVCT_EL0` / `RDTSC` / `rdtime` counter)
   - `phys_addr: u64` (exact physical MMIO or IOMMU PTE address)
   - `value: u64` (value written on store, or returned by silicon on load)
   - `pc_hash: u32` (hashed guest driver instruction pointer for callsite clustering)
   - `flags: u16` (`bit0=WRITE`, `bit1..2=WIDTH(1/2/4/8B)`, `bit3=IRQ_PENDING`, `bit4=IOMMU_MAP`, `bit5=BARRIER_PRE`, `bit6=BARRIER_POST`)
   - `irq_vec: u16` (active interrupt line delta observed across the access)
2. **Capture Backends:**
   - **Backend A (`QEMU` VirtIO / PCIe / NVMe / e1000e / PL011 Twin):** Custom QEMU trace plugin (`qemu-plugin-vmt.so`) emitting `.vmt` streams immediately on any laptop/CI runner—zero physical hardware required during initial model development.
   - **Backend B (`Apple Silicon` EL2 `m1n1`-Compatible Proxy):** Unmaps target peripheral `16 KB` Stage-2 pages in `EL2`; traps `ESR_EL2` Data Abort syndromes (`ISS.ISV`), decodes register width/direction, performs the single physical MMIO transaction on behalf of macOS/Linux, logs `.vmt` over USB/UART, and simultaneously shadows `Apple DART` page-table writes so DMA buffers are captured alongside register doorbells.
   - **Backend C (`x86_64` Thin `VMX` EPT / `SVM` NPT Trap):** Minimal `#![no_std]` Type-1 hypervisor shim marking PCIe BAR physical pages non-present in EPT/NPT, single-stepping (`MTF`) MMIO instructions, and mirroring Intel `VT-d` / `AMD-Vi` root/context table writes.

### Phase 2 — Symbolic Register & DMA Ring Classifier (`crates/vm-trace-wasm`)
**Goal:** Automatically classify every observed MMIO offset without datasheets. Already prototyped in `#![no_std]` Rust → Wasm (`public/trace.wasm`) in this repository!

| Register Archetype | Detection Signature in `.vmt` Stream | Generated `.hcd` Invariant |
| :--- | :--- | :--- |
| **`STATUS_POLL`** | Repeated consecutive reads from same `phys_addr` from identical `pc_hash` with bitmask convergence (`val & mask == target`) before proceeding to next write | Bounded spin-wait loop with finite WCET cycle cap $K_{\text{poll}}$ and timeout fault edge |
| **`W1C_IRQ`** | Read returns non-zero mask `M` while `IRQ_PENDING=1`, followed immediately by write of `M` (or `M & subset`) to same offset causing `IRQ_PENDING` to clear `1 → 0` | Mandatory IRQ-clear write rule after servicing RX/completion ring |
| **`DMA_RING_BASE`** | 64-bit write (or paired `LO32`/`HI32` adjacent +0x0/+0x4 writes) whose value lands inside an active IOMMU-mapped RAM aperture (`DART`/`SMMUv3`/`VT-d`) | Mandatory `Stage-0` IOMMU stream lock proving physical pointer stays inside static `.manifest` DMA arena |
| **`DOORBELL`** | Monotonically incrementing small integer writes (`0, 1, 2, ... mod N`) immediately following DMA descriptor writes and a memory barrier (`dsb sy`/`sfence`) | Strict store-barrier ordering rule (`DMA_DESC_WRITE ≺ BARRIER ≺ DOORBELL_WRITE`) |
| **`CONFIG_CTRL`** | One-time boot/reset writes (clock enable, power domain unmask, ring size, MSI-X vector bind) rarely touched during steady-state packet/frame loops | Init-state transition sequence executed once during `Stage-0` handoff |
| **`DATA_FIFO`** | High-entropy repeated writes/reads at identical offset without polling convergence | Bounded burst-transfer length invariant |

### Phase 3 — Active $L^*$ Mealy Automaton Learning (`trace2fsm-learn`)
Passive traces only show *what the vendor driver chose to do*, not the minimal clean protocol or error-recovery boundaries.
1. **Seed Extraction:** Segment raw `.vmt` traces into protocol epochs (`RESET → INIT → ARMED → ACTIVE_IO → IRQ_ACK → QUIESCE`).
2. **Angluin $L^*$ Active Learner:** Maintains an observation table $(S, E, T)$ over abstract hardware symbols (e.g., `WriteCtrl(ENABLE)`, `SetDmaBase(PA)`, `RingDoorbell(idx)`, `PollStatus()`, `AckIrq(mask)`).
   - **Membership Queries:** Answered directly against the `QEMU` device twin or isolated hardware testbed (with automated reset snapshots).
   - **Equivalence Queries:** Checked by differential fuzzing + symbolic branch exploration (`S2E`/`Fuzzware`-style path forks) comparing the candidate Mealy automaton $\mathcal{A}_{\text{dev}}$ against live hardware responses. Any mismatch returns a minimal distinguishing suffix that splits states in $(S, E, T)$.
3. **LLM-Assisted Semantic Naming (Strictly Outside TCB):** An LLM labels states and bitfields (`RX_RING_TAIL`, `VBLANK_IRQ`, `PHY_LINK_UP`) for human readability and links them to `ICC` capabilities—while the *bit-exact register transitions* remain 100% locked by hardware conformance replay.

### Phase 4 — `.hcd` Hardware Contract Descriptor & Conformance Gate
Every learned peripheral freezes into a versioned, checksummed **`.hcd` (Hardware Contract Descriptor)** file containing:
- Device identity (`PCIe VID:DID` or `DeviceTree compatible` string + stepping hash).
- Exact MMIO aperture bounds and classified register table.
- Verified Mealy transition table $\mathcal{A}_{\text{dev}}$ + barrier ordering rules.
- `QF_ABV` SMT assertions directly consumed by **`metal-smt`** so no synthesized `.pcbm` binary can violate register sequencing, forget a barrier before a doorbell, or program a DMA descriptor outside its IOMMU stream.

---

## 3. Implementation Milestones Inside `verified-metal`

| Milestone | Deliverable | Verification Gate |
| :--- | :--- | :--- |
| **M1 (Shipped in v0.2.0)** | `#![no_std]` Rust Wasm **`vm-trace-wasm`** (`public/trace.wasm`) classifying `W1C_IRQ`, `STATUS_POLL`, `DOORBELL`, `DMA_RING_BASE`, `CONFIG_CTRL` & inducing live Mealy FSMs on captured Apple `DCP`/`DART`, ConnectX-7, Intel `NVMe`, and Snapdragon traces | Live browser workbench `#trace2fsm` + Rust unit/Wasm CI gate |
| **M2** | Real QEMU TCG/KVM `.vmt` capture plugin (`tools/vmt-qemu-plugin/`) capturing live `VirtIO-Net`, `VirtIO-GPU`, `NVMe`, and `e1000e` traces from real Linux boot | Byte-exact `.vmt` replay reproduces device state with `0` divergence |
| **M3** | Active $L^*$ learner (`crates/vm-trace-learn/`) emitting `.hcd` files + `metal-smt` assertions | 100% pass on synthetic adversarial peripheral mutation tests |
| **M4** | Physical hardware trace ingestion from Apple Silicon (`m1n1` EL2 bridge) & `x86_64` PCIe `ConnectX`/`E810` | Bare-metal `.pcbm` packet & display demo boots on real hardware |
