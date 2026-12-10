# Verified Metal — Deep Architectural Specification (`v0.1.0`)

This document specifies the end-to-end mechanics of **Verified Metal**: how natural-language or declarative system intent is lowered into **single-pass, zero-OS, mathematically verified bare-metal state machines** (`PCBM` — Proof-Carrying Bare-Metal bundles) executing directly on commercial `x86_64`, `AArch64` (Apple Silicon & Qualcomm Snapdragon), `RV64GC`, and line-rate PCIe/SmartNIC hardware.

---

## 1. Formal Execution Model: Total Bounded Bare-Metal State Machines

Arbitrary Turing-complete binaries admit undecidable safety properties (Rice's Theorem). Verified Metal eliminates undecidability at the architectural root without sacrificing real-world systems expressiveness—using the same principle that makes synchronous hardware RTL and Linux `eBPF` decidable, scaled to full bare-metal workloads.

A Verified Metal workload is a **reactive synchronous state machine** $\mathcal{M} = (S, I, O, s_0, \delta, \mathcal{C})$ where:

- **$S$ (Static Arena State):** A fixed, statically partitioned byte array $M_{\text{arena}} : \text{BitVec}_{64} \to \text{BitVec}_8$ plus architectural register file $R$ (GPRs + SIMD/Vector registers). **Dynamic heap allocation (`malloc`/`free`) does not exist.**
- **$I$ (Hardware Ingress Events):** Bounded hardware input frames read from explicitly mapped DMA RX descriptor rings (NIC packets, NVMe completions, USB/HID events, GNSS/sensor registers) or timer ticks.
- **$O$ (Hardware Egress Effects):** Bounded writes to explicitly mapped DMA TX descriptor rings or display/audio MMIO framebuffers.
- **$\delta : S \times I \to S \times O$ (Total Bounded Step Function):** Every event-handling transition $\delta$ has a **statically proved finite cycle and loop bound** $K_{\max}$. Backward branches require an explicit strictly decreasing ranking witness $r : S \to \mathbb{N}$ ($0 \le r(s') < r(s)$), unrolled or induction-checked in `QF_ABV`.
- **$\mathcal{C}$ (Hardware Capability Envelope):** A tuple $(W_{\text{RAM}}, W_{\text{MMIO}}, W_{\text{DMA}}, E_{\text{net}}, T_{\text{WCET}})$ specifying every physical byte address, IOMMU stream address, remote network endpoint/protocol constraint, and worst-case execution cycle budget the workload may touch.

Because every invocation of $\delta$ terminates within $K_{\max}$ instructions over fixed-width bitvectors and static arrays, **100% of safety, memory-isolation, MMIO-conformance, and functional-equivalence queries over $\delta$ reduce to decidable quantifier-free bitvector-and-array (`QF_ABV`) SMT formulas.**

---

## 2. Stage 1 — Intent-to-Capability Compiler (`ICC`)

When an operator or end user issues a high-level goal—whether a consumer query (*"Render a live terrain map of verified fungal observations within 10 km"*) or an infrastructure policy (*"Terminate WireGuard + BGP anycast at 100 GbE line rate on Mellanox ConnectX-7 with zero packet drops"*):

1. **Dataflow Decomposition:** The untrusted neural front-end decomposes the goal into a typed directed acyclic dataflow graph (`DAG`) of ingress peripherals, protocol state transitions, spatial/cryptographic transforms, and egress peripherals.
2. **Least-Privilege Capability Derivation:** Before a single line of machine code is synthesized, `ICC` derives the **minimal physical hardware envelope** $\mathcal{C}$:
   - Unreferenced peripherals (microphone, camera, persistent storage, sibling PCIe devices, unused NIC queues) are **physically absent** from the Stage-2 / EPT / PMP address map.
   - Network ingress/egress capabilities are compiled directly into packet-header predicates enforced inside the verified TX ring serializer.

---

## 3. Stage 2 — Automated Hypervisor MMIO & DMA Trace Learning (`Trace2FSM`)

The primary obstacle to running bare-metal unikernels across every consumer and commercial device is **undocumented proprietary silicon peripherals** (e.g., Apple Silicon `DCP`/`AIC`/`ANS`/`AGX`, Qualcomm Snapdragon DSP/display/Wi-Fi blocks, and vendor-locked NIC firmware interfaces).

Verified Metal replaces multi-year manual driver reverse-engineering with **`Trace2FSM`**, an automated four-phase peripheral model learner:

```text
Vendor OS / Driver (Guest)
   │  MMIO Load/Store, IRQ, IOMMU DMA Descriptor Writes
   ▼
Thin Trap Hypervisor (ARM64 EL2 Stage-2 / x86 EPT-NPT / m1n1-class proxy)
   │  Timestamped (PC, AccessWidth, PhysAddr, OldVal, NewVal, IRQDelta, DMABuf)
   ▼
Symbolic Register Classifier (Status Poll | Control Mask | FIFO | DMA Ring Ptr)
   │  Active L* Automata Learning + Concolic Path Exploration (S2E / Fuzzware-class)
   ▼
Verified Peripheral Contract (Mealy FSM + Register Bitfield Pre/Post-Conditions)
```

1. **Stage-2 Page-Fault Interception:** The vendor OS boots once inside a thin bare-metal hypervisor (`EL2` Stage-2 MMU on Apple Silicon / Snapdragon, `VMX` EPT on Intel, `SVM` NPT on AMD). Target peripheral MMIO pages are marked non-present in Stage-2 tables, trapping every 8/16/32/64-bit register read and write along with IOMMU (`DART` / `SMMUv3` / `VT-d`) page-table updates.
2. **Register Semantic Classification:** Using taint analysis and symbolic polling detection (building on `Fuzzware`, `DICE`, and `S2E` techniques), `Trace2FSM` classifies each MMIO offset into:
   - **Read-to-Clear / Write-1-to-Clear (`W1C`) IRQ Status**
   - **Ready/Busy Spin-Wait Bitmasks** (bounded timeout invariants)
   - **Command / Doorbell Registers**
   - **DMA Ring Base / Head / Tail Pointers**
3. **Active $L^*$ Mealy Machine Induction:** `Trace2FSM` induces a minimal deterministic finite-state automaton $\mathcal{A}_{\text{dev}}$ governing legal initialization sequences, power/clock gating order, doorbell ordering (`dsb sy` / `sfence`), and DMA ownership handoffs.
4. **Hardware Conformance Locking:** $\mathcal{A}_{\text{dev}}$ is replayed directly against the physical peripheral in emulation (`QEMU` device twin) and on target silicon to confirm state equivalence before publishing the signed **Hardware Contract Descriptor (`.hcd`)**.

---

## 4. Stage 3 — Multi-ISA CEGIS Synthesis & Microarchitectural Superoptimization

Given the formal transition spec $\Phi_{\delta}$ and target `.hcd` peripheral contracts, the synthesizer targets the device's exact native ISA (`x86_64`, `AArch64`, `RV64GC`) in a **Counterexample-Guided Inductive Synthesis (CEGIS)** loop:

### A. Symbolic `QF_ABV` Verification Query
Let $\text{Lift}_{\text{ISA}}(B) : (R, M) \to (R', M', \text{Trace}_{\text{MMIO}}, \text{Fault})$ denote the exact operational bitvector semantics of candidate machine-code block $B$ (derived from authoritative formal ISA specs: ARM ASL / Sail for `AArch64`, Sail for `RV64GC`, and x86-64 bitvector semantics).

The SMT solver (`Bitwuzla` / `Z3`) checks the refutation formula:

$$\exists (R_0, M_0, I) : \text{Pre}(R_0, M_0, I) \land (R', M', T, F) = \text{Lift}_{\text{ISA}}(B)(R_0, M_0) \land \Big(F \neq \text{None} \lor \neg\text{CapSafe}(T, \mathcal{C}) \lor \neg\Phi_{\delta}(R_0, M_0, R', M', T)\Big)$$

- **`SAT` (Counterexample Found):** The solver extracts concrete register/memory/packet values $(R_0^*, M_0^*, I^*)$ breaking safety or functional equivalence. The candidate executes on $(R_0^*, M_0^*, I^*)$ inside a cycle-accurate trace harness, feeding the exact divergence delta back to the neural synthesizer.
- **`UNSAT` (100% Mathematical Proof):** No input across the entire $2^N$ state space can trigger a fault, touch an unauthorized address, violate peripheral FSM protocol $\mathcal{A}_{\text{dev}}$, or deviate from $\Phi_{\delta}$. The solver emits a deterministic **`Alethe` / `LRAT` proof certificate** $\pi$.

### B. Microarchitectural Superoptimization
Once correctness is constrained by $\Phi_{\delta}$, inner dataflow kernels (packet parsing, SIMD vector projection, Mersenne/ChaCha/AES-GCM crypto, audio/pixel blitting) are superoptimized against cycle-accurate pipeline models (`AVX-512` / `AVX2` on Zen 5 & Lion Cove, `NEON` / `SVE2` on Apple M-series & Snapdragon Oryon, `RVV 1.0` on RISC-V), minimizing latency, register spills, and memory traffic without breaking constant-time (`ConstTime`) noninterference.

---

## 5. Stage 4 — Proof-Carrying Bare-Metal (`PCBM`) & `Stage-0` Monitor

A compiled workload ships over the network or from local flash as a compact **`.pcbm` bundle** (typically `16 KB – 256 KB`, replacing gigabyte-scale OS + container + runtime images):

| `.pcbm` Section | Typical Size | Contents |
| :--- | :---: | :--- |
| **`Header & Capability Manifest`** | `512 B` | Target ISA/stepping, static RAM arena geometry, explicit MMIO & IOMMU DMA apertures, WCET cycle bound, SHA-3/Ed25519/Wegman–Carter integrity digest. |
| **`Native Machine Code (.text/.rodata)`** | `8 – 128 KB` | Reloc-free, position-independent bare-metal machine instructions (`x86_64`, `AArch64`, or `RV64GC`) with speculation fences at domain boundaries. |
| **`Proof Certificate (.proof)`** | `4 – 96 KB` | Linear-time checkable `LRAT` / `Alethe` / Lean-kernel proof term attesting that `.text` satisfies the Capability Manifest, `.hcd` peripheral FSMs, and termination bounds. |

### The `Stage-0` Resident Firmware Monitor
Every Verified Metal machine runs a permanent, formally verified **`Stage-0` Monitor** (`< 2,500` LoC, zero dynamic memory, booted directly by UEFI, `m1n1`, `U-Boot`, or OpenSBI):
1. **Linear-Time Proof Check (`< 5 ms`):** Deterministically checks `.proof` against `.text` and `.manifest`. If verification fails by a single bit, admission is aborted before a single instruction of `.text` ever reaches an execution pipeline.
2. **Hardware Firewall Programming:** Programs Stage-2 / EPT / NPT / PMP memory tables and IOMMU (`DART` / `SMMUv3` / `VT-d`) DMA stream tables to physically lock the CPU core and peripherals to `.manifest`.
3. **Zero-OS Bare-Metal Entry:** Jumps the target core straight into `.text` with interrupts routed directly (posted interrupts / user-mode/EL1 direct delivery)—zero scheduler tick noise, zero syscall overhead, zero POSIX translation.

---

## 6. Commercial Networking & Data-Center Collapse

On modern 25G / 100G / 400G networking hardware (NVIDIA ConnectX, Intel E810, AWS Nitro, Broadcom Tomahawk/Jericho host ports), traditional Linux networking traverses:
`NIC DMA → IRQ → NAPI Poll → sk_buff Alloc → Netfilter/eBPF → TCP/IP Stack → Socket Buffer Copy → Syscall Context Switch → Epoll → TLS Library → User Runtime → Serialization`.

Under **Verified Metal**, the entire network service—from PCIe NIC RX/TX completion rings (`Doorbell MMIO + IOMMU-locked Ring Arena`) through TLS 1.3 / WireGuard / QUIC framing down to application state transitions—fuses into **one branch-predictable, zero-copy bare-metal loop pinned to dedicated physical cores**:
- **0 syscalls, 0 context switches, 0 `sk_buff` allocations, 0 kernel/user copies.**
- **Mathematically proved immune** to parser buffer overflows (`Heartbleed`-class bugs), infinite packet-parsing loops, and unauthorized cross-flow memory reads.
