# Verified Metal — 3-ISA `x86_64` (`EPT`+`VT-d`), Interleaved BBC Active $L^*$ & `U3` Scale-Up Fuzzing Receipt

**Date:** `2026-12-17`  
**Compute Pool:** `U3` (`exp-metal-p2-u3`, CPU High-RAM, `8` vCPU, `51.0 GiB` RAM, `0.26 CU/hr`, `0.05 CU` burned, torn down immediately with `0` active sessions remaining on `U3`)  
**Target Repository:** `mischa-thisness/verified-metal` (baseline `c6b6437`, Rust `1.100.1`, `Z3 5.5.0`)

---

## 1. Full 3-ISA Parity: Clean-Room `crates/vm-isa-x86_64` (`#![no_std]` `#![forbid(unsafe_code)]`)

Completed full 3-ISA parity (`RV64IM` + `AArch64 EL2` + `x86_64 VMX/EPT/VT-d`) with zero third-party Cargo dependencies and zero heap allocation in the core TCB, enforcing constant-time execution (`CMOVcc` only; zero secret-dependent `Jcc` or memory addresses), mandatory Spectre-v1 `LFENCE` speculation barriers, 4KB `EPT` W^X isolation, locked `VT-d` SLPT DMA containment (`arXiv:2611.28436`), and in-TCB Stage-0 `VCG -> CNF + VMP1 LRAT` admission (`arXiv:2611.28704`):

| Module | Role | `#![no_std]` / Zero-Heap |
|---|---|---|
| [`crates/vm-isa-x86_64/src/decode.rs`](../crates/vm-isa-x86_64/src/decode.rs) | Clean-room Intel SDM variable-length x86-64 decoder/encoder (`MOV`, `ADD`, `SUB`, `XOR`, `AND`, `OR`, `SHL`/`SHR`, `CMP`, `CMOVcc`, `LOAD8/32/64`, `STORE8/32/64`, `LFENCE`, `MFENCE`, `JMP`/`Jcc`, `VMCALL`/`HLT`/`RET`, plus explicit denied privileged/timing traps `RDTSC`, `RDMSR`/`WRMSR`, `CR*`, `CLI`/`STI`, `INVD`, `VMLAUNCH`/`VMXOFF`) | Yes (`const fn`) |
| [`crates/vm-isa-x86_64/src/exec.rs`](../crates/vm-isa-x86_64/src/exec.rs) | Deterministic `X86_64Core` enforcing 4KB-page `EPT` W^X (`16` Code `R|X`, `16` Arena `R|W`, `1` MMIO `UC`, `0` Stage-0 Monitor pages), `8 × 4KB` locked `VT-d` SLPT DMA aperture (`0x2003_8000..0x2004_0000`), and zero-heap `CtTraceLog` recording every `RIP`, branch direction, memory address, and DMA transfer | `X86_64Core`: Yes (`0` heap); `X86_64Emulator`: `std` wrapper |
| [`crates/vm-isa-x86_64/src/verify.rs`](../crates/vm-isa-x86_64/src/verify.rs) | Static CFG + 64-bit interval/known-bits/provenance + secret-taint verifier enforcing zero secret-dependent `Jcc` (requiring `CMOVcc`), zero secret-dependent memory addresses, mandatory `LFENCE` after conditional branches & loads, `MFENCE` before DMA doorbells, `EPT` W^X + `VT-d` DMA containment, counted-loop WCET bounds, and `SmtRefutationOracle` hook | `verify_bundle_no_std`: Yes; full CFG verifier under `std` |
| [`crates/vm-isa-x86_64/src/stage0_vcg.rs`](../crates/vm-isa-x86_64/src/stage0_vcg.rs) | `emit_x86_64_stage0_vcg_packed_cnf` emitting the canonical 19-byte 6-variable / 7-clause packed refutation CNF bound to `stage0-lrat-check::vmp::verify_vmp_container_against_vcg_cnf`, closing `VMP1` dummy-CNF `[[1], [-1]]` forgery (`VmpError::ExpectedCnfMismatch`) on x86-64 | Yes (`0` heap) |
| [`crates/vm-isa-x86_64/src/kernel.rs`](../crates/vm-isa-x86_64/src/kernel.rs) | Verified 53-instruction (`316 B` 4-byte-aligned `.text`) constant-time DMA/VMX micro-kernel (`verified_x86_64_dma_vmx_kernel_vmp_pcbm()`, `454 B`) with branchless `CMOVA` secret clamp, Spectre-v1 `LFENCE` barriers, `MFENCE`-ordered `VT-d` DMA submission, 11-iteration UART TX loop (`"VM_PCBM_OK\n"`), secret `RDI` scrub, and `VMCALL` (`RAX = 93`) | Yes (`const fn`) |
| [`crates/vm-integration/src/lib.rs`](../crates/vm-integration/src/lib.rs) & [`full_stack_pipeline.rs`](../crates/vm-integration/tests/full_stack_pipeline.rs) | `MetalSmtX86_64Oracle` lifting all x86-64 EPT memory, `VT-d` DMA, and loop obligations into `metal-smt` `QF_BV` + `stage0-lrat-check`, proving dynamic `CtTraceLog` invariance across distinct secrets, and killing forged dummy-CNF & machine-code mutants | Integration (`std`) |

### Canonical 3-ISA Proof-Carrying `.pcbm` v1 Bundle Checksums

| ISA Target | Bundle Function | Total Size | Header / `.text` / `VMP1` `.proof` | Bundle IEEE CRC32 | Additional Checksums | Bare-Metal `#![no_std]` Check |
|---|---|---:|---|---|---|---|
| `RV64IM` | `verified_uart_packet_kernel_vmp_pcbm()` | `270 B` | `72 B` / `132 B` / `66 B` | `0x03e03f54` | `VMP1` 19 B CNF + 11 B LRAT | `riscv64gc-unknown-none-elf`: PASS (`0` warnings) |
| `AArch64` (`EL2`) | `verified_aarch64_uart_kernel_vmp_pcbm()` | `278 B` | `72 B` / `140 B` / `66 B` | `0x66a4e22c` | `VMP1` 19 B CNF + 11 B LRAT | `aarch64-unknown-none`: PASS (`0` warnings) |
| `x86_64` (`VMX`/`EPT`/`VT-d`) | `verified_x86_64_dma_vmx_kernel_vmp_pcbm()` | `454 B` | `72 B` / `316 B` / `66 B` | `0x77345f57` | `header=0x58f79198`, `payload=0xefa44fd3`, `text=0xf79c331e`, `proof=0x5f9ba933` | `x86_64-unknown-none`: PASS (`0` warnings) |

### x86-64 Machine-Code & Proof-Forgery Mutant Kill Matrix (`8 / 8` Killed)

| Mutant | Injected Defect | Static Verifier & Stage-0 VCG | Dynamic Hardware Firewall (`X86_64Emulator`) |
|---|---|---|---|
| `Mutant01_MissingLfence` | Replace `LFENCE` after `JAE` bounds check or after `LOAD64` DMA read with `NOP` | Killed (`MissingSpeculationBarrier`) | Static admission denied before boot |
| `Mutant02_SecretDependentJcc` | Replace `CMOVA R9, R8` on secret `RDI` with `JA` branch (plus secret memory index) | Killed (`SecretDependentBranch` / `SecretDependentMemoryAccess`) | Static admission denied before boot |
| `Mutant03_UnclampedEptArenaOob` | Remove `AND R11, 0x3F` clamp & widen guard past 64 KiB EPT Arena | Killed (`ArenaOutOfBounds` / `UnauthorizedMemoryWindow`) | Trapped (`VmExitCause::EptViolationWrite`) |
| `Mutant04_RogueVtdDmaOutOfAperture` | Point `VT-d` DMA descriptor GPA to Stage-0 VMX Monitor RAM (`0x2000_0000`) | Killed (`VtdDmaOutOfBounds`) | Trapped (`VmExitCause::VtdDmaFault`) |
| `Mutant05_MissingMfenceBeforeDma` | Replace `MFENCE` before DMA doorbell write with `NOP` | Killed (`MissingDmaFence`) | Static admission denied before boot |
| `Mutant06_RogueMmioAndStage0Read` | Redirect MMIO to `0xFEE1_0000`, read `0x2000_0000`, write `GUEST_CODE`, or exec `GUEST_ARENA` | Killed (`UnauthorizedMmio` / `MonitorVaultViolation` / `WxViolation`) | Trapped (`EptViolationRead` / `Write` / `Exec`) |
| `Mutant07_PrivilegedRdtscAndCr3` | Inject `RDTSC` timing channel or `MOV CR3, RAX` | Killed (`PrivilegedInstruction`) | Trapped (`TimingChannelDenied` / `PrivilegedInstruction`) |
| `Mutant08_UnboundedLoopAndForgedCnf` | Infinite `JMP -6` loop & valid-CRC dummy-UNSAT `[[1], [-1]]` `VMP1` container | Killed (`UnboundedLoop` / `VmpError::ExpectedCnfMismatch`) | Caught by WCET watchdog (`CycleBudgetExceeded`) |

---

## 2. Interleaved Black-Box Checking (`BBC`, `arXiv:2512.07434`) Active $L^*$ `.hcd` Device-Twin Discovery

Enhanced [`crates/vm-trace-learn/src/bbc.rs`](../crates/vm-trace-learn/src/bbc.rs) and [`crates/vm-trace-learn/src/oracle.rs`](../crates/vm-trace-learn/src/oracle.rs) with an **Interleaved Black-Box Checking (`BBC`)** loop that runs `metal-smt` `QF_BV` bounded model checking (`stage0-lrat-check` slice & binary `LRAT`-verified) inside **every** Active $L^*$ hypothesis round, turning spurious SMT counterexamples directly into Rivest-Schapire observation-table refinements and confirmed SMT witnesses into constructive hardware bug kills.

### 4 Hardware-Contract Twins & `100,000` Conformance Walks (`U3`, `0.120 s`)

| Device Twin | Minimal States | BBC Rounds | Spurious SMT CEX Refined | `metal-smt` BMC UNSAT+LRAT Proofs | Total BMC `LRAT` Steps | `HCD1` Binary Size & CRC32 | Conformance Walks | Transition Steps | Mismatches |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `VirtioNet` (`virtio-net-mmio`) | 7 (`minimal=true`) | 1 | 0 | 4 | 632 | `17,209 B` (`0x9136a563`) | 25,000 | 431,167 | **0** |
| `VirtioBlk` (`virtio-blk-mmio`) | 8 (`minimal=true`) | 1 | 0 | 5 | 838 | `19,426 B` (`0xb36b4120`) | 25,000 | 438,884 | **0** |
| `NvmeQueue` (`pcie-nvme-queue`) | 8 (`minimal=true`) | 1 | 0 | 4 | 825 | `19,428 B` (`0x7dabde54`) | 25,000 | 436,441 | **0** |
| `Smmuv3Vtd` (`smmuv3-vtd-iommu`) | 8 (`minimal=true`) | **2** | **1** | 9 | 1,709 | `19,486 B` (`0xd7fd7967`) | 25,000 | 437,386 | **0** |
| **Total** | **31 states** | **5** | **1** | **22 / 22 Verified** | **4,004** | **4 / 4 `HCD1` Verified** | **100,000** | **1,743,878** | **0** |

### Buggy Hardware Device Mutant Kill Matrix (`4 / 4` Constructively Killed by Interleaved BBC)

| Buggy Device Mutant | Target Twin | Violated Formal BBC Property | Killed in Round | Confirmed Witness Length | Status |
|---|---|---|---:|---:|---|
| `Mutant01_MissingDmaFence_VirtioNet` | `VirtIO-Net` | `NoUnfencedDoorbellAcceptance` | 1 | 6 actions | **KILLED** (replayed 1:1 on black-box oracle) |
| `Mutant02_UnmaskedIrqReentrancy_VirtioBlk` | `VirtIO-Blk` | `NoUnmaskedIrqReentrancy` | 1 | 6 actions | **KILLED** (replayed 1:1 on black-box oracle) |
| `Mutant03_OutOfOrderQueueDoorbell_Nvme` | `NVMe` | `NoPrematureDoorbellBeforeIommuAndQueue` | 1 | 6 actions | **KILLED** (replayed 1:1 on black-box oracle) |
| `Mutant04_RogueIommuFaultBypass_Smmuv3Vtd` | `SMMUv3`/`VT-d` | `NoRogueDmaBypass` | 1 | 5 actions | **KILLED** (replayed 1:1 on black-box oracle) |

---

## 3. `U3` Scale-Up Differential Fuzzing: `100,000` `QF_ABV` (`metal-smt` + `LRAT` vs `Z3 5.5.0`)

Executed on `U3` (`exp-metal-p2-u3`, `8` vCPU, `51.0 GiB` RAM, `seed = 0x5eed000420261217`) via [`crates/vm-integration/examples/u3_scale_fuzz.rs`](../crates/vm-integration/examples/u3_scale_fuzz.rs) and strict fail-closed [`scripts/u3_z3_diff_check.py`](../scripts/u3_z3_diff_check.py) (`z3.parse_smt2_string`). Every `SAT` model was self-evaluated over all root assertions; every `UNSAT` certificate was independently verified in **both** slice and binary wire `LRAT` formats by `stage0-lrat-check`; every single formula was independently cross-checked 1:1 by `Z3 5.5.0`:

| Family | Formulas | `SAT` | `UNSAT` | `stage0-lrat-check` Verified | `LRAT` Steps | Binary `LRAT` Wire Bytes | `LRAT Delete` Steps | `Z3 5.5.0` Agreements | Disagreements | Unknowns |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `bv_arith_bit` (8/16/32/64-bit ALU, carry, shifts, slices) | 20,000 | 10,072 | 9,928 | 9,928 / 9,928 | 3,117,731 | 149,055,813 B | 474,582 | 20,000 / 20,000 | **0** | 0 |
| `bv_mul_wallace` (3/4/5/6/8-bit Wallace + 8/16/32-bit const mul) | 20,000 | 10,046 | 9,954 | 9,954 / 9,954 | 3,383,376 | 402,478,860 B | 1,271,160 | 20,000 / 20,000 | **0** | 0 |
| `qf_abv_arrays` (8/16/32/64-bit ROW, shadowing, Ackermann CEGAR) | 20,000 | 6,711 | 13,289 | 13,289 / 13,289 | 13,289 | 169,446 B | 0 | 20,000 / 20,000 | **0** | 0 |
| `hw_cap_bounds` (64-bit EPT/Stage-2/PMP/VT-d wraparound & disjointness) | 20,000 | 9,959 | 10,041 | 10,041 / 10,041 | 10,041 | 13,305,493 B | 0 | 20,000 / 20,000 | **0** | 0 |
| `bool_bv_mixed` (8/16/32-bit Boolean + BV ITE) | 20,000 | 10,068 | 9,932 | 9,932 / 9,932 | 29,153 | 4,128,809 B | 0 | 20,000 / 20,000 | **0** | 0 |
| **Total** | **100,000** | **46,856** | **53,144** | **53,144 / 53,144 (100%)** | **6,553,590** | **569,138,421 B (542.77 MiB)** | **1,745,742** | **100,000 / 100,000 (100%)** | **0** | **0** |

- **Aggregate CEGAR Telemetry:** `126,711` CEGAR rounds / `26,711` McCarthy array lemmas instantiated (`0` soundness failures).
- **Wall-Clock Timings (`8` vCPU):** `metal-smt` + dual `stage0-lrat-check`: `20.985 s`; parallel `Z3 5.5.0` oracle check: `73.335 s`.

---

## 4. `1,000,000` Fast 3-ISA Structural CDCL+`LRAT` + Stage-0 VCG/Forged-CNF Checks (`U3`, `0.454 s`)

| ISA | Equivalence Checks | Randomized Encode/Decode + CDCL+`LRAT` Steps Verified | Full `#![no_std]` Stage-0 VCG + `VMP1` + Forged-CNF Replays | Failures |
|---|---:|---:|---:|---:|
| `RV64IM` | 333,334 | 333,334 | 336 | **0** |
| `AArch64` | 333,333 | 333,333 | 336 | **0** |
| `x86_64` | 333,333 | 333,333 | 336 | **0** |
| **Total** | **1,000,000** | **1,000,000** | **1,008** | **0** |

---

## 5. Verification Gates & `U3` Compute Hygiene

- **Linux x86-64 `U3` Workspace Gate (`cargo test --workspace --release`):** **100% PASS** (`4.962 s`).
- **Local Full-Stack Gate (`npm run verify`):** **100% PASS** across all 12 Rust test suites (`vm-smt-wasm`, `vm-trace-wasm`, `vm-edge-wasm`, `stage0-lrat-check`, `metal-smt`, `vm-pcbm-format`, `vm-isa-rv64`, `vm-isa-aarch64`, `vm-isa-x86_64`, `vmt-format`, `vm-trace-learn`, `vm-integration`), 3 `#![no_std]` Wasm cores (`+simd128`), 2 bare-metal Stage-0 binaries (`stage0-rv64.bin` & `stage0-aarch64.bin`), `tsc --noEmit`, `3/3` Wasm Node tests, and all Python self-tests.
- **Bare-Metal Cross-Target `#![no_std]` Check (`x86_64-unknown-none`):** `cargo check -p vm-isa-x86_64 --no-default-features --target x86_64-unknown-none` — **PASS (`0` warnings)**.
- **`U3` Compute Hygiene:** `exp-metal-p2-u3` stopped immediately after receipt capture (`U3` balance `2499.95 -> 2499.90 CU`, exact burn `0.05 CU`, `Usage rate: 0.00/hr`, **`0` active sessions remaining on `U3`**).
