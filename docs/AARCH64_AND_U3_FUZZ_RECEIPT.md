# Verified Metal — Dual-ISA AArch64 (`EL2`) & `U3` `metal-smt` Differential Fuzzing Receipt

**Date:** `2026-12-17`  
**Compute Pool:** `U3` (`exp-metal-smt-u3`, CPU High-RAM, `8` vCPU, `51.0 GiB` RAM, `0.26 CU/hr`, torn down immediately on completion)  
**Target Repository:** `mischa-thisness/verified-metal` (baseline `d2da9d9`, Rust `1.100.1`, Z3 `5.5.0`)

---

## 1. Dual-ISA Completion: `crates/vm-isa-aarch64` (`#![no_std]` `#![forbid(unsafe_code)]`)

Completed clean-room ARMv8-A (`A64`) dual-ISA parity alongside `crates/vm-isa-rv64`, closing the `VMP1` dummy-CNF substitution vector (`arXiv:2611.28704`) on ARM64 `EL2` with zero third-party Cargo dependencies and zero heap in the core TCB:

| Module | Role | `#![no_std]` / Zero-Heap |
|---|---|---|
| [`crates/vm-isa-aarch64/src/decode.rs`](../crates/vm-isa-aarch64/src/decode.rs) | 32-bit `A64` decoder/encoder (`MOVZ/K/N`, `ADR/ADRP`, ALU, bitmask immediates, `CSEL`, `LDR/STR`, branches, `CSDB`/`DSB SY`/`ISB`, `SVC`/`HVC`/`SMC`/`HLT`, `MRS`/`MSR`, `ERET`, `WFI`) | Yes (`const fn`) |
| [`crates/vm-isa-aarch64/src/exec.rs`](../crates/vm-isa-aarch64/src/exec.rs) | Cycle-accurate `EL2`/`EL0` `Aarch64Core` enforcing `VTTBR_EL2` / `HCR_EL2.VM` Stage-2 hardware firewall (`S2AP`, `XN`, `S2_LOCKED` immutability), ARM PL011 UART0 (`0x0900_0000`), and `VBAR_EL2` synchronous trap routing (`ESR_EL2` / `FAR_EL2`) | `Aarch64Core`: Yes (`0` heap); `Aarch64Emulator`: `std` wrapper |
| [`crates/vm-isa-aarch64/src/stage0_vcg.rs`](../crates/vm-isa-aarch64/src/stage0_vcg.rs) | `emit_aarch64_stage0_vcg_packed_cnf` emitting the canonical 19-byte 6-variable / 7-clause packed refutation CNF bound to `stage0-lrat-check::vmp::verify_vmp_container_against_vcg_cnf` | Yes (`0` heap) |
| [`crates/vm-isa-aarch64/src/verify.rs`](../crates/vm-isa-aarch64/src/verify.rs) | Static `.pcbm` A64 verifier: strict instruction whitelist, W^X CFI, optional zero-backward-branch DAG mode (`forbid_backward_branches`), counted-loop induction ranking + static WCET proof, 64-bit interval/provenance abstract interpretation, valid `SVC`/`HVC`/`HLT` exit checks, and `SmtRefutationOracle` hook | `verify_bundle_no_std`: Yes; full CFG verifier under `std` |
| [`crates/vm-isa-aarch64/src/kernel.rs`](../crates/vm-isa-aarch64/src/kernel.rs) | Built-in 35-instruction (`140 B`) verified AArch64 PL011 UART packet kernel (`verified_aarch64_uart_kernel_vmp_pcbm()`, `278 B`) with `AND`+`CSDB` clamp, `CMP`/`B.HS`+`CSDB` bounds check, 11-iteration counted TX loop (`"VM_PCBM_OK\n"`), `DSB SY`, `SVC #0` (`x8 = 93`), and embedded 66-byte `VMP1` proof | Yes (`const fn`) |
| [`crates/vm-integration/src/lib.rs`](../crates/vm-integration/src/lib.rs) & [`full_stack_pipeline.rs`](../crates/vm-integration/tests/full_stack_pipeline.rs) | `MetalSmtAarch64Oracle` + end-to-end AArch64 Stage-0 VCG+LRAT admission, `metal-smt` `QF_BV` proof checking, `Aarch64Emulator` Stage-2 boot, `[[1], [-1]]` dummy-CNF forgery rejection (`VmpError::ExpectedCnfMismatch`), and unclamped Stage-2 OOB mutant static + runtime fault trap (`TrapCause::Stage2DataAbortWrite`) | Integration (`std`) |

### Local Verification Gate Results

- `cargo test -p vm-isa-aarch64`: **11 / 11 PASS** (`1` unit test in `kernel.rs` + `10` integration tests in `pcbm_aarch64_vertical_slice.rs`, `0` warnings; kills `5/5` real A64 binary mutants statically and dynamically, proves `VmpError::ExpectedCnfMismatch` on forged `[[1], [-1]]` CNFs, verifies `EL2 -> ERET -> EL0 -> SVC -> VBAR_EL2 -> WFI` round-trip).
- `cargo check -p vm-isa-aarch64 --no-default-features`: **PASS** (`0` warnings).
- `cargo check -p vm-isa-aarch64 --no-default-features --target aarch64-unknown-none`: **PASS** (`0` warnings).
- `npm run verify`: **100% PASS** (`11` Rust crate suites including `vm-isa-aarch64` & `vm-integration` `6/6`, all `3` `#![no_std]` Wasm cores built & verified, bare-metal `vm-stage0` RV64GC binary built, `tsc --noEmit`, `3/3` Wasm Node tests, and all Python self-tests).

---

## 2. `U3` Differential Fuzzing: `metal-smt` (`QF_ABV` + `LRAT`) vs `Z3 5.5.0`

Executed across `10,000` deterministic randomized `QF_ABV` formulas (`seed = 0x5eed000320261217`) spanning 5 distinct theory/arithmetic families (`2,000` formulas each). Every `SAT` model was self-evaluated over the root assertions; every `UNSAT` certificate was independently checked in **both** slice and binary wire `LRAT` formats via `stage0-lrat-check`; every single formula was independently solved 1:1 by `Z3 5.5.0` (`QF_ABV`).

| Family | Formulas | `SAT` | `UNSAT` | `stage0-lrat-check` Verified | `Z3 5.5.0` Agreements | Soundness Disagreements | Unknowns |
|---|---:|---:|---:|---:|---:|---:|---:|
| `bv_arith_bit` (8/16/32/64-bit ALU, carry/borrow, shifts, slices) | 2,000 | 1,538 | 462 | 462 / 462 | 2,000 / 2,000 | **0** | 0 |
| `bv_mul_wallace` (4/6/8-bit general Wallace multiplier) | 2,000 | 1,154 | 846 | 846 / 846 | 2,000 / 2,000 | **0** | 0 |
| `qf_abv_arrays` (8/16/32/64-bit ROW, shadowing, Ackermann CEGAR) | 2,000 | 609 | 1,391 | 1,391 / 1,391 | 2,000 / 2,000 | **0** | 0 |
| `hw_cap_bounds` (64-bit Arena/MMIO/DMA wraparound & Stage-0 disjointness) | 2,000 | 980 | 1,020 | 1,020 / 1,020 | 2,000 / 2,000 | **0** | 0 |
| `bool_bv_mixed` (8/16/32-bit Boolean + BV + Array combinations) | 2,000 | 1,965 | 35 | 35 / 35 | 2,000 / 2,000 | **0** | 0 |
| **Total** | **10,000** | **6,246** | **3,754** | **3,754 / 3,754 (100%)** | **10,000 / 10,000 (100%)** | **0** | **0** |

### Aggregate Proof & CEGAR Telemetry

- **Total `LRAT` proof steps verified by `stage0-lrat-check`:** `61,108,763` (`0` failures)
- **Total binary `LRAT` wire bytes encoded & checked:** `14,111,327,882` B (`13.14 GiB`)
- **Total learned-clause deletions (`LRAT Delete` steps exercised):** `56,558,381`
- **Total CEGAR rounds / McCarthy array lemmas instantiated:** `12,444` rounds / `2,876` lemmas
- **Wall-clock timings (`8` vCPU):** `metal-smt` + dual `stage0-lrat-check`: `561.422 s`; parallel `Z3 5.5.0` oracle check: `9.835 s`

---

## 3. `Trace2FSM` Active Angluin $L^*$ Conformance & `5/5` Capability Mutant Gate (`U3`)

| Peripheral Oracle | Minimal States | Membership Queries | Equivalence Queries | Random Walks | Transition Steps | Mismatches | `metal-smt` IOMMU `LRAT` Proof | Rogue DMA Counterexample | Exported `.hcd` SMT-LIB2 (`Z3 5.5.0`) |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| `VirtioNet` | 7 (`minimal=true`) | 576 | 1 | 10,000 | 172,753 | **0** | `1,097 B` (UNSAT + LRAT OK) | `0x80000000` | `sat` (well-formed) |
| `NvmeQueue` | 8 (`minimal=true`) | 657 | 1 | 10,000 | 175,377 | **0** | `1,097 B` (UNSAT + LRAT OK) | `0x80000000` | `sat` (well-formed) |
| `AppleDcpDart` | 8 (`minimal=true`) | 722 | 2 | 10,000 | 175,311 | **0** | `1,097 B` (UNSAT + LRAT OK) | `0x80000000` | `sat` (well-formed) |
| **Total** | **23 states** | **1,955** | **4** | **30,000** | **523,441** | **0** | **3 / 3 Verified** | **3 / 3 Exact** | **3 / 3 Valid** |

- **Real RV64IM Binary Capability Mutants Killed (`5 / 5`):** `Mutant01_UnclampedStoreOob`, `Mutant02_RogueMmioWrite`, `Mutant03_Stage0VaultRead`, `Mutant04_UnboundedLoop`, `Mutant05_PrivilegeEscalation` (each killed statically by `verify_bundle_with_oracle` + `metal-smt` AND dynamically by locked-PMP hardware trap / WCET watchdog).
- **Python `Z3 5.5.0` PCBM Symbolic Verifier Gate (`scripts/verify_pcbm_demo.py --self-test`):** **PASS** (`1/1` proved UNSAT, `5/5` mutants killed).
- **Compute Hygiene:** `exp-metal-smt-u3` stopped immediately after capturing JSON results (`0` active sessions remaining on `U3`).
