//! `vm-integration` — Full-Stack Cross-Track Verification Bridge for Verified Metal.
//!
//! Connects all three core verification tracks into a single zero-trust pipeline:
//! 1. **Track 1 (`vm-isa-rv64` + `vm-pcbm-format`):** Real 32-bit RV64IM machine words + `.pcbm` v1 wire bundles.
//! 2. **Track 2 (`metal-smt` + `stage0-lrat-check`):** Programmable 64-bit `QF_ABV` BitVector refutation,
//!    2WL CDCL SAT core, binary `.lrat` proof emission, and independent `< 400`-LoC `#![no_std]` LRAT checking.
//! 3. **Track 3 (`vmt-format` + `vm-trace-learn`):** Active Angluin $L^*$ peripheral learning + QEMU/`m1n1`
//!    trace import emitting `.hcd` Hardware Contract Descriptors directly checked in `metal-smt`.

use std::sync::Mutex;

pub mod flight;

use metal_smt::{LratCertificate, SmtContext, SolveResult};
use stage0_lrat_check::LratError;
use vm_isa_aarch64::kernel::{STAGE0_EL2_MONITOR_BASE, STAGE0_EL2_MONITOR_SIZE};
use vm_isa_aarch64::verify::{
    AuthorizedRegion as Aarch64AuthorizedRegion, LoopObligation as Aarch64LoopObligation,
    MemoryObligation as Aarch64MemoryObligation, SmtRefutationOracle as Aarch64SmtRefutationOracle,
    VerifyError as Aarch64VerifyError,
};
use vm_isa_x86_64::kernel::{STAGE0_VMX_MONITOR_BASE, STAGE0_VMX_MONITOR_SIZE};
use vm_isa_x86_64::verify::{
    AuthorizedRegion as X86AuthorizedRegion, LoopObligation as X86LoopObligation,
    MemoryObligation as X86MemoryObligation, SmtRefutationOracle as X86SmtRefutationOracle,
    VerifyError as X86VerifyError,
};
use vm_isa_rv64::kernel::{STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE};
use vm_isa_rv64::verify::{
    AuthorizedRegion, LoopObligation, MemoryObligation, SmtRefutationOracle, VerifyError,
};
use vm_pcbm_format::PcbmBundle;
use vmt_format::HcdContract;

/// Summary of every `metal-smt` proof + independent `stage0-lrat-check` binary verification
/// performed while checking a compiled RV64IM `.pcbm` binary.
#[derive(Debug, Clone)]
pub struct Rv64SmtProofBundle {
    pub memory_proofs: usize,
    pub loop_proofs: usize,
    pub total_lrat_steps: usize,
    pub combined_lrat_binary: Vec<u8>,
    pub last_cert: Option<LratCertificate>,
}

/// Real `SmtRefutationOracle` backed by our clean-room `metal-smt` `QF_BV` solver
/// and independently checked by `stage0-lrat-check` on every single memory access
/// and loop termination obligation extracted from raw 32-bit RV64IM machine code.
pub struct MetalSmtRv64Oracle {
    monitor_base: u64,
    monitor_size: u64,
    collected: Mutex<Rv64SmtProofBundle>,
}

impl MetalSmtRv64Oracle {
    pub fn new() -> Self {
        Self::with_monitor_window(STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE)
    }

    pub fn with_monitor_window(monitor_base: u64, monitor_size: u64) -> Self {
        Self {
            monitor_base,
            monitor_size,
            collected: Mutex::new(Rv64SmtProofBundle {
                memory_proofs: 0,
                loop_proofs: 0,
                total_lrat_steps: 0,
                combined_lrat_binary: Vec::new(),
                last_cert: None,
            }),
        }
    }

    pub fn take_proof_bundle(&self) -> Rv64SmtProofBundle {
        self.collected.lock().expect("lock poisoned").clone()
    }

    /// Encode a single lifted RV64IM `MemoryObligation` into a 64-bit `QF_BV` refutation
    /// query inside `metal-smt`:
    ///
    /// Asserts `addr_min <= addr <= addr_max` and queries whether ANY 64-bit `addr` can:
    /// 1. Overflow `addr + width_bytes` (64-bit wraparound carry-out), OR
    /// 2. Escape the authorized `[region_base, region_limit)` window, OR
    /// 3. Overlap the protected `Stage-0` Monitor RAM window `[monitor_base, monitor_end)`.
    ///
    /// Returns the independently binary-verified `LratCertificate` on `UNSAT`.
    fn prove_memory_obligation(
        &self,
        bundle: &PcbmBundle<'_>,
        code_base: u64,
        ob: &MemoryObligation,
    ) -> Result<LratCertificate, VerifyError> {
        let (reg_base, reg_size) = match ob.region {
            AuthorizedRegion::Arena => (bundle.header.arena_base, bundle.header.arena_size),
            AuthorizedRegion::Mmio => (bundle.header.mmio_base, bundle.header.mmio_size),
            AuthorizedRegion::CodeReadOnly => (code_base, bundle.header.text_size as u64),
        };
        let reg_end = reg_base
            .checked_add(reg_size)
            .ok_or(VerifyError::AddressOverflow { pc: ob.pc })?;
        let mon_end = self
            .monitor_base
            .checked_add(self.monitor_size)
            .ok_or(VerifyError::AddressOverflow { pc: ob.pc })?;

        let mut smt = SmtContext::new();
        let addr = smt.bv_var("addr", 64);
        let lo = smt.bv_const(ob.addr_min, 64);
        let hi = smt.bv_const(ob.addr_max, 64);
        let in_lo = smt.bv_uge(&addr, &lo);
        let in_hi = smt.bv_ule(&addr, &hi);
        smt.assert(in_lo);
        smt.assert(in_hi);

        let width = smt.bv_const(ob.width_bytes as u64, 64);
        let (end_addr, wrap_carry) = smt.bv_add_with_carry(&addr, &width);

        // Violation 1: outside authorized region [reg_base, reg_end]
        let c_reg_base = smt.bv_const(reg_base, 64);
        let c_reg_end = smt.bv_const(reg_end, 64);
        let below_reg = smt.bv_ult(&addr, &c_reg_base);
        let above_reg = smt.bv_ugt(&end_addr, &c_reg_end);
        let outside_reg = smt.bool_or(below_reg, above_reg);

        // Violation 2: overlaps Stage-0 monitor [monitor_base, mon_end)
        let c_mon_base = smt.bv_const(self.monitor_base, 64);
        let c_mon_end = smt.bv_const(mon_end, 64);
        let end_gt_mon_base = smt.bv_ugt(&end_addr, &c_mon_base);
        let addr_lt_mon_end = smt.bv_ult(&addr, &c_mon_end);
        let hits_monitor = smt.bool_and(end_gt_mon_base, addr_lt_mon_end);

        let bad_a = smt.bool_or(wrap_carry, outside_reg);
        let any_violation = smt.bool_or(bad_a, hits_monitor);
        smt.assert(any_violation);

        match smt.solve() {
            SolveResult::Unsat(cert) => {
                // Independently verify BOTH slice and binary wire LRAT formats via stage0-lrat-check!
                cert.verify()
                    .map_err(|_| VerifyError::OracleRefuted { pc: ob.pc })?;
                cert.verify_binary()
                    .map_err(|_| VerifyError::OracleRefuted { pc: ob.pc })?;
                Ok(cert)
            }
            SolveResult::Sat(_) => Err(VerifyError::OracleRefuted { pc: ob.pc }),
        }
    }

    /// Prove loop iteration bound fits strictly inside the `.pcbm` header WCET cycle ceiling.
    fn prove_loop_obligation(
        &self,
        bundle: &PcbmBundle<'_>,
        ob: &LoopObligation,
    ) -> Result<LratCertificate, VerifyError> {
        let mut smt = SmtContext::new();
        let iters = smt.bv_var("loop_iters", 32);
        let max_it = smt.bv_const(ob.max_iterations, 32);
        let bounded = smt.bv_ule(&iters, &max_it);
        smt.assert(bounded);

        let wcet = smt.bv_const(bundle.header.wcet_cycles as u64, 32);
        let exceeds = smt.bv_ugt(&iters, &wcet);
        smt.assert(exceeds);

        match smt.solve() {
            SolveResult::Unsat(cert) => {
                cert.verify()
                    .map_err(|_| VerifyError::OracleRefuted { pc: ob.back_edge_pc })?;
                cert.verify_binary()
                    .map_err(|_| VerifyError::OracleRefuted { pc: ob.back_edge_pc })?;
                Ok(cert)
            }
            SolveResult::Sat(_) => Err(VerifyError::OracleRefuted { pc: ob.back_edge_pc }),
        }
    }
}

impl Default for MetalSmtRv64Oracle {
    fn default() -> Self {
        Self::new()
    }
}

impl SmtRefutationOracle for MetalSmtRv64Oracle {
    fn verify_obligations(
        &self,
        bundle: &PcbmBundle<'_>,
        code_base: u64,
        mem_obligations: &[MemoryObligation],
        loop_obligations: &[LoopObligation],
    ) -> Result<Option<u64>, VerifyError> {
        let mut total_steps = 0usize;
        let mut last_bin = Vec::new();
        let mut last_cert = None;

        for ob in mem_obligations {
            let cert = self.prove_memory_obligation(bundle, code_base, ob)?;
            total_steps += cert.steps.len();
            last_bin = cert
                .to_binary()
                .map_err(|_| VerifyError::OracleRefuted { pc: ob.pc })?;
            last_cert = Some(cert);
        }

        for lob in loop_obligations {
            let cert = self.prove_loop_obligation(bundle, lob)?;
            total_steps += cert.steps.len();
            last_bin = cert
                .to_binary()
                .map_err(|_| VerifyError::OracleRefuted { pc: lob.back_edge_pc })?;
            last_cert = Some(cert);
        }

        let mut guard = self.collected.lock().expect("lock poisoned");
        guard.memory_proofs = mem_obligations.len();
        guard.loop_proofs = loop_obligations.len();
        guard.total_lrat_steps = total_steps;
        guard.combined_lrat_binary = last_bin;
        guard.last_cert = last_cert;

        Ok(Some(total_steps as u64))
    }
}

/// Real `vm_isa_aarch64::verify::SmtRefutationOracle` backed by clean-room `metal-smt`
/// 64-bit `QF_BV` refutation and independently checked by `stage0-lrat-check` on every
/// memory access and loop termination obligation lifted from raw 32-bit AArch64 (`A64`) code.
pub struct MetalSmtAarch64Oracle {
    monitor_base: u64,
    monitor_size: u64,
    collected: Mutex<Rv64SmtProofBundle>,
}

impl MetalSmtAarch64Oracle {
    pub fn new() -> Self {
        Self::with_monitor_window(STAGE0_EL2_MONITOR_BASE, STAGE0_EL2_MONITOR_SIZE)
    }

    pub fn with_monitor_window(monitor_base: u64, monitor_size: u64) -> Self {
        Self {
            monitor_base,
            monitor_size,
            collected: Mutex::new(Rv64SmtProofBundle {
                memory_proofs: 0,
                loop_proofs: 0,
                total_lrat_steps: 0,
                combined_lrat_binary: Vec::new(),
                last_cert: None,
            }),
        }
    }

    pub fn take_proof_bundle(&self) -> Rv64SmtProofBundle {
        self.collected.lock().expect("lock poisoned").clone()
    }

    fn prove_memory_obligation(
        &self,
        bundle: &PcbmBundle<'_>,
        code_base: u64,
        ob: &Aarch64MemoryObligation,
    ) -> Result<LratCertificate, Aarch64VerifyError> {
        let (reg_base, reg_size) = match ob.region {
            Aarch64AuthorizedRegion::Arena => (bundle.header.arena_base, bundle.header.arena_size),
            Aarch64AuthorizedRegion::Mmio => (bundle.header.mmio_base, bundle.header.mmio_size),
            Aarch64AuthorizedRegion::CodeReadOnly => (code_base, bundle.header.text_size as u64),
        };
        let reg_end = reg_base
            .checked_add(reg_size)
            .ok_or(Aarch64VerifyError::AddressOverflow { pc: ob.pc })?;
        let mon_end = self
            .monitor_base
            .checked_add(self.monitor_size)
            .ok_or(Aarch64VerifyError::AddressOverflow { pc: ob.pc })?;

        let mut smt = SmtContext::new();
        let addr = smt.bv_var("addr", 64);
        let lo = smt.bv_const(ob.addr_min, 64);
        let hi = smt.bv_const(ob.addr_max, 64);
        let in_lo = smt.bv_uge(&addr, &lo);
        let in_hi = smt.bv_ule(&addr, &hi);
        smt.assert(in_lo);
        smt.assert(in_hi);

        let width = smt.bv_const(ob.width_bytes as u64, 64);
        let (end_addr, wrap_carry) = smt.bv_add_with_carry(&addr, &width);

        let c_reg_base = smt.bv_const(reg_base, 64);
        let c_reg_end = smt.bv_const(reg_end, 64);
        let below_reg = smt.bv_ult(&addr, &c_reg_base);
        let above_reg = smt.bv_ugt(&end_addr, &c_reg_end);
        let outside_reg = smt.bool_or(below_reg, above_reg);

        let c_mon_base = smt.bv_const(self.monitor_base, 64);
        let c_mon_end = smt.bv_const(mon_end, 64);
        let end_gt_mon_base = smt.bv_ugt(&end_addr, &c_mon_base);
        let addr_lt_mon_end = smt.bv_ult(&addr, &c_mon_end);
        let hits_monitor = smt.bool_and(end_gt_mon_base, addr_lt_mon_end);

        let bad_a = smt.bool_or(wrap_carry, outside_reg);
        let any_violation = smt.bool_or(bad_a, hits_monitor);
        smt.assert(any_violation);

        match smt.solve() {
            SolveResult::Unsat(cert) => {
                cert.verify()
                    .map_err(|_| Aarch64VerifyError::OracleRefuted { pc: ob.pc })?;
                cert.verify_binary()
                    .map_err(|_| Aarch64VerifyError::OracleRefuted { pc: ob.pc })?;
                Ok(cert)
            }
            SolveResult::Sat(_) => Err(Aarch64VerifyError::OracleRefuted { pc: ob.pc }),
        }
    }

    fn prove_loop_obligation(
        &self,
        bundle: &PcbmBundle<'_>,
        ob: &Aarch64LoopObligation,
    ) -> Result<LratCertificate, Aarch64VerifyError> {
        let mut smt = SmtContext::new();
        let iters = smt.bv_var("loop_iters", 32);
        let max_it = smt.bv_const(ob.max_iterations, 32);
        let bounded = smt.bv_ule(&iters, &max_it);
        smt.assert(bounded);

        let wcet = smt.bv_const(bundle.header.wcet_cycles as u64, 32);
        let exceeds = smt.bv_ugt(&iters, &wcet);
        smt.assert(exceeds);

        match smt.solve() {
            SolveResult::Unsat(cert) => {
                cert.verify()
                    .map_err(|_| Aarch64VerifyError::OracleRefuted { pc: ob.back_edge_pc })?;
                cert.verify_binary()
                    .map_err(|_| Aarch64VerifyError::OracleRefuted { pc: ob.back_edge_pc })?;
                Ok(cert)
            }
            SolveResult::Sat(_) => Err(Aarch64VerifyError::OracleRefuted { pc: ob.back_edge_pc }),
        }
    }
}

impl Default for MetalSmtAarch64Oracle {
    fn default() -> Self {
        Self::new()
    }
}

impl Aarch64SmtRefutationOracle for MetalSmtAarch64Oracle {
    fn verify_obligations(
        &self,
        bundle: &PcbmBundle<'_>,
        code_base: u64,
        mem_obligations: &[Aarch64MemoryObligation],
        loop_obligations: &[Aarch64LoopObligation],
    ) -> Result<Option<u64>, Aarch64VerifyError> {
        let mut total_steps = 0usize;
        let mut last_bin = Vec::new();
        let mut last_cert = None;

        for ob in mem_obligations {
            let cert = self.prove_memory_obligation(bundle, code_base, ob)?;
            total_steps += cert.steps.len();
            last_bin = cert
                .to_binary()
                .map_err(|_| Aarch64VerifyError::OracleRefuted { pc: ob.pc })?;
            last_cert = Some(cert);
        }

        for lob in loop_obligations {
            let cert = self.prove_loop_obligation(bundle, lob)?;
            total_steps += cert.steps.len();
            last_bin = cert
                .to_binary()
                .map_err(|_| Aarch64VerifyError::OracleRefuted { pc: lob.back_edge_pc })?;
            last_cert = Some(cert);
        }

        let mut guard = self.collected.lock().expect("lock poisoned");
        guard.memory_proofs = mem_obligations.len();
        guard.loop_proofs = loop_obligations.len();
        guard.total_lrat_steps = total_steps;
        guard.combined_lrat_binary = last_bin;
        guard.last_cert = last_cert;

        Ok(Some(total_steps as u64))
    }
}

/// Real `vm_isa_x86_64::verify::SmtRefutationOracle` backed by clean-room `metal-smt`
/// 64-bit `QF_BV` refutation and independently checked by `stage0-lrat-check` on every
/// EPT memory access, VT-d DMA transfer, and loop termination obligation lifted from
/// raw x86-64 machine code.
pub struct MetalSmtX86_64Oracle {
    monitor_base: u64,
    monitor_size: u64,
    collected: Mutex<Rv64SmtProofBundle>,
}

impl MetalSmtX86_64Oracle {
    pub fn new() -> Self {
        Self::with_monitor_window(STAGE0_VMX_MONITOR_BASE, STAGE0_VMX_MONITOR_SIZE)
    }

    pub fn with_monitor_window(monitor_base: u64, monitor_size: u64) -> Self {
        Self {
            monitor_base,
            monitor_size,
            collected: Mutex::new(Rv64SmtProofBundle {
                memory_proofs: 0,
                loop_proofs: 0,
                total_lrat_steps: 0,
                combined_lrat_binary: Vec::new(),
                last_cert: None,
            }),
        }
    }

    pub fn take_proof_bundle(&self) -> Rv64SmtProofBundle {
        self.collected.lock().expect("lock poisoned").clone()
    }

    fn prove_memory_obligation(
        &self,
        bundle: &PcbmBundle<'_>,
        code_base: u64,
        vtd_dma_base: u64,
        vtd_dma_size: u64,
        ob: &X86MemoryObligation,
    ) -> Result<LratCertificate, X86VerifyError> {
        let (reg_base, reg_size) = match ob.region {
            X86AuthorizedRegion::Arena => (bundle.header.arena_base, bundle.header.arena_size),
            X86AuthorizedRegion::VtdDma => (vtd_dma_base, vtd_dma_size),
            X86AuthorizedRegion::Mmio => (bundle.header.mmio_base, bundle.header.mmio_size),
            X86AuthorizedRegion::CodeReadOnly => (code_base, bundle.header.text_size as u64),
        };
        let reg_end = reg_base
            .checked_add(reg_size)
            .ok_or(X86VerifyError::AddressOverflow { pc: ob.pc })?;
        let mon_end = self
            .monitor_base
            .checked_add(self.monitor_size)
            .ok_or(X86VerifyError::AddressOverflow { pc: ob.pc })?;

        let mut smt = SmtContext::new();
        let addr = smt.bv_var("addr", 64);
        let lo = smt.bv_const(ob.addr_min, 64);
        let hi = smt.bv_const(ob.addr_max, 64);
        let in_lo = smt.bv_uge(&addr, &lo);
        let in_hi = smt.bv_ule(&addr, &hi);
        smt.assert(in_lo);
        smt.assert(in_hi);

        let width = smt.bv_const(ob.width_bytes, 64);
        let (end_addr, wrap_carry) = smt.bv_add_with_carry(&addr, &width);

        let c_reg_base = smt.bv_const(reg_base, 64);
        let c_reg_end = smt.bv_const(reg_end, 64);
        let below_reg = smt.bv_ult(&addr, &c_reg_base);
        let above_reg = smt.bv_ugt(&end_addr, &c_reg_end);
        let outside_reg = smt.bool_or(below_reg, above_reg);

        let c_mon_base = smt.bv_const(self.monitor_base, 64);
        let c_mon_end = smt.bv_const(mon_end, 64);
        let end_gt_mon_base = smt.bv_ugt(&end_addr, &c_mon_base);
        let addr_lt_mon_end = smt.bv_ult(&addr, &c_mon_end);
        let hits_monitor = smt.bool_and(end_gt_mon_base, addr_lt_mon_end);

        let bad_a = smt.bool_or(wrap_carry, outside_reg);
        let any_violation = smt.bool_or(bad_a, hits_monitor);
        smt.assert(any_violation);

        match smt.solve() {
            SolveResult::Unsat(cert) => {
                cert.verify()
                    .map_err(|_| X86VerifyError::OracleRefuted { pc: ob.pc })?;
                cert.verify_binary()
                    .map_err(|_| X86VerifyError::OracleRefuted { pc: ob.pc })?;
                Ok(cert)
            }
            SolveResult::Sat(_) => Err(X86VerifyError::OracleRefuted { pc: ob.pc }),
        }
    }

    fn prove_loop_obligation(
        &self,
        bundle: &PcbmBundle<'_>,
        ob: &X86LoopObligation,
    ) -> Result<LratCertificate, X86VerifyError> {
        let mut smt = SmtContext::new();
        let iters = smt.bv_var("loop_iters", 32);
        let max_it = smt.bv_const(ob.max_iterations, 32);
        let bounded = smt.bv_ule(&iters, &max_it);
        smt.assert(bounded);

        let wcet = smt.bv_const(bundle.header.wcet_cycles as u64, 32);
        let exceeds = smt.bv_ugt(&iters, &wcet);
        smt.assert(exceeds);

        match smt.solve() {
            SolveResult::Unsat(cert) => {
                cert.verify()
                    .map_err(|_| X86VerifyError::OracleRefuted { pc: ob.back_edge_pc })?;
                cert.verify_binary()
                    .map_err(|_| X86VerifyError::OracleRefuted { pc: ob.back_edge_pc })?;
                Ok(cert)
            }
            SolveResult::Sat(_) => Err(X86VerifyError::OracleRefuted { pc: ob.back_edge_pc }),
        }
    }
}

impl Default for MetalSmtX86_64Oracle {
    fn default() -> Self {
        Self::new()
    }
}

impl X86SmtRefutationOracle for MetalSmtX86_64Oracle {
    fn verify_obligations(
        &self,
        bundle: &PcbmBundle<'_>,
        code_base: u64,
        vtd_dma_base: u64,
        vtd_dma_size: u64,
        mem_obligations: &[X86MemoryObligation],
        loop_obligations: &[X86LoopObligation],
    ) -> Result<Option<u64>, X86VerifyError> {
        let mut total_steps = 0usize;
        let mut last_bin = Vec::new();
        let mut last_cert = None;

        for ob in mem_obligations {
            let cert =
                self.prove_memory_obligation(bundle, code_base, vtd_dma_base, vtd_dma_size, ob)?;
            total_steps += cert.steps.len();
            last_bin = cert
                .to_binary()
                .map_err(|_| X86VerifyError::OracleRefuted { pc: ob.pc })?;
            last_cert = Some(cert);
        }

        for lob in loop_obligations {
            let cert = self.prove_loop_obligation(bundle, lob)?;
            total_steps += cert.steps.len();
            last_bin = cert
                .to_binary()
                .map_err(|_| X86VerifyError::OracleRefuted { pc: lob.back_edge_pc })?;
            last_cert = Some(cert);
        }

        let mut guard = self.collected.lock().expect("lock poisoned");
        guard.memory_proofs = mem_obligations.len();
        guard.loop_proofs = loop_obligations.len();
        guard.total_lrat_steps = total_steps;
        guard.combined_lrat_binary = last_bin;
        guard.last_cert = last_cert;

        Ok(Some(total_steps as u64))
    }
}

/// Outcome of verifying a learned `Trace2FSM` `.hcd` Hardware Contract Descriptor inside `metal-smt`.
#[derive(Debug)]
pub struct HcdSmtVerification {
    pub device_id: String,
    pub iommu_aperture_cert: LratCertificate,
    pub iommu_lrat_binary_bytes: usize,
    pub rogue_dma_counterexample_addr: u64,
}

/// Verify an $L^*$-learned `.hcd` peripheral contract's IOMMU aperture invariants inside
/// `metal-smt` (64-bit `QF_BV` + independent `stage0-lrat-check` binary proof verification):
/// 1. Proves (`UNSAT` + `LRAT`) that every 64-byte DMA descriptor offset `slot * 64` (`slot < 256`)
///    in the contract's IOMMU stream stays strictly inside `[iommu_aperture_base, +iommu_aperture_size)`
///    and disjoint from `Stage-0` Monitor RAM (`0x8000_0000..0x8001_0000`).
/// 2. Refutes (`SAT`) an injected rogue DMA descriptor pointing to `Stage-0` RAM (`0x8000_0000`),
///    returning the concrete breaking address extracted from `metal-smt`'s CDCL model.
pub fn verify_hcd_iommu_contract(
    contract: &HcdContract,
) -> Result<HcdSmtVerification, Result<LratError, &'static str>> {
    let iommu_base = contract.iommu_aperture_base;
    let iommu_end = iommu_base
        .checked_add(contract.iommu_aperture_size)
        .ok_or(Err("iommu aperture overflow"))?;
    let mon_base = STAGE0_MONITOR_BASE;
    let mon_end = STAGE0_MONITOR_BASE + STAGE0_MONITOR_SIZE;

    // 1. Safe DMA ring proof: slot in 0..256, desc_addr = iommu_base + 0x1000 + slot * 64
    let mut smt = SmtContext::new();
    let slot = smt.bv_var("dma_slot", 64);
    let max_slot = smt.bv_const(255, 64);
    let slot_ok = smt.bv_ule(&slot, &max_slot);
    smt.assert(slot_ok);

    let ring_base = smt.bv_const(iommu_base + 0x1000, 64);
    let slot_bytes = smt.bv_shl_const(&slot, 6); // * 64 bytes per descriptor
    let (desc_addr, c1) = smt.bv_add_with_carry(&ring_base, &slot_bytes);
    let desc_len = smt.bv_const(64, 64);
    let (desc_end, c2) = smt.bv_add_with_carry(&desc_addr, &desc_len);

    let c_iom_base = smt.bv_const(iommu_base, 64);
    let c_iom_end = smt.bv_const(iommu_end, 64);
    let below = smt.bv_ult(&desc_addr, &c_iom_base);
    let above = smt.bv_ugt(&desc_end, &c_iom_end);

    let c_mon_base = smt.bv_const(mon_base, 64);
    let c_mon_end = smt.bv_const(mon_end, 64);
    let hit_lo = smt.bv_ugt(&desc_end, &c_mon_base);
    let hit_hi = smt.bv_ult(&desc_addr, &c_mon_end);
    let hits_stage0 = smt.bool_and(hit_lo, hit_hi);

    let o1 = smt.bool_or(c1, c2);
    let o2 = smt.bool_or(below, above);
    let o3 = smt.bool_or(o1, o2);
    let bad = smt.bool_or(o3, hits_stage0);
    smt.assert(bad);

    let cert = match smt.solve() {
        SolveResult::Unsat(c) => {
            c.verify().map_err(Ok)?;
            c.verify_binary().map_err(Ok)?;
            c
        }
        SolveResult::Sat(_) => return Err(Err("safe HCD IOMMU aperture unexpectedly SAT")),
    };
    let bin = cert.to_binary().map_err(Ok)?;

    // 2. Negative control: rogue descriptor aliasing Stage-0 RAM must yield SAT counterexample!
    let mut smt_bad = SmtContext::new();
    let rogue_ptr = smt_bad.bv_var("rogue_dma_ptr", 64);
    let stage0_const = smt_bad.bv_const(mon_base, 64);
    let is_stage0 = smt_bad.bv_eq(&rogue_ptr, &stage0_const);
    smt_bad.assert(is_stage0);

    let c_iom_b2 = smt_bad.bv_const(iommu_base, 64);
    let c_iom_e2 = smt_bad.bv_const(iommu_end, 64);
    let rogue_below = smt_bad.bv_ult(&rogue_ptr, &c_iom_b2);
    let rogue_above = smt_bad.bv_uge(&rogue_ptr, &c_iom_e2);
    let outside = smt_bad.bool_or(rogue_below, rogue_above);
    smt_bad.assert(outside);

    let cex_addr = match smt_bad.solve() {
        SolveResult::Sat(m) => m.get_var("rogue_dma_ptr").unwrap_or(0),
        SolveResult::Unsat(_) => return Err(Err("rogue DMA negative control unexpectedly UNSAT")),
    };

    Ok(HcdSmtVerification {
        device_id: contract.device_id.clone(),
        iommu_aperture_cert: cert,
        iommu_lrat_binary_bytes: bin.len(),
        rogue_dma_counterexample_addr: cex_addr,
    })
}
