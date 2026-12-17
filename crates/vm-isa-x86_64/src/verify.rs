#![forbid(unsafe_code)]

//! Static x86-64 machine-code verifier & 64-bit constant-time / Spectre-v1 / EPT / VT-d lifter.
//!
//! Directly inspects raw variable-length x86-64 machine bytes inside a `.pcbm` v1 bundle's
//! `.text` section without trusting any source code or compiler:
//! 1. Strict instruction-boundary CFI & whitelist (rejects `RDTSC`, `RDMSR`/`WRMSR`, `CR*`,
//!    `CLI`/`STI`, `INVD`, `VMLAUNCH`/`VMXOFF`, and unproved indirect jumps).
//! 2. Constant-time secret-taint analysis (`arXiv:2611.28436`): rejects any secret-dependent
//!    conditional branch `Jcc` (requiring branchless `CMOVcc`) and any secret-dependent
//!    memory address.
//! 3. Spectre-v1 / load-value speculation barrier enforcement: mandates `LFENCE` (or `MFENCE`)
//!    after every conditional branch `Jcc` and every memory load before any subsequent memory
//!    load/store.
//! 4. 4KB `EPT` W^X + `VT-d` DMA aperture containment + mandatory `MFENCE` before DMA doorbells.
//! 5. Counted-loop induction ranking, static WCET cycle bound, and `SmtRefutationOracle` hook
//!    for `metal-smt` `QF_BV` + `stage0-lrat-check` proof emission.

#[cfg(any(feature = "std", test))]
extern crate std;

use core::fmt;

#[cfg(any(feature = "std", test))]
use std::collections::VecDeque;
#[cfg(any(feature = "std", test))]
use std::vec::Vec;

use vm_pcbm_format::{ISA_X86_64, PcbmBundle};

#[cfg(any(feature = "std", test))]
use crate::decode::{Cond, Instruction, decode, reg};
#[cfg(any(feature = "std", test))]
use crate::kernel::DMA_DOORBELL_OFFSET;
use crate::kernel::{
    GUEST_CODE_BASE, PCBM_VMCALL_EXIT_SYSCALL, STAGE0_VMX_MONITOR_BASE,
    STAGE0_VMX_MONITOR_SIZE, VTD_DMA_BASE, VTD_DMA_SIZE,
};
use crate::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, Stage0VcgError, emit_x86_64_stage0_vcg_packed_cnf,
};

/// Verification policy configuration for [`verify_bundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyConfig {
    /// Guest-physical load address where `.text` is mapped in 4KB EPT (`R|X`, W^X locked).
    pub code_base: u64,
    /// Stage-0 VMX-Root Monitor RAM base (unmapped in EPT, forbidden in VT-d).
    pub monitor_base: u64,
    /// Stage-0 VMX-Root Monitor RAM size in bytes.
    pub monitor_size: u64,
    /// Locked VT-d SLPT DMA aperture base address.
    pub vtd_dma_base: u64,
    /// Locked VT-d SLPT DMA aperture size in bytes.
    pub vtd_dma_size: u64,
    /// Bitmask of GPRs considered secret-tainted on entry (default: `1 << RDI`).
    pub secret_input_regs: u16,
    /// Authorized `VMCALL`/`HLT` exit syscall constant in `RAX` (`Some(93)` by default).
    pub exit_syscall_id: Option<u64>,
    /// Allow clean `HLT` exit (in addition to `VMCALL`).
    pub allow_hlt_exit: bool,
    /// Allow clean `RET` exit.
    pub allow_ret_exit: bool,
    /// Reject ALL backward branches unconditionally (strict acyclic DAG mode).
    pub forbid_backward_branches: bool,
    /// Enforce mandatory `LFENCE` after conditional branches & memory loads.
    pub enforce_lfence: bool,
    /// Enforce mandatory `MFENCE` before DMA doorbell MMIO writes.
    pub enforce_mfence_dma: bool,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            code_base: GUEST_CODE_BASE,
            monitor_base: STAGE0_VMX_MONITOR_BASE,
            monitor_size: STAGE0_VMX_MONITOR_SIZE,
            vtd_dma_base: VTD_DMA_BASE,
            vtd_dma_size: VTD_DMA_SIZE,
            secret_input_regs: 1u16 << 7, // RDI
            exit_syscall_id: Some(PCBM_VMCALL_EXIT_SYSCALL),
            allow_hlt_exit: false,
            allow_ret_exit: false,
            forbid_backward_branches: false,
            enforce_lfence: true,
            enforce_mfence_dma: true,
        }
    }
}

/// Abstract pointer provenance tag tracked through base+offset arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    Scalar,
    Arena,
    VtdDma,
    Mmio,
    Code,
    Unknown,
}

#[cfg(any(feature = "std", test))]
impl Provenance {
    fn join(self, other: Self) -> Self {
        if self == other { self } else { Self::Unknown }
    }

    fn combine_add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Scalar, p) | (p, Self::Scalar) => p,
            _ => Self::Unknown,
        }
    }
}

/// Sound 64-bit abstract register value combining unsigned intervals, known bits,
/// pointer provenance, and constant-time secret taint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbsVal {
    pub min: u64,
    pub max: u64,
    pub known_zero: u64,
    pub known_one: u64,
    pub prov: Provenance,
    pub secret: bool,
}

impl AbsVal {
    pub const fn top(secret: bool) -> Self {
        Self {
            min: 0,
            max: u64::MAX,
            known_zero: 0,
            known_one: 0,
            prov: Provenance::Scalar,
            secret,
        }
    }

    pub const fn const_u64(v: u64, prov: Provenance, secret: bool) -> Self {
        Self {
            min: v,
            max: v,
            known_zero: !v,
            known_one: v,
            prov,
            secret,
        }
    }

    pub const fn range(min: u64, max: u64, prov: Provenance, secret: bool) -> Self {
        let mut kz = 0u64;
        if max == 0 {
            kz = !0u64;
        } else {
            let leading = max.leading_zeros();
            if leading > 0 {
                kz = !0u64 << (64 - leading);
            }
        }
        let ko = if min == max { min } else { 0 };
        Self {
            min,
            max,
            known_zero: kz,
            known_one: ko,
            prov,
            secret,
        }
    }

    pub const fn is_const(&self) -> Option<u64> {
        if self.min == self.max { Some(self.min) } else { None }
    }

    #[cfg(any(feature = "std", test))]
    fn normalize(mut self) -> Self {
        let kz_upper = !self.known_zero;
        if self.max > kz_upper {
            self.max = kz_upper;
        }
        if self.min < self.known_one {
            self.min = self.known_one;
        }
        if self.max == 0 {
            self.known_zero = !0u64;
        } else {
            let leading = self.max.leading_zeros();
            if leading > 0 {
                self.known_zero |= !0u64 << (64 - leading);
            }
        }
        if self.min == self.max {
            self.known_one = self.min;
            self.known_zero = !self.min;
        }
        self
    }

    #[cfg(any(feature = "std", test))]
    fn join(self, other: Self) -> Self {
        Self {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
            known_zero: self.known_zero & other.known_zero,
            known_one: self.known_one & other.known_one,
            prov: self.prov.join(other.prov),
            secret: self.secret || other.secret,
        }
        .normalize()
    }

    #[cfg(any(feature = "std", test))]
    fn widen(old: Self, new: Self) -> Self {
        let min = if new.min < old.min { 0 } else { old.min };
        let max = if new.max > old.max { u64::MAX } else { old.max };
        let mut out = Self {
            min,
            max,
            known_zero: old.known_zero & new.known_zero,
            known_one: old.known_one & new.known_one,
            prov: old.prov.join(new.prov),
            secret: old.secret || new.secret,
        };
        if max == u64::MAX {
            out.known_zero = 0;
        }
        if min == 0 {
            out.known_one = 0;
        }
        out.normalize()
    }
}

/// Memory access kind recorded in a lifted [`MemoryObligation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemAccessKind {
    Load,
    Store,
    VtdDmaTransfer,
}

/// Authorized physical capability region proved for a memory or VT-d DMA instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizedRegion {
    Arena,
    VtdDma,
    Mmio,
    CodeReadOnly,
}

/// Structured memory or VT-d DMA safety proof obligation emitted for every reachable access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryObligation {
    pub pc: u64,
    pub kind: MemAccessKind,
    pub width_bytes: u64,
    pub addr_min: u64,
    pub addr_max: u64,
    pub provenance: Provenance,
    pub region: AuthorizedRegion,
}

/// Structured loop termination proof obligation emitted for every CFG back-edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopObligation {
    pub header_pc: u64,
    pub back_edge_pc: u64,
    pub induction_reg: u8,
    pub step: i32,
    pub max_iterations: u64,
}

/// Pluggable SMT refutation oracle interface for `metal-smt` integration.
pub trait SmtRefutationOracle {
    fn verify_obligations(
        &self,
        bundle: &PcbmBundle<'_>,
        code_base: u64,
        vtd_dma_base: u64,
        vtd_dma_size: u64,
        mem_obligations: &[MemoryObligation],
        loop_obligations: &[LoopObligation],
    ) -> Result<Option<u64>, VerifyError>;
}

/// Complete machine-code verification certificate returned on success.
#[cfg(any(feature = "std", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    pub decoded_instructions: usize,
    pub reachable_instructions: usize,
    pub lfence_barriers_verified: usize,
    pub mfence_barriers_verified: usize,
    pub cmov_constant_time_ops: usize,
    pub proved_wcet_cycles: u64,
    pub header_wcet_budget: u64,
    pub memory_obligations: Vec<MemoryObligation>,
    pub loop_obligations: Vec<LoopObligation>,
    pub oracle_proof_id: Option<u64>,
}

/// Deterministic rejection reasons produced by [`verify_bundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    WrongIsa(u32),
    AddressOverflow { pc: u64 },
    CodeRegionOverlap,
    IllegalInstruction { pc: u64 },
    PrivilegedInstruction { pc: u64 },
    SecretDependentBranch { pc: u64, cond: crate::decode::Cond },
    SecretDependentMemoryAccess { pc: u64 },
    MissingSpeculationBarrier { pc: u64 },
    MissingDmaFence { pc: u64 },
    VtdDmaOutOfBounds { pc: u64, addr_min: u64, addr_max: u64 },
    UnauthorizedExit { pc: u64 },
    OutOfBoundsControlFlow { pc: u64, target: i128 },
    InvalidBranchBoundary { pc: u64, target: u64 },
    UnprovedIndirectJump { pc: u64 },
    FallthroughPastCodeEnd { pc: u64 },
    UnboundedLoop { back_edge_pc: u64, target_pc: u64 },
    WcetExceeded { proved: u64, budget: u64 },
    MonitorVaultViolation { pc: u64, addr_min: u64, addr_max: u64 },
    ArenaOutOfBounds { pc: u64, addr_min: u64, addr_max: u64, arena_end: u64 },
    UnauthorizedMmio { pc: u64, addr_min: u64, addr_max: u64 },
    WxViolation { pc: u64, addr_min: u64, addr_max: u64 },
    UnauthorizedMemoryAccess { pc: u64, addr_min: u64, addr_max: u64 },
    FixpointDidNotConverge,
    OracleRefuted { pc: u64 },
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongIsa(id) => write!(f, "expected x86_64 ISA ({ISA_X86_64}), got {id}"),
            Self::AddressOverflow { pc } => write!(f, "64-bit address overflow at RIP 0x{pc:08x}"),
            Self::CodeRegionOverlap => write!(f, "code/arena/MMIO/monitor windows overlap"),
            Self::IllegalInstruction { pc } => write!(f, "illegal x86_64 encoding at RIP 0x{pc:08x}"),
            Self::PrivilegedInstruction { pc } => {
                write!(f, "forbidden privileged or timing instruction at RIP 0x{pc:08x}")
            }
            Self::SecretDependentBranch { pc, cond } => {
                write!(f, "constant-time violation: secret-dependent J{cond:?} at RIP 0x{pc:08x} (use CMOVcc)")
            }
            Self::SecretDependentMemoryAccess { pc } => {
                write!(f, "constant-time violation: secret-dependent memory address at RIP 0x{pc:08x}")
            }
            Self::MissingSpeculationBarrier { pc } => {
                write!(f, "Spectre-v1 violation: missing LFENCE before memory access at RIP 0x{pc:08x}")
            }
            Self::MissingDmaFence { pc } => {
                write!(f, "DMA ordering violation: missing MFENCE before doorbell at RIP 0x{pc:08x}")
            }
            Self::VtdDmaOutOfBounds { pc, addr_min, addr_max } => write!(
                f,
                "VT-d DMA aperture violation at RIP 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::UnauthorizedExit { pc } => write!(f, "unauthorized VMCALL/HLT/RET exit at RIP 0x{pc:08x}"),
            Self::OutOfBoundsControlFlow { pc, target } => {
                write!(f, "branch at RIP 0x{pc:08x} escapes .text (target 0x{target:x})")
            }
            Self::InvalidBranchBoundary { pc, target } => {
                write!(f, "branch at RIP 0x{pc:08x} lands mid-instruction (target 0x{target:x})")
            }
            Self::UnprovedIndirectJump { pc } => write!(f, "unproved indirect jump at RIP 0x{pc:08x}"),
            Self::FallthroughPastCodeEnd { pc } => write!(f, "fallthrough past .text end at RIP 0x{pc:08x}"),
            Self::UnboundedLoop { back_edge_pc, target_pc } => {
                write!(f, "unbounded loop 0x{back_edge_pc:08x} -> 0x{target_pc:08x}")
            }
            Self::WcetExceeded { proved, budget } => {
                write!(f, "proved WCET ({proved}) exceeds header budget ({budget})")
            }
            Self::MonitorVaultViolation { pc, addr_min, addr_max } => write!(
                f,
                "Stage-0 VMX Monitor RAM violation at RIP 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::ArenaOutOfBounds { pc, addr_min, addr_max, arena_end } => write!(
                f,
                "EPT Arena out-of-bounds at RIP 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}] > 0x{arena_end:x}"
            ),
            Self::UnauthorizedMmio { pc, addr_min, addr_max } => write!(
                f,
                "unauthorized MMIO access at RIP 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::WxViolation { pc, addr_min, addr_max } => write!(
                f,
                "EPT W^X violation (write to executable code) at RIP 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::UnauthorizedMemoryAccess { pc, addr_min, addr_max } => write!(
                f,
                "unauthorized memory access at RIP 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::FixpointDidNotConverge => write!(f, "abstract interpretation fixpoint failed to converge"),
            Self::OracleRefuted { pc } => write!(f, "SMT oracle rejected obligation at RIP 0x{pc:08x}"),
        }
    }
}

impl core::error::Error for VerifyError {}

/// Zero-heap `#![no_std]` fast-path verification delegating to the Stage-0 VMX VCG.
pub fn verify_bundle_no_std(
    bundle: &PcbmBundle<'_>,
    config: &VerifyConfig,
) -> Result<(u32, u32, usize), Stage0VcgError> {
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    emit_x86_64_stage0_vcg_packed_cnf(
        &bundle.header,
        bundle.text,
        config.code_base,
        config.monitor_base,
        config.monitor_size,
        &mut cnf,
    )
}

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpTrack {
    None,
    RegImm { lhs: u8, imm: u64, secret: bool },
    RegReg { lhs: u8, rhs: u8, secret: bool },
}

#[cfg(any(feature = "std", test))]
impl CmpTrack {
    fn is_secret(self) -> bool {
        match self {
            Self::None => false,
            Self::RegImm { secret, .. } | Self::RegReg { secret, .. } => secret,
        }
    }
}

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AbsState {
    regs: [AbsVal; 16],
    last_cmp: CmpTrack,
    spec_fence_required: bool,
    mfence_armed: bool,
    staged_dma_gpa: Option<AbsVal>,
    staged_dma_len: Option<AbsVal>,
}

#[cfg(any(feature = "std", test))]
impl AbsState {
    fn entry(secret_mask: u16) -> Self {
        let mut regs = [AbsVal::top(false); 16];
        for (i, r) in regs.iter_mut().enumerate() {
            if ((secret_mask >> i) & 1) != 0 {
                *r = AbsVal::top(true);
            }
        }
        Self {
            regs,
            last_cmp: CmpTrack::None,
            spec_fence_required: false,
            mfence_armed: false,
            staged_dma_gpa: None,
            staged_dma_len: None,
        }
    }

    fn set_reg(&mut self, r: u8, val: AbsVal) {
        self.regs[r as usize] = val.normalize();
        match self.last_cmp {
            CmpTrack::RegImm { lhs, .. } if lhs == r => self.last_cmp = CmpTrack::None,
            CmpTrack::RegReg { lhs, rhs, .. } if lhs == r || rhs == r => {
                self.last_cmp = CmpTrack::None;
            }
            _ => {}
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut out = *self;
        for i in 0..16 {
            out.regs[i] = self.regs[i].join(other.regs[i]);
        }
        out.last_cmp = if self.last_cmp == other.last_cmp {
            self.last_cmp
        } else {
            CmpTrack::None
        };
        out.spec_fence_required = self.spec_fence_required || other.spec_fence_required;
        out.mfence_armed = self.mfence_armed && other.mfence_armed;
        out.staged_dma_gpa = match (self.staged_dma_gpa, other.staged_dma_gpa) {
            (Some(a), Some(b)) => Some(a.join(b)),
            _ => None,
        };
        out.staged_dma_len = match (self.staged_dma_len, other.staged_dma_len) {
            (Some(a), Some(b)) => Some(a.join(b)),
            _ => None,
        };
        out
    }

    fn widen(&self, new: &Self) -> Self {
        let mut out = *self;
        for i in 0..16 {
            out.regs[i] = AbsVal::widen(self.regs[i], new.regs[i]);
        }
        out.last_cmp = if self.last_cmp == new.last_cmp {
            self.last_cmp
        } else {
            CmpTrack::None
        };
        out.spec_fence_required = self.spec_fence_required || new.spec_fence_required;
        out.mfence_armed = self.mfence_armed && new.mfence_armed;
        out.staged_dma_gpa = match (self.staged_dma_gpa, new.staged_dma_gpa) {
            (Some(a), Some(b)) => Some(AbsVal::widen(a, b)),
            _ => None,
        };
        out.staged_dma_len = match (self.staged_dma_len, new.staged_dma_len) {
            (Some(a), Some(b)) => Some(AbsVal::widen(a, b)),
            _ => None,
        };
        out
    }
}

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy)]
struct RegionLayout {
    code_base: u64,
    code_end: u64,
    arena_base: u64,
    arena_end: u64,
    vtd_dma_base: u64,
    vtd_dma_end: u64,
    mmio_base: u64,
    mmio_end: u64,
    monitor_base: u64,
    monitor_end: u64,
}

#[cfg(any(feature = "std", test))]
impl RegionLayout {
    fn tag_const_prov(&self, addr: u64) -> Provenance {
        if addr >= self.vtd_dma_base && addr < self.vtd_dma_end {
            Provenance::VtdDma
        } else if addr >= self.arena_base && addr < self.arena_end {
            Provenance::Arena
        } else if self.mmio_base < self.mmio_end && addr >= self.mmio_base && addr < self.mmio_end {
            Provenance::Mmio
        } else if addr >= self.code_base && addr < self.code_end {
            Provenance::Code
        } else {
            Provenance::Scalar
        }
    }

    fn overlaps(a0: u64, a1: u64, b0: u64, b1: u64) -> bool {
        a0 < a1 && b0 < b1 && a0 < b1 && b0 < a1
    }

    fn check_access(
        &self,
        pc: u64,
        ea_min: u64,
        ea_max: u64,
        width: u64,
        kind: MemAccessKind,
    ) -> Result<AuthorizedRegion, VerifyError> {
        let ea_last_max = ea_max
            .checked_add(width - 1)
            .ok_or(VerifyError::AddressOverflow { pc })?;
        let ea_end_excl = ea_last_max.saturating_add(1);

        if self.monitor_base < self.monitor_end
            && ea_min < self.monitor_end
            && ea_last_max >= self.monitor_base
            && ea_min >= self.monitor_base
        {
            return Err(VerifyError::MonitorVaultViolation {
                pc,
                addr_min: ea_min,
                addr_max: ea_last_max,
            });
        }

        if ea_min >= self.vtd_dma_base && ea_last_max < self.vtd_dma_end {
            return Ok(AuthorizedRegion::VtdDma);
        }
        if ea_min >= self.arena_base && ea_last_max < self.arena_end {
            return Ok(AuthorizedRegion::Arena);
        }
        if self.mmio_base < self.mmio_end
            && ea_min >= self.mmio_base
            && ea_last_max < self.mmio_end
        {
            return Ok(AuthorizedRegion::Mmio);
        }
        if ea_min >= self.code_base && ea_last_max < self.code_end {
            return match kind {
                MemAccessKind::Load => Ok(AuthorizedRegion::CodeReadOnly),
                MemAccessKind::Store | MemAccessKind::VtdDmaTransfer => {
                    Err(VerifyError::WxViolation {
                        pc,
                        addr_min: ea_min,
                        addr_max: ea_last_max,
                    })
                }
            };
        }

        if self.monitor_base < self.monitor_end
            && ea_min < self.monitor_end
            && ea_end_excl > self.monitor_base
            && ea_min != 0
        {
            return Err(VerifyError::MonitorVaultViolation {
                pc,
                addr_min: ea_min,
                addr_max: ea_last_max,
            });
        }
        if ea_min >= self.arena_base && ea_min < self.arena_end && ea_last_max >= self.arena_end {
            return Err(VerifyError::ArenaOutOfBounds {
                pc,
                addr_min: ea_min,
                addr_max: ea_last_max,
                arena_end: self.arena_end,
            });
        }
        if ea_min >= 0xFE00_0000 && ea_last_max < 0xFF00_0000 {
            return Err(VerifyError::UnauthorizedMmio {
                pc,
                addr_min: ea_min,
                addr_max: ea_last_max,
            });
        }
        if ea_min == 0 && ea_last_max == u64::MAX {
            return Err(VerifyError::ArenaOutOfBounds {
                pc,
                addr_min: ea_min,
                addr_max: ea_last_max,
                arena_end: self.arena_end,
            });
        }
        Err(VerifyError::UnauthorizedMemoryAccess {
            pc,
            addr_min: ea_min,
            addr_max: ea_last_max,
        })
    }
}

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy)]
struct DecodedSlot {
    inst: Instruction,
    offset: usize,
    len: usize,
}

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy)]
struct ProvedLoop {
    header: usize,
    tail: usize,
    induction_reg: u8,
    step: i32,
    max_iters: u64,
}

/// Verify a `.pcbm` v1 x86-64 bundle statically without executing a single instruction.
#[cfg(any(feature = "std", test))]
pub fn verify_bundle(
    bundle: &PcbmBundle<'_>,
    config: &VerifyConfig,
) -> Result<VerificationReport, VerifyError> {
    verify_bundle_internal(bundle, config, None)
}

/// Verify a `.pcbm` v1 x86-64 bundle and cross-check all lifted obligations through
/// an external [`SmtRefutationOracle`] (such as `metal-smt`).
#[cfg(any(feature = "std", test))]
pub fn verify_bundle_with_oracle(
    bundle: &PcbmBundle<'_>,
    config: &VerifyConfig,
    oracle: &dyn SmtRefutationOracle,
) -> Result<VerificationReport, VerifyError> {
    verify_bundle_internal(bundle, config, Some(oracle))
}

#[cfg(any(feature = "std", test))]
fn verify_bundle_internal(
    bundle: &PcbmBundle<'_>,
    config: &VerifyConfig,
    oracle: Option<&dyn SmtRefutationOracle>,
) -> Result<VerificationReport, VerifyError> {
    let hdr = &bundle.header;
    if hdr.isa_id != ISA_X86_64 {
        return Err(VerifyError::WrongIsa(hdr.isa_id));
    }

    let code_end = config
        .code_base
        .checked_add(hdr.text_size as u64)
        .ok_or(VerifyError::AddressOverflow { pc: config.code_base })?;
    let arena_end = hdr
        .arena_end()
        .ok_or(VerifyError::AddressOverflow { pc: config.code_base })?;
    let mmio_end = hdr
        .mmio_end()
        .ok_or(VerifyError::AddressOverflow { pc: config.code_base })?;
    let monitor_end = config
        .monitor_base
        .checked_add(config.monitor_size)
        .ok_or(VerifyError::AddressOverflow { pc: config.monitor_base })?;
    let vtd_dma_end = config
        .vtd_dma_base
        .checked_add(config.vtd_dma_size)
        .ok_or(VerifyError::AddressOverflow { pc: config.vtd_dma_base })?;

    if RegionLayout::overlaps(config.code_base, code_end, hdr.arena_base, arena_end)
        || RegionLayout::overlaps(config.code_base, code_end, hdr.mmio_base, mmio_end)
        || RegionLayout::overlaps(config.code_base, code_end, config.monitor_base, monitor_end)
        || RegionLayout::overlaps(hdr.arena_base, arena_end, config.monitor_base, monitor_end)
        || RegionLayout::overlaps(config.vtd_dma_base, vtd_dma_end, config.monitor_base, monitor_end)
    {
        return Err(VerifyError::CodeRegionOverlap);
    }

    let layout = RegionLayout {
        code_base: config.code_base,
        code_end,
        arena_base: hdr.arena_base,
        arena_end,
        vtd_dma_base: config.vtd_dma_base,
        vtd_dma_end,
        mmio_base: hdr.mmio_base,
        mmio_end,
        monitor_base: config.monitor_base,
        monitor_end,
    };

    // Pass 1: Variable-length x86-64 decode & whitelist
    let mut slots: Vec<DecodedSlot> = Vec::new();
    let mut cursor = 0usize;
    while cursor < bundle.text.len() {
        let pc = config.code_base + (cursor as u64);
        let (inst, len) =
            decode(&bundle.text[cursor..]).map_err(|_| VerifyError::IllegalInstruction { pc })?;
        if inst.is_privileged_or_timing() {
            return Err(VerifyError::PrivilegedInstruction { pc });
        }
        match inst {
            Instruction::JmpReg { .. } => return Err(VerifyError::UnprovedIndirectJump { pc }),
            Instruction::Ret if !config.allow_ret_exit => {
                return Err(VerifyError::UnauthorizedExit { pc });
            }
            Instruction::Hlt if !config.allow_hlt_exit => {
                return Err(VerifyError::UnauthorizedExit { pc });
            }
            _ => {}
        }
        slots.push(DecodedSlot {
            inst,
            offset: cursor,
            len,
        });
        cursor += len;
    }

    let n = slots.len();
    let entry_idx = slots
        .iter()
        .position(|s| s.offset == hdr.entry_offset as usize)
        .ok_or(VerifyError::InvalidBranchBoundary {
            pc: config.code_base,
            target: config.code_base + (hdr.entry_offset as u64),
        })?;

    // Pass 2: Resolve exact branch targets against decoded instruction boundaries & build CFG
    let mut succs: Vec<[Option<usize>; 2]> = std::vec![[None, None]; n];
    for i in 0..n {
        let s = slots[i];
        let pc = config.code_base + (s.offset as u64);
        let next_off = (s.offset + s.len) as i128;
        match s.inst {
            Instruction::JmpRel32 { rel } => {
                let target_off = next_off + (rel as i128);
                if target_off < 0 || target_off >= (bundle.text.len() as i128) {
                    return Err(VerifyError::OutOfBoundsControlFlow {
                        pc,
                        target: (config.code_base as i128) + target_off,
                    });
                }
                let tgt = slots
                    .iter()
                    .position(|sl| sl.offset == target_off as usize)
                    .ok_or(VerifyError::InvalidBranchBoundary {
                        pc,
                        target: config.code_base + (target_off as u64),
                    })?;
                succs[i][0] = Some(tgt);
            }
            Instruction::JccRel32 { rel, .. } => {
                let target_off = next_off + (rel as i128);
                if target_off < 0 || target_off >= (bundle.text.len() as i128) {
                    return Err(VerifyError::OutOfBoundsControlFlow {
                        pc,
                        target: (config.code_base as i128) + target_off,
                    });
                }
                let tgt = slots
                    .iter()
                    .position(|sl| sl.offset == target_off as usize)
                    .ok_or(VerifyError::InvalidBranchBoundary {
                        pc,
                        target: config.code_base + (target_off as u64),
                    })?;
                succs[i][0] = Some(tgt);
                if i + 1 < n {
                    succs[i][1] = Some(i + 1);
                }
            }
            Instruction::Vmcall | Instruction::Hlt | Instruction::Ret => {}
            _ => {
                if i + 1 < n {
                    succs[i][0] = Some(i + 1);
                }
            }
        }
    }

    let mut color = std::vec![0u8; n];
    let mut back_edges: Vec<(usize, usize)> = Vec::new();
    dfs_cfg(entry_idx, &succs, &mut color, &mut back_edges);

    for i in 0..n {
        if color[i] == 0 {
            continue;
        }
        let is_term = matches!(
            slots[i].inst,
            Instruction::JmpRel32 { .. }
                | Instruction::Vmcall
                | Instruction::Hlt
                | Instruction::Ret
        );
        if !is_term && i + 1 >= n {
            return Err(VerifyError::FallthroughPastCodeEnd {
                pc: config.code_base + (slots[i].offset as u64),
            });
        }
    }

    if config.forbid_backward_branches
        && let Some(&(tail, header)) = back_edges.first()
    {
        return Err(VerifyError::UnboundedLoop {
            back_edge_pc: config.code_base + (slots[tail].offset as u64),
            target_pc: config.code_base + (slots[header].offset as u64),
        });
    }

    for &(tail, header) in &back_edges {
        let tail_pc = config.code_base + (slots[tail].offset as u64);
        let hdr_pc = config.code_base + (slots[header].offset as u64);
        if header > tail || matches!(slots[tail].inst, Instruction::JmpRel32 { .. }) {
            return Err(VerifyError::UnboundedLoop {
                back_edge_pc: tail_pc,
                target_pc: hdr_pc,
            });
        }
    }

    // Pass 3A: Pre-loop DAG abstract fixpoint
    let mut dag_states: Vec<Option<AbsState>> = std::vec![None; n];
    run_abstract_fixpoint(
        &slots,
        &succs,
        &back_edges,
        entry_idx,
        config,
        &layout,
        false,
        &mut dag_states,
    )?;

    // Pass 3B: Prove finite loop ranking witness for every back-edge
    let mut proved_loops = Vec::with_capacity(back_edges.len());
    for &(tail, header) in &back_edges {
        let preheader = dag_states[header].ok_or(VerifyError::UnboundedLoop {
            back_edge_pc: config.code_base + (slots[tail].offset as u64),
            target_pc: config.code_base + (slots[header].offset as u64),
        })?;
        let tail_dag = dag_states[tail].ok_or(VerifyError::UnboundedLoop {
            back_edge_pc: config.code_base + (slots[tail].offset as u64),
            target_pc: config.code_base + (slots[header].offset as u64),
        })?;
        let lp = prove_bounded_loop(
            &slots,
            &succs,
            header,
            tail,
            &preheader,
            &tail_dag,
            config.code_base,
        )?;
        proved_loops.push(lp);
    }

    // Pass 3C: Full CFG path-sensitive abstract fixpoint
    let mut states: Vec<Option<AbsState>> = std::vec![None; n];
    run_abstract_fixpoint(
        &slots,
        &succs,
        &back_edges,
        entry_idx,
        config,
        &layout,
        true,
        &mut states,
    )?;

    // Pass 4: Enforce constant-time branches, LFENCE, EPT W^X, VT-d DMA, MFENCE, and authorized exit
    let mut mem_obligations = Vec::new();
    let mut reachable_count = 0usize;
    let mut lfence_count = 0usize;
    let mut mfence_count = 0usize;
    let mut cmov_count = 0usize;

    for i in 0..n {
        let Some(st) = states[i] else {
            continue;
        };
        reachable_count += 1;
        let pc = config.code_base + (slots[i].offset as u64);

        match slots[i].inst {
            Instruction::Lfence => lfence_count += 1,
            Instruction::Mfence => mfence_count += 1,
            Instruction::Cmov { .. } => cmov_count += 1,
            Instruction::JccRel32 { cond, .. } => {
                if st.last_cmp.is_secret() {
                    return Err(VerifyError::SecretDependentBranch { pc, cond });
                }
            }
            Instruction::Load8 { base, disp, .. } => {
                if config.enforce_lfence && st.spec_fence_required {
                    return Err(VerifyError::MissingSpeculationBarrier { pc });
                }
                mem_obligations.push(verify_mem_op(
                    pc,
                    &st,
                    base,
                    disp,
                    1,
                    MemAccessKind::Load,
                    &layout,
                )?);
            }
            Instruction::Load32 { base, disp, .. } => {
                if config.enforce_lfence && st.spec_fence_required {
                    return Err(VerifyError::MissingSpeculationBarrier { pc });
                }
                mem_obligations.push(verify_mem_op(
                    pc,
                    &st,
                    base,
                    disp,
                    4,
                    MemAccessKind::Load,
                    &layout,
                )?);
            }
            Instruction::Load64 { base, disp, .. } => {
                if config.enforce_lfence && st.spec_fence_required {
                    return Err(VerifyError::MissingSpeculationBarrier { pc });
                }
                mem_obligations.push(verify_mem_op(
                    pc,
                    &st,
                    base,
                    disp,
                    8,
                    MemAccessKind::Load,
                    &layout,
                )?);
            }
            Instruction::Store8 { base, disp, .. } => {
                if config.enforce_lfence && st.spec_fence_required {
                    return Err(VerifyError::MissingSpeculationBarrier { pc });
                }
                mem_obligations.push(verify_mem_op(
                    pc,
                    &st,
                    base,
                    disp,
                    1,
                    MemAccessKind::Store,
                    &layout,
                )?);
            }
            Instruction::Store32 { base, disp, .. } => {
                if config.enforce_lfence && st.spec_fence_required {
                    return Err(VerifyError::MissingSpeculationBarrier { pc });
                }
                let ob = verify_mem_op(pc, &st, base, disp, 4, MemAccessKind::Store, &layout)?;
                if ob.region == AuthorizedRegion::Mmio
                    && ob.addr_min == layout.mmio_base + DMA_DOORBELL_OFFSET
                {
                    if config.enforce_mfence_dma && !st.mfence_armed {
                        return Err(VerifyError::MissingDmaFence { pc });
                    }
                    let (Some(gpa), Some(dlen)) = (st.staged_dma_gpa, st.staged_dma_len) else {
                        return Err(VerifyError::VtdDmaOutOfBounds {
                            pc,
                            addr_min: 0,
                            addr_max: 0,
                        });
                    };
                    if gpa.secret || dlen.secret || dlen.min == 0 {
                        return Err(VerifyError::VtdDmaOutOfBounds {
                            pc,
                            addr_min: gpa.min,
                            addr_max: gpa.max,
                        });
                    }
                    let dma_end = gpa
                        .max
                        .checked_add(dlen.max)
                        .ok_or(VerifyError::AddressOverflow { pc })?;
                    if RegionLayout::overlaps(
                        gpa.min,
                        dma_end,
                        layout.monitor_base,
                        layout.monitor_end,
                    ) || gpa.min < layout.vtd_dma_base
                        || dma_end > layout.vtd_dma_end
                    {
                        return Err(VerifyError::VtdDmaOutOfBounds {
                            pc,
                            addr_min: gpa.min,
                            addr_max: dma_end.saturating_sub(1),
                        });
                    }
                    mem_obligations.push(MemoryObligation {
                        pc,
                        kind: MemAccessKind::VtdDmaTransfer,
                        width_bytes: dlen.max,
                        addr_min: gpa.min,
                        addr_max: gpa.max,
                        provenance: Provenance::VtdDma,
                        region: AuthorizedRegion::VtdDma,
                    });
                }
                mem_obligations.push(ob);
            }
            Instruction::Store64 { base, disp, .. } => {
                if config.enforce_lfence && st.spec_fence_required {
                    return Err(VerifyError::MissingSpeculationBarrier { pc });
                }
                mem_obligations.push(verify_mem_op(
                    pc,
                    &st,
                    base,
                    disp,
                    8,
                    MemAccessKind::Store,
                    &layout,
                )?);
            }
            Instruction::Vmcall => {
                let Some(allowed_id) = config.exit_syscall_id else {
                    return Err(VerifyError::UnauthorizedExit { pc });
                };
                if st.regs[reg::RAX as usize].is_const() != Some(allowed_id) {
                    return Err(VerifyError::UnauthorizedExit { pc });
                }
            }
            Instruction::Hlt => {
                if !config.allow_hlt_exit {
                    return Err(VerifyError::UnauthorizedExit { pc });
                }
                if let Some(allowed_id) = config.exit_syscall_id
                    && st.regs[reg::RAX as usize].is_const() != Some(allowed_id)
                {
                    return Err(VerifyError::UnauthorizedExit { pc });
                }
            }
            Instruction::Ret => {
                if !config.allow_ret_exit {
                    return Err(VerifyError::UnauthorizedExit { pc });
                }
            }
            _ => {}
        }
    }

    let proved_wcet = compute_wcet(&succs, &back_edges, &proved_loops, entry_idx, &states);
    let budget = hdr.wcet_cycles as u64;
    if proved_wcet > budget {
        return Err(VerifyError::WcetExceeded {
            proved: proved_wcet,
            budget,
        });
    }

    let loop_obligations: Vec<LoopObligation> = proved_loops
        .iter()
        .map(|lp| LoopObligation {
            header_pc: config.code_base + (slots[lp.header].offset as u64),
            back_edge_pc: config.code_base + (slots[lp.tail].offset as u64),
            induction_reg: lp.induction_reg,
            step: lp.step,
            max_iterations: lp.max_iters,
        })
        .collect();

    let oracle_proof_id = match oracle {
        Some(o) => o.verify_obligations(
            bundle,
            config.code_base,
            config.vtd_dma_base,
            config.vtd_dma_size,
            &mem_obligations,
            &loop_obligations,
        )?,
        None => None,
    };

    Ok(VerificationReport {
        decoded_instructions: n,
        reachable_instructions: reachable_count,
        lfence_barriers_verified: lfence_count,
        mfence_barriers_verified: mfence_count,
        cmov_constant_time_ops: cmov_count,
        proved_wcet_cycles: proved_wcet,
        header_wcet_budget: budget,
        memory_obligations: mem_obligations,
        loop_obligations,
        oracle_proof_id,
    })
}

#[cfg(any(feature = "std", test))]
fn dfs_cfg(
    u: usize,
    succs: &[[Option<usize>; 2]],
    color: &mut [u8],
    back_edges: &mut Vec<(usize, usize)>,
) {
    color[u] = 1;
    for v in succs[u].into_iter().flatten() {
        if color[v] == 1 {
            back_edges.push((u, v));
        } else if color[v] == 0 {
            dfs_cfg(v, succs, color, back_edges);
        }
    }
    color[u] = 2;
}

#[cfg(any(feature = "std", test))]
fn inst_dest_reg(inst: Instruction) -> Option<u8> {
    match inst {
        Instruction::MovReg { dst, .. }
        | Instruction::MovImm64 { dst, .. }
        | Instruction::MovImm32 { dst, .. }
        | Instruction::Cmov { dst, .. }
        | Instruction::AddReg { dst, .. }
        | Instruction::AddImm { dst, .. }
        | Instruction::SubReg { dst, .. }
        | Instruction::SubImm { dst, .. }
        | Instruction::XorReg { dst, .. }
        | Instruction::XorImm { dst, .. }
        | Instruction::AndReg { dst, .. }
        | Instruction::AndImm { dst, .. }
        | Instruction::OrReg { dst, .. }
        | Instruction::ShlImm { dst, .. }
        | Instruction::ShrImm { dst, .. }
        | Instruction::Load8 { dst, .. }
        | Instruction::Load32 { dst, .. }
        | Instruction::Load64 { dst, .. } => Some(dst),
        _ => None,
    }
}

#[cfg(any(feature = "std", test))]
fn prove_bounded_loop(
    slots: &[DecodedSlot],
    succs: &[[Option<usize>; 2]],
    header: usize,
    tail: usize,
    preheader: &AbsState,
    tail_dag: &AbsState,
    code_base: u64,
) -> Result<ProvedLoop, VerifyError> {
    let err = VerifyError::UnboundedLoop {
        back_edge_pc: code_base + (slots[tail].offset as u64),
        target_pc: code_base + (slots[header].offset as u64),
    };

    enum Pattern {
        IncLtReg { idx: u8, bound: u8 },
        IncLtImm { idx: u8, bound_val: u64 },
        DecNeZero { idx: u8 },
    }

    let pattern = match slots[tail].inst {
        Instruction::JccRel32 { cond: Cond::B, .. } => match tail_dag.last_cmp {
            CmpTrack::RegReg { lhs, rhs, secret: false } => {
                Pattern::IncLtReg { idx: lhs, bound: rhs }
            }
            CmpTrack::RegImm { lhs, imm, secret: false } => {
                Pattern::IncLtImm { idx: lhs, bound_val: imm }
            }
            _ => return Err(err),
        },
        Instruction::JccRel32 { cond: Cond::Ne, .. } => match tail_dag.last_cmp {
            CmpTrack::RegImm { lhs, imm: 0, secret: false } => Pattern::DecNeZero { idx: lhs },
            _ => return Err(err),
        },
        _ => return Err(err),
    };

    let (idx_reg, bound_reg_opt) = match pattern {
        Pattern::IncLtReg { idx, bound } => (idx, Some(bound)),
        Pattern::IncLtImm { idx, .. } | Pattern::DecNeZero { idx } => (idx, None),
    };

    let mut update_idx: Option<(usize, i32)> = None;
    for pos in header..=tail {
        if let Some(rd) = inst_dest_reg(slots[pos].inst) {
            if Some(rd) == bound_reg_opt {
                return Err(err);
            }
            if rd == idx_reg {
                if update_idx.is_some() {
                    return Err(err);
                }
                match slots[pos].inst {
                    Instruction::AddImm { imm, .. } if imm > 0 => {
                        update_idx = Some((pos, imm));
                    }
                    Instruction::SubImm { imm, .. } if imm > 0 => {
                        update_idx = Some((pos, -imm));
                    }
                    _ => return Err(err),
                }
            }
        }
    }

    let (upd_pos, step) = update_idx.ok_or(err)?;

    let mut vis = std::vec![false; tail - header + 1];
    let mut stack = std::vec![header];
    while let Some(u) = stack.pop() {
        if u == upd_pos {
            continue;
        }
        if u == tail {
            return Err(err);
        }
        let rel = u - header;
        if vis[rel] {
            continue;
        }
        vis[rel] = true;
        for v in succs[u].into_iter().flatten() {
            if v >= header && v <= tail && !(u == tail && v == header) {
                stack.push(v);
            }
        }
    }

    let init = preheader.regs[idx_reg as usize];
    let max_iters = match pattern {
        Pattern::IncLtReg { bound, .. } => {
            if step <= 0 {
                return Err(err);
            }
            let step_u = step as u64;
            let bnd = preheader.regs[bound as usize];
            if bnd.max.checked_add(step_u).is_none() {
                return Err(err);
            }
            bnd.max.saturating_sub(init.min).div_ceil(step_u).max(1)
        }
        Pattern::IncLtImm { bound_val, .. } => {
            if step <= 0 {
                return Err(err);
            }
            let step_u = step as u64;
            if bound_val.checked_add(step_u).is_none() {
                return Err(err);
            }
            bound_val.saturating_sub(init.min).div_ceil(step_u).max(1)
        }
        Pattern::DecNeZero { .. } => {
            if step != -1 || init.min == 0 || init.max == u64::MAX {
                return Err(err);
            }
            init.max
        }
    };

    Ok(ProvedLoop {
        header,
        tail,
        induction_reg: idx_reg,
        step,
        max_iters,
    })
}

#[cfg(any(feature = "std", test))]
#[allow(clippy::too_many_arguments)]
fn run_abstract_fixpoint(
    slots: &[DecodedSlot],
    succs: &[[Option<usize>; 2]],
    back_edges: &[(usize, usize)],
    entry_idx: usize,
    config: &VerifyConfig,
    layout: &RegionLayout,
    follow_back_edges: bool,
    states: &mut [Option<AbsState>],
) -> Result<(), VerifyError> {
    let n = slots.len();
    let mut visits = std::vec![0u32; n];
    let mut in_queue = std::vec![false; n];
    let mut queue = VecDeque::new();

    states[entry_idx] = Some(AbsState::entry(config.secret_input_regs));
    queue.push_back(entry_idx);
    in_queue[entry_idx] = true;

    let max_pops = (n as u64).saturating_mul(256).saturating_add(1024);
    let mut pops = 0u64;

    while let Some(u) = queue.pop_front() {
        in_queue[u] = false;
        pops += 1;
        if pops > max_pops {
            return Err(VerifyError::FixpointDidNotConverge);
        }
        visits[u] = visits[u].saturating_add(1);

        let Some(st) = states[u] else {
            continue;
        };
        let inst = slots[u].inst;
        let mut outs: [Option<(usize, AbsState)>; 2] = [None, None];

        match inst {
            Instruction::JccRel32 { cond, .. } => {
                let (taken_st, fall_st) = refine_jcc(&st, cond);
                if let (Some(tgt), Some(mut ts)) = (succs[u][0], taken_st) {
                    ts.spec_fence_required = true;
                    outs[0] = Some((tgt, ts));
                }
                if let (Some(fall), Some(mut fs)) = (succs[u][1], fall_st) {
                    fs.spec_fence_required = true;
                    outs[1] = Some((fall, fs));
                }
            }
            Instruction::Vmcall | Instruction::Hlt | Instruction::Ret => {}
            _ => {
                let next_st = step_abstract(&st, inst, layout);
                if let Some(dst) = succs[u][0] {
                    outs[0] = Some((dst, next_st));
                }
            }
        }

        for (dst, next_st) in outs.into_iter().flatten() {
            let is_back = back_edges.contains(&(u, dst));
            if is_back && !follow_back_edges {
                continue;
            }
            let changed = match states[dst] {
                None => {
                    states[dst] = Some(next_st);
                    true
                }
                Some(prev) => {
                    let merged = if visits[dst] > 32 {
                        prev.widen(&next_st)
                    } else {
                        prev.join(&next_st)
                    };
                    if merged != prev {
                        states[dst] = Some(merged);
                        true
                    } else {
                        false
                    }
                }
            };
            if changed && !in_queue[dst] {
                queue.push_back(dst);
                in_queue[dst] = true;
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "std", test))]
fn add_u64_abs(v: AbsVal, k: u64, layout: &RegionLayout) -> AbsVal {
    if let Some(c) = v.is_const() {
        let res = c.wrapping_add(k);
        let prov = if v.prov == Provenance::Scalar {
            layout.tag_const_prov(res)
        } else {
            v.prov
        };
        return AbsVal::const_u64(res, prov, v.secret);
    }
    match v.max.checked_add(k) {
        Some(hi) => AbsVal::range(v.min + k, hi, v.prov, v.secret),
        None => AbsVal::top(v.secret),
    }
}

#[cfg(any(feature = "std", test))]
fn step_abstract(st: &AbsState, inst: Instruction, layout: &RegionLayout) -> AbsState {
    let mut next = *st;
    match inst {
        Instruction::MovReg { dst, src } => {
            next.set_reg(dst, st.regs[src as usize]);
        }
        Instruction::MovImm64 { dst, imm } => {
            next.set_reg(dst, AbsVal::const_u64(imm, layout.tag_const_prov(imm), false));
        }
        Instruction::MovImm32 { dst, imm } => {
            let v = (imm as i64) as u64;
            next.set_reg(dst, AbsVal::const_u64(v, layout.tag_const_prov(v), false));
        }
        Instruction::Cmov { dst, src, .. } => {
            let mut merged = st.regs[dst as usize].join(st.regs[src as usize]);
            merged.secret = merged.secret || st.last_cmp.is_secret();
            next.set_reg(dst, merged);
        }
        Instruction::AddReg { dst, src } => {
            let a = st.regs[dst as usize];
            let b = st.regs[src as usize];
            let sec = a.secret || b.secret;
            let prov = a.prov.combine_add(b.prov);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                let sum = ca.wrapping_add(cb);
                AbsVal::const_u64(
                    sum,
                    if prov == Provenance::Scalar {
                        layout.tag_const_prov(sum)
                    } else {
                        prov
                    },
                    sec,
                )
            } else if let (Some(lo), Some(hi)) = (a.min.checked_add(b.min), a.max.checked_add(b.max))
            {
                AbsVal::range(lo, hi, prov, sec)
            } else {
                AbsVal::top(sec)
            };
            next.set_reg(dst, res);
        }
        Instruction::AddImm { dst, imm } => {
            let a = st.regs[dst as usize];
            let res = if imm >= 0 {
                add_u64_abs(a, imm as u64, layout)
            } else {
                AbsVal::top(a.secret)
            };
            next.set_reg(dst, res);
        }
        Instruction::SubReg { dst, src } => {
            let a = st.regs[dst as usize];
            let b = st.regs[src as usize];
            let sec = a.secret || b.secret;
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca.wrapping_sub(cb), Provenance::Scalar, sec)
            } else if a.min >= b.max {
                AbsVal::range(a.min - b.max, a.max - b.min, a.prov, sec)
            } else {
                AbsVal::top(sec)
            };
            next.set_reg(dst, res);
        }
        Instruction::SubImm { dst, imm } => {
            let a = st.regs[dst as usize];
            let d = (imm as i64) as u64;
            let res = if let Some(c) = a.is_const() {
                AbsVal::const_u64(c.wrapping_sub(d), a.prov, a.secret)
            } else if imm >= 0 && a.min >= (imm as u64) {
                AbsVal::range(a.min - (imm as u64), a.max - (imm as u64), a.prov, a.secret)
            } else {
                AbsVal::top(a.secret)
            };
            next.set_reg(dst, res);
        }
        Instruction::XorReg { dst, src } => {
            if dst == src {
                next.set_reg(dst, AbsVal::const_u64(0, Provenance::Scalar, false));
            } else {
                let a = st.regs[dst as usize];
                let b = st.regs[src as usize];
                let sec = a.secret || b.secret;
                if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                    next.set_reg(dst, AbsVal::const_u64(ca ^ cb, Provenance::Scalar, sec));
                } else {
                    next.set_reg(dst, AbsVal::top(sec));
                }
            }
        }
        Instruction::XorImm { dst, imm } => {
            let a = st.regs[dst as usize];
            if let Some(ca) = a.is_const() {
                next.set_reg(
                    dst,
                    AbsVal::const_u64(ca ^ ((imm as i64) as u64), Provenance::Scalar, a.secret),
                );
            } else {
                next.set_reg(dst, AbsVal::top(a.secret));
            }
        }
        Instruction::AndReg { dst, src } => {
            let a = st.regs[dst as usize];
            let b = st.regs[src as usize];
            let sec = a.secret || b.secret;
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca & cb, Provenance::Scalar, sec)
            } else {
                AbsVal {
                    min: a.known_one & b.known_one,
                    max: a.max.min(b.max),
                    known_zero: a.known_zero | b.known_zero,
                    known_one: a.known_one & b.known_one,
                    prov: Provenance::Scalar,
                    secret: sec,
                }
                .normalize()
            };
            next.set_reg(dst, res);
        }
        Instruction::AndImm { dst, imm } => {
            let a = st.regs[dst as usize];
            let mask = (imm as i64) as u64;
            let res = if let Some(ca) = a.is_const() {
                AbsVal::const_u64(ca & mask, Provenance::Scalar, a.secret)
            } else {
                AbsVal {
                    min: a.known_one & mask,
                    max: a.max.min(mask),
                    known_zero: a.known_zero | !mask,
                    known_one: a.known_one & mask,
                    prov: Provenance::Scalar,
                    secret: a.secret,
                }
                .normalize()
            };
            next.set_reg(dst, res);
        }
        Instruction::OrReg { dst, src } => {
            let a = st.regs[dst as usize];
            let b = st.regs[src as usize];
            let sec = a.secret || b.secret;
            if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                next.set_reg(dst, AbsVal::const_u64(ca | cb, Provenance::Scalar, sec));
            } else {
                next.set_reg(dst, AbsVal::top(sec));
            }
        }
        Instruction::ShlImm { dst, shift } => {
            let a = st.regs[dst as usize];
            let s = (shift & 63) as u32;
            let res = if let Some(ca) = a.is_const() {
                AbsVal::const_u64(ca << s, Provenance::Scalar, a.secret)
            } else if s == 0 {
                a
            } else if a.max <= (u64::MAX >> s) {
                AbsVal::range(a.min << s, a.max << s, Provenance::Scalar, a.secret)
            } else {
                AbsVal::top(a.secret)
            };
            next.set_reg(dst, res);
        }
        Instruction::ShrImm { dst, shift } => {
            let a = st.regs[dst as usize];
            let s = (shift & 63) as u32;
            next.set_reg(
                dst,
                AbsVal::range(a.min >> s, a.max >> s, Provenance::Scalar, a.secret),
            );
        }
        Instruction::CmpReg { lhs, rhs } => {
            let secret = st.regs[lhs as usize].secret || st.regs[rhs as usize].secret;
            next.last_cmp = CmpTrack::RegReg { lhs, rhs, secret };
        }
        Instruction::CmpImm { lhs, imm } => {
            let secret = st.regs[lhs as usize].secret;
            next.last_cmp = CmpTrack::RegImm {
                lhs,
                imm: (imm as i64) as u64,
                secret,
            };
        }
        Instruction::Load8 { dst, .. } => {
            next.set_reg(dst, AbsVal::range(0, 0xFF, Provenance::Scalar, false));
            next.spec_fence_required = true;
        }
        Instruction::Load32 { dst, .. } => {
            next.set_reg(dst, AbsVal::range(0, 0xFFFF_FFFF, Provenance::Scalar, false));
            next.spec_fence_required = true;
        }
        Instruction::Load64 { dst, .. } => {
            next.set_reg(dst, AbsVal::top(false));
            next.spec_fence_required = true;
        }
        Instruction::Store64 { base, disp, src } => {
            if let Some(b) = st.regs[base as usize].is_const() {
                let ea = b.wrapping_add((disp as i64) as u64);
                if ea == layout.vtd_dma_base + 0x10 {
                    next.staged_dma_gpa = Some(st.regs[src as usize]);
                } else if ea == layout.vtd_dma_base + 0x18 {
                    next.staged_dma_len = Some(st.regs[src as usize]);
                }
            }
            next.mfence_armed = false;
        }
        Instruction::Store8 { .. } | Instruction::Store32 { .. } => {
            next.mfence_armed = false;
        }
        Instruction::Lfence => {
            next.spec_fence_required = false;
        }
        Instruction::Mfence => {
            next.spec_fence_required = false;
            next.mfence_armed = true;
        }
        Instruction::Nop | Instruction::JmpRel32 { .. } => {}
        _ => {}
    }
    next
}

#[cfg(any(feature = "std", test))]
fn refine_jcc(st: &AbsState, cond: Cond) -> (Option<AbsState>, Option<AbsState>) {
    match st.last_cmp {
        CmpTrack::RegImm { lhs, imm, .. } => {
            let a = st.regs[lhs as usize];
            match cond {
                Cond::Ae => {
                    // Taken: a >= imm; Fallthrough: a < imm
                    let taken = if a.max < imm {
                        None
                    } else {
                        let mut ts = *st;
                        ts.regs[lhs as usize] =
                            AbsVal::range(a.min.max(imm), a.max, a.prov, a.secret);
                        Some(ts)
                    };
                    let fall = if imm == 0 || a.min >= imm {
                        None
                    } else {
                        let mut fs = *st;
                        fs.regs[lhs as usize] =
                            AbsVal::range(a.min, a.max.min(imm - 1), a.prov, a.secret);
                        Some(fs)
                    };
                    (taken, fall)
                }
                Cond::B => {
                    // Taken: a < imm; Fallthrough: a >= imm
                    let taken = if imm == 0 || a.min >= imm {
                        None
                    } else {
                        let mut ts = *st;
                        ts.regs[lhs as usize] =
                            AbsVal::range(a.min, a.max.min(imm - 1), a.prov, a.secret);
                        Some(ts)
                    };
                    let fall = if a.max < imm {
                        None
                    } else {
                        let mut fs = *st;
                        fs.regs[lhs as usize] =
                            AbsVal::range(a.min.max(imm), a.max, a.prov, a.secret);
                        Some(fs)
                    };
                    (taken, fall)
                }
                _ => (Some(*st), Some(*st)),
            }
        }
        CmpTrack::RegReg { lhs, rhs, .. } => {
            let a = st.regs[lhs as usize];
            let b = st.regs[rhs as usize];
            match cond {
                Cond::B => {
                    let taken = if b.max == 0 || a.min >= b.max {
                        None
                    } else {
                        let mut ts = *st;
                        ts.regs[lhs as usize] =
                            AbsVal::range(a.min, a.max.min(b.max - 1), a.prov, a.secret);
                        Some(ts)
                    };
                    let fall = if a.max < b.min {
                        None
                    } else {
                        let mut fs = *st;
                        fs.regs[lhs as usize] =
                            AbsVal::range(a.min.max(b.min), a.max, a.prov, a.secret);
                        Some(fs)
                    };
                    (taken, fall)
                }
                Cond::Ae => {
                    let taken = if a.max < b.min {
                        None
                    } else {
                        let mut ts = *st;
                        ts.regs[lhs as usize] =
                            AbsVal::range(a.min.max(b.min), a.max, a.prov, a.secret);
                        Some(ts)
                    };
                    let fall = if b.max == 0 || a.min >= b.max {
                        None
                    } else {
                        let mut fs = *st;
                        fs.regs[lhs as usize] =
                            AbsVal::range(a.min, a.max.min(b.max - 1), a.prov, a.secret);
                        Some(fs)
                    };
                    (taken, fall)
                }
                _ => (Some(*st), Some(*st)),
            }
        }
        CmpTrack::None => (Some(*st), Some(*st)),
    }
}

#[cfg(any(feature = "std", test))]
fn verify_mem_op(
    pc: u64,
    st: &AbsState,
    base: u8,
    disp: i32,
    width: u64,
    kind: MemAccessKind,
    layout: &RegionLayout,
) -> Result<MemoryObligation, VerifyError> {
    let b = st.regs[base as usize];
    if b.secret {
        return Err(VerifyError::SecretDependentMemoryAccess { pc });
    }
    let (ea_min, ea_max) = if disp >= 0 {
        let d = disp as u64;
        let lo = b.min.checked_add(d).ok_or(VerifyError::AddressOverflow { pc })?;
        let hi = b.max.checked_add(d).ok_or(VerifyError::AddressOverflow { pc })?;
        (lo, hi)
    } else {
        let d = disp.unsigned_abs() as u64;
        let lo = b.min.checked_sub(d).ok_or(VerifyError::AddressOverflow { pc })?;
        let hi = b.max.checked_sub(d).ok_or(VerifyError::AddressOverflow { pc })?;
        (lo, hi)
    };
    let region = layout.check_access(pc, ea_min, ea_max, width, kind)?;
    Ok(MemoryObligation {
        pc,
        kind,
        width_bytes: width,
        addr_min: ea_min,
        addr_max: ea_max,
        provenance: b.prov,
        region,
    })
}

#[cfg(any(feature = "std", test))]
fn compute_wcet(
    succs: &[[Option<usize>; 2]],
    back_edges: &[(usize, usize)],
    proved_loops: &[ProvedLoop],
    entry: usize,
    states: &[Option<AbsState>],
) -> u64 {
    let n = succs.len();
    let mut weight = std::vec![1u64; n];
    for lp in proved_loops {
        for w in &mut weight[lp.header..=lp.tail] {
            *w = w.saturating_mul(lp.max_iters);
        }
    }
    let mut memo: Vec<Option<u64>> = std::vec![None; n];
    fn longest(
        u: usize,
        succs: &[[Option<usize>; 2]],
        back_edges: &[(usize, usize)],
        weight: &[u64],
        states: &[Option<AbsState>],
        memo: &mut [Option<u64>],
    ) -> u64 {
        if let Some(v) = memo[u] {
            return v;
        }
        let mut best_next = 0u64;
        for v in succs[u].into_iter().flatten() {
            if back_edges.contains(&(u, v)) || states[v].is_none() {
                continue;
            }
            best_next = best_next.max(longest(v, succs, back_edges, weight, states, memo));
        }
        let ans = weight[u].saturating_add(best_next);
        memo[u] = Some(ans);
        ans
    }
    longest(entry, succs, back_edges, &weight, states, &mut memo)
}
