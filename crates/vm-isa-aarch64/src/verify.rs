#![forbid(unsafe_code)]

//! Static ARMv8-A (`A64`) machine-code verifier & 64-bit abstract-interval / provenance lifter.
//!
//! Directly inspects raw 32-bit A64 instruction words inside a `.pcbm` bundle's `.text`
//! section without trusting any source code or compiler:
//! 1. Strict EL0 instruction whitelist & W^X Control-Flow Integrity (CFI).
//! 2. Total bounded execution (exact CFG cycle detection, optional zero-backward-branch
//!    mode, induction-variable ranking witnesses, and static WCET cycle proof).
//! 3. Path-sensitive 64-bit unsigned interval + known-bits + pointer-provenance abstract
//!    interpretation proving every Load/Store lands strictly inside authorized Stage-2
//!    Arena / PL011 MMIO windows and never touches Stage-0 EL2 Monitor RAM.
//! 4. Valid authorized `SVC` / `HVC` / `HLT` termination verification.
//!
//! Core types and [`verify_bundle_no_std`] compile in `#![no_std]` with zero heap.

#[cfg(any(feature = "std", test))]
extern crate std;

use core::fmt;

#[cfg(any(feature = "std", test))]
use std::collections::VecDeque;
#[cfg(any(feature = "std", test))]
use std::vec::Vec;

use vm_pcbm_format::{ISA_AARCH64, PcbmBundle};

#[cfg(any(feature = "std", test))]
use crate::decode::{Cond, Instruction, decode, reg};
use crate::kernel::{
    EL0_CODE_BASE, PCBM_SVC_EXIT_SYSCALL, STAGE0_EL2_MONITOR_BASE, STAGE0_EL2_MONITOR_SIZE,
};
use crate::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, Stage0VcgError, emit_aarch64_stage0_vcg_packed_cnf,
};

/// Verification policy configuration for [`verify_bundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyConfig {
    /// Physical/IPA load address where `.text` will be mapped in EL0 (`R|X`, W^X locked).
    pub code_base: u64,
    /// Stage-0 EL2 Monitor RAM base address (strictly forbidden to EL0/EL1 workloads).
    pub monitor_base: u64,
    /// Stage-0 EL2 Monitor RAM size in bytes.
    pub monitor_size: u64,
    /// Authorized exit syscall constant in `x8` (`Some(93)` by default).
    /// Set to `None` to reject every `SVC` instruction unconditionally.
    pub exit_svc_id: Option<u64>,
    /// Allow clean EL1-to-EL2 termination via `HVC #0` with `x8 == exit_svc_id`.
    pub allow_hvc_exit: bool,
    /// Allow clean static halt termination via `HLT #0` with `x8 == exit_svc_id`.
    pub allow_hlt_exit: bool,
    /// Allow returning to caller via `RET x30` when entry `LR` is unmodified.
    pub allow_entry_return: bool,
    /// Reject ALL backward branches unconditionally (strict acyclic DAG mode).
    pub forbid_backward_branches: bool,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            code_base: EL0_CODE_BASE,
            monitor_base: STAGE0_EL2_MONITOR_BASE,
            monitor_size: STAGE0_EL2_MONITOR_SIZE,
            exit_svc_id: Some(PCBM_SVC_EXIT_SYSCALL),
            allow_hvc_exit: false,
            allow_hlt_exit: false,
            allow_entry_return: false,
            forbid_backward_branches: false,
        }
    }
}

/// Abstract pointer provenance tag tracked through base+offset arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provenance {
    Scalar,
    Arena,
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
/// and pointer provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbsVal {
    pub min: u64,
    pub max: u64,
    pub known_zero: u64,
    pub known_one: u64,
    pub prov: Provenance,
}

impl AbsVal {
    pub const fn top() -> Self {
        Self {
            min: 0,
            max: u64::MAX,
            known_zero: 0,
            known_one: 0,
            prov: Provenance::Scalar,
        }
    }

    pub const fn const_u64(v: u64, prov: Provenance) -> Self {
        Self {
            min: v,
            max: v,
            known_zero: !v,
            known_one: v,
            prov,
        }
    }

    pub const fn range(min: u64, max: u64, prov: Provenance) -> Self {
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
}

/// Authorized physical capability region proved for a memory instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizedRegion {
    Arena,
    Mmio,
    CodeReadOnly,
}

/// Structured memory safety proof obligation emitted for every reachable Load/Store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryObligation {
    pub pc: u64,
    pub kind: MemAccessKind,
    pub width_bytes: u8,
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
    IllegalInstruction { pc: u64, word: u32 },
    PrivilegedInstruction { pc: u64, word: u32 },
    UnauthorizedExit { pc: u64 },
    OutOfBoundsControlFlow { pc: u64, target: i128 },
    UnalignedControlFlow { pc: u64, target: i128 },
    UnprovedIndirectJump { pc: u64, rn: u8 },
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
            Self::WrongIsa(id) => write!(f, "expected AArch64 ISA ({ISA_AARCH64}), got {id}"),
            Self::AddressOverflow { pc } => {
                write!(f, "64-bit effective address overflow at PC 0x{pc:08x}")
            }
            Self::CodeRegionOverlap => {
                write!(f, "code window overlaps EL2 Monitor, Arena, or MMIO window")
            }
            Self::IllegalInstruction { pc, word } => {
                write!(f, "illegal A64 word 0x{word:08x} at PC 0x{pc:08x}")
            }
            Self::PrivilegedInstruction { pc, word } => {
                write!(f, "forbidden privileged/EL2 instruction 0x{word:08x} at PC 0x{pc:08x}")
            }
            Self::UnauthorizedExit { pc } => {
                write!(f, "unauthorized SVC/HVC/HLT exit at PC 0x{pc:08x}")
            }
            Self::OutOfBoundsControlFlow { pc, target } => {
                write!(f, "branch at PC 0x{pc:08x} escapes code section (target 0x{target:x})")
            }
            Self::UnalignedControlFlow { pc, target } => {
                write!(f, "unaligned branch target 0x{target:x} at PC 0x{pc:08x}")
            }
            Self::UnprovedIndirectJump { pc, rn } => {
                write!(f, "unproved indirect BR/RET x{rn} at PC 0x{pc:08x}")
            }
            Self::FallthroughPastCodeEnd { pc } => {
                write!(f, "reachable fallthrough past end of .text at PC 0x{pc:08x}")
            }
            Self::UnboundedLoop { back_edge_pc, target_pc } => write!(
                f,
                "unbounded loop back-edge 0x{back_edge_pc:08x} -> 0x{target_pc:08x} lacks proved ranking witness"
            ),
            Self::WcetExceeded { proved, budget } => {
                write!(f, "proved WCET ({proved} cycles) exceeds header budget ({budget} cycles)")
            }
            Self::MonitorVaultViolation { pc, addr_min, addr_max } => write!(
                f,
                "Stage-0 EL2 Monitor RAM vault violation at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::ArenaOutOfBounds { pc, addr_min, addr_max, arena_end } => write!(
                f,
                "Stage-2 Arena out-of-bounds access at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}] exceeds 0x{arena_end:x}"
            ),
            Self::UnauthorizedMmio { pc, addr_min, addr_max } => write!(
                f,
                "unauthorized MMIO access at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::WxViolation { pc, addr_min, addr_max } => write!(
                f,
                "W^X violation (write to executable code) at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::UnauthorizedMemoryAccess { pc, addr_min, addr_max } => write!(
                f,
                "unproved memory access at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::FixpointDidNotConverge => {
                write!(f, "abstract interpretation fixpoint failed to converge within bound")
            }
            Self::OracleRefuted { pc } => {
                write!(f, "SMT refutation oracle rejected obligation at PC 0x{pc:08x}")
            }
        }
    }
}

impl core::error::Error for VerifyError {}

/// Zero-heap `#![no_std]` fast-path verification delegating to the Stage-0 EL2 VCG.
pub fn verify_bundle_no_std(
    bundle: &PcbmBundle<'_>,
    config: &VerifyConfig,
) -> Result<(u32, u32, usize), Stage0VcgError> {
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    emit_aarch64_stage0_vcg_packed_cnf(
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
    RegImm { lhs: u8, imm: u64 },
    RegReg { lhs: u8, rhs: u8 },
}

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AbsState {
    regs: [AbsVal; 32],
    lr_valid: bool,
    last_cmp: CmpTrack,
}

#[cfg(any(feature = "std", test))]
impl AbsState {
    fn entry(allow_entry_return: bool) -> Self {
        let mut regs = [AbsVal::top(); 32];
        regs[reg::XZR as usize] = AbsVal::const_u64(0, Provenance::Scalar);
        Self {
            regs,
            lr_valid: allow_entry_return,
            last_cmp: CmpTrack::None,
        }
    }

    fn reg(&self, r: u8) -> AbsVal {
        if r == reg::XZR {
            AbsVal::const_u64(0, Provenance::Scalar)
        } else {
            self.regs[(r & 0x1F) as usize]
        }
    }

    fn set_reg(&mut self, r: u8, val: AbsVal) {
        let idx = (r & 0x1F) as usize;
        if idx != reg::XZR as usize {
            self.regs[idx] = val.normalize();
            if idx == reg::LR as usize {
                self.lr_valid = false;
            }
            match self.last_cmp {
                CmpTrack::RegImm { lhs, .. } if lhs == r => self.last_cmp = CmpTrack::None,
                CmpTrack::RegReg { lhs, rhs } if lhs == r || rhs == r => {
                    self.last_cmp = CmpTrack::None;
                }
                _ => {}
            }
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut out = *self;
        for i in 0..31 {
            out.regs[i] = self.regs[i].join(other.regs[i]);
        }
        out.regs[reg::XZR as usize] = AbsVal::const_u64(0, Provenance::Scalar);
        out.lr_valid = self.lr_valid && other.lr_valid;
        out.last_cmp = if self.last_cmp == other.last_cmp {
            self.last_cmp
        } else {
            CmpTrack::None
        };
        out
    }

    fn widen(&self, new: &Self) -> Self {
        let mut out = *self;
        for i in 0..31 {
            out.regs[i] = AbsVal::widen(self.regs[i], new.regs[i]);
        }
        out.regs[reg::XZR as usize] = AbsVal::const_u64(0, Provenance::Scalar);
        out.lr_valid = self.lr_valid && new.lr_valid;
        out.last_cmp = if self.last_cmp == new.last_cmp {
            self.last_cmp
        } else {
            CmpTrack::None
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
    mmio_base: u64,
    mmio_end: u64,
    monitor_base: u64,
    monitor_end: u64,
}

#[cfg(any(feature = "std", test))]
impl RegionLayout {
    fn tag_const_prov(&self, addr: u64) -> Provenance {
        if addr >= self.arena_base && addr < self.arena_end {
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
        width: u8,
        kind: MemAccessKind,
    ) -> Result<AuthorizedRegion, VerifyError> {
        let ea_last_max = ea_max
            .checked_add((width as u64) - 1)
            .ok_or(VerifyError::AddressOverflow { pc })?;
        let ea_end_excl = ea_last_max.saturating_add(1);

        // 1. Explicit Stage-0 EL2 Monitor Vault exclusion check.
        if self.monitor_base < self.monitor_end
            && ea_min < self.monitor_end
            && ea_last_max >= self.monitor_base
            && ea_min >= self.monitor_base
            && ea_min < self.monitor_end
        {
            return Err(VerifyError::MonitorVaultViolation {
                pc,
                addr_min: ea_min,
                addr_max: ea_last_max,
            });
        }

        // 2. Strict containment in Authorized Stage-2 Arena [arena_base, arena_end).
        if ea_min >= self.arena_base && ea_last_max < self.arena_end {
            return Ok(AuthorizedRegion::Arena);
        }

        // 3. Strict containment in Authorized MMIO [mmio_base, mmio_end).
        if self.mmio_base < self.mmio_end
            && ea_min >= self.mmio_base
            && ea_last_max < self.mmio_end
        {
            return Ok(AuthorizedRegion::Mmio);
        }

        // 4. Strict containment in Code window (Load ONLY — W^X forbids Store!).
        if ea_min >= self.code_base && ea_last_max < self.code_end {
            return match kind {
                MemAccessKind::Load => Ok(AuthorizedRegion::CodeReadOnly),
                MemAccessKind::Store => Err(VerifyError::WxViolation {
                    pc,
                    addr_min: ea_min,
                    addr_max: ea_last_max,
                }),
            };
        }

        // 5. Diagnostic classification for rejected access.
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
        // Heuristic diagnostic for ARM peripheral MMIO range (e.g., 0x0800_0000..0x4000_0000).
        if ea_min >= 0x0000_1000 && ea_last_max < 0x4000_0000 {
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
struct ProvedLoop {
    header: usize,
    tail: usize,
    induction_reg: u8,
    step: i32,
    max_iters: u64,
}

/// Verify a `.pcbm` v1 AArch64 bundle statically without executing a single instruction.
#[cfg(any(feature = "std", test))]
pub fn verify_bundle(
    bundle: &PcbmBundle<'_>,
    config: &VerifyConfig,
) -> Result<VerificationReport, VerifyError> {
    verify_bundle_internal(bundle, config, None)
}

/// Verify a `.pcbm` v1 AArch64 bundle and cross-check all lifted obligations through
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
    if hdr.isa_id != ISA_AARCH64 {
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

    if RegionLayout::overlaps(config.code_base, code_end, hdr.arena_base, arena_end)
        || RegionLayout::overlaps(config.code_base, code_end, hdr.mmio_base, mmio_end)
        || RegionLayout::overlaps(config.code_base, code_end, config.monitor_base, monitor_end)
        || RegionLayout::overlaps(hdr.arena_base, arena_end, config.monitor_base, monitor_end)
    {
        return Err(VerifyError::CodeRegionOverlap);
    }

    let layout = RegionLayout {
        code_base: config.code_base,
        code_end,
        arena_base: hdr.arena_base,
        arena_end,
        mmio_base: hdr.mmio_base,
        mmio_end,
        monitor_base: config.monitor_base,
        monitor_end,
    };

    let n = bundle.text.len() / 4;
    let mut insns = Vec::with_capacity(n);

    // Pass 1: Decode ALL A64 machine words + Instruction Whitelist + Direct-Target CFI.
    for i in 0..n {
        let pc = config.code_base + (i as u64) * 4;
        let word = u32::from_le_bytes([
            bundle.text[i * 4],
            bundle.text[i * 4 + 1],
            bundle.text[i * 4 + 2],
            bundle.text[i * 4 + 3],
        ]);
        let inst = decode(word).map_err(|_| VerifyError::IllegalInstruction { pc, word })?;
        match inst {
            Instruction::Mrs { .. }
            | Instruction::Msr { .. }
            | Instruction::Eret
            | Instruction::Wfi
            | Instruction::Smc { .. } => {
                return Err(VerifyError::PrivilegedInstruction { pc, word });
            }
            Instruction::Hvc { .. } if !config.allow_hvc_exit => {
                return Err(VerifyError::PrivilegedInstruction { pc, word });
            }
            Instruction::Hlt { .. } if !config.allow_hlt_exit => {
                return Err(VerifyError::UnauthorizedExit { pc });
            }
            Instruction::Br { rn } => {
                return Err(VerifyError::UnprovedIndirectJump { pc, rn });
            }
            Instruction::Ret { rn } => {
                if rn != reg::LR || !config.allow_entry_return {
                    return Err(VerifyError::UnprovedIndirectJump { pc, rn });
                }
            }
            Instruction::B { imm26 } | Instruction::Bl { imm26 } => {
                let target = (pc as i128) + (imm26 as i128);
                if (target & 3) != 0 {
                    return Err(VerifyError::UnalignedControlFlow { pc, target });
                }
                if target < (config.code_base as i128) || target >= (code_end as i128) {
                    return Err(VerifyError::OutOfBoundsControlFlow { pc, target });
                }
            }
            Instruction::BCond { imm19, .. }
            | Instruction::Cbz { imm19, .. }
            | Instruction::Cbnz { imm19, .. } => {
                let target = (pc as i128) + (imm19 as i128);
                if (target & 3) != 0 {
                    return Err(VerifyError::UnalignedControlFlow { pc, target });
                }
                if target < (config.code_base as i128) || target >= (code_end as i128) {
                    return Err(VerifyError::OutOfBoundsControlFlow { pc, target });
                }
            }
            _ => {}
        }
        insns.push(inst);
    }

    let entry_idx = (hdr.entry_offset / 4) as usize;

    // Pass 2: Build exact CFG, find reachable nodes and ALL DFS back-edges.
    let mut succs: Vec<[Option<usize>; 2]> = std::vec![[None, None]; n];
    for i in 0..n {
        let pc = config.code_base + (i as u64) * 4;
        match insns[i] {
            Instruction::B { imm26 } | Instruction::Bl { imm26 } => {
                let tgt =
                    (((pc as i128) + (imm26 as i128) - (config.code_base as i128)) / 4) as usize;
                succs[i][0] = Some(tgt);
            }
            Instruction::Ret { .. }
            | Instruction::Br { .. }
            | Instruction::Svc { .. }
            | Instruction::Hvc { .. }
            | Instruction::Hlt { .. } => {}
            Instruction::BCond { cond: Cond::Al | Cond::Nv, imm19 } => {
                let tgt =
                    (((pc as i128) + (imm19 as i128) - (config.code_base as i128)) / 4) as usize;
                succs[i][0] = Some(tgt);
            }
            Instruction::BCond { imm19, .. }
            | Instruction::Cbz { imm19, .. }
            | Instruction::Cbnz { imm19, .. } => {
                let tgt =
                    (((pc as i128) + (imm19 as i128) - (config.code_base as i128)) / 4) as usize;
                succs[i][0] = Some(tgt);
                if i + 1 < n {
                    succs[i][1] = Some(i + 1);
                }
            }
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
            insns[i],
            Instruction::B { .. }
                | Instruction::Bl { .. }
                | Instruction::Ret { .. }
                | Instruction::Svc { .. }
                | Instruction::Hvc { .. }
                | Instruction::Hlt { .. }
                | Instruction::BCond { cond: Cond::Al | Cond::Nv, .. }
        );
        if !is_term && i + 1 >= n {
            return Err(VerifyError::FallthroughPastCodeEnd {
                pc: config.code_base + (i as u64) * 4,
            });
        }
    }

    if config.forbid_backward_branches && let Some(&(tail, header)) = back_edges.first() {
        return Err(VerifyError::UnboundedLoop {
            back_edge_pc: config.code_base + (tail as u64) * 4,
            target_pc: config.code_base + (header as u64) * 4,
        });
    }

    // Reject unconditional loops and irreducible multi-entry loops before abstract interpretation.
    for &(tail, header) in &back_edges {
        let tail_pc = config.code_base + (tail as u64) * 4;
        let hdr_pc = config.code_base + (header as u64) * 4;
        if header > tail {
            return Err(VerifyError::UnboundedLoop {
                back_edge_pc: tail_pc,
                target_pc: hdr_pc,
            });
        }
        if matches!(
            insns[tail],
            Instruction::B { .. }
                | Instruction::Bl { .. }
                | Instruction::BCond { cond: Cond::Al | Cond::Nv, .. }
        ) {
            return Err(VerifyError::UnboundedLoop {
                back_edge_pc: tail_pc,
                target_pc: hdr_pc,
            });
        }
        for src in 0..n {
            if color[src] == 0 || (src >= header && src <= tail) {
                continue;
            }
            for dst in succs[src].into_iter().flatten() {
                if dst > header && dst <= tail {
                    return Err(VerifyError::UnboundedLoop {
                        back_edge_pc: tail_pc,
                        target_pc: hdr_pc,
                    });
                }
            }
        }
    }

    // Pass 3A: Pre-loop DAG abstract propagation to obtain exact sound preheader states.
    let mut dag_states: Vec<Option<AbsState>> = std::vec![None; n];
    run_abstract_fixpoint(
        &insns,
        &succs,
        &back_edges,
        entry_idx,
        config,
        &layout,
        false,
        &mut dag_states,
    )?;

    // Pass 3B: Prove a strictly monotone ranking witness and finite max_iters for EVERY back-edge.
    let mut proved_loops = Vec::with_capacity(back_edges.len());
    for &(tail, header) in &back_edges {
        let preheader = dag_states[header].ok_or(VerifyError::UnboundedLoop {
            back_edge_pc: config.code_base + (tail as u64) * 4,
            target_pc: config.code_base + (header as u64) * 4,
        })?;
        let tail_dag = dag_states[tail].ok_or(VerifyError::UnboundedLoop {
            back_edge_pc: config.code_base + (tail as u64) * 4,
            target_pc: config.code_base + (header as u64) * 4,
        })?;
        let lp = prove_bounded_loop(
            &insns,
            &succs,
            header,
            tail,
            &preheader,
            &tail_dag,
            config.code_base,
        )?;
        proved_loops.push(lp);
    }

    // Pass 3C: Full path-sensitive abstract interpretation over COMPLETE CFG.
    let mut states: Vec<Option<AbsState>> = std::vec![None; n];
    run_abstract_fixpoint(
        &insns,
        &succs,
        &back_edges,
        entry_idx,
        config,
        &layout,
        true,
        &mut states,
    )?;

    // Pass 4: Verify EVERY reachable Load/Store, SVC/HVC/HLT exit, and RET against invariants.
    let mut mem_obligations = Vec::new();
    let mut reachable_count = 0usize;

    for i in 0..n {
        let Some(st) = states[i] else {
            continue;
        };
        reachable_count += 1;
        let pc = config.code_base + (i as u64) * 4;

        match insns[i] {
            Instruction::Ldrb { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 1, MemAccessKind::Load, &layout)?);
            }
            Instruction::Ldrh { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 2, MemAccessKind::Load, &layout)?);
            }
            Instruction::Ldrw { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 4, MemAccessKind::Load, &layout)?);
            }
            Instruction::Ldrx { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 8, MemAccessKind::Load, &layout)?);
            }
            Instruction::Strb { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 1, MemAccessKind::Store, &layout)?);
            }
            Instruction::Strh { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 2, MemAccessKind::Store, &layout)?);
            }
            Instruction::Strw { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 4, MemAccessKind::Store, &layout)?);
            }
            Instruction::Strx { rn, offset, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rn, offset, 8, MemAccessKind::Store, &layout)?);
            }
            Instruction::Svc { imm16 } => {
                let Some(allowed_id) = config.exit_svc_id else {
                    return Err(VerifyError::UnauthorizedExit { pc });
                };
                if imm16 != 0 || st.reg(reg::X8).is_const() != Some(allowed_id) {
                    return Err(VerifyError::UnauthorizedExit { pc });
                }
            }
            Instruction::Hvc { imm16 } => {
                let Some(allowed_id) = config.exit_svc_id else {
                    return Err(VerifyError::UnauthorizedExit { pc });
                };
                if !config.allow_hvc_exit
                    || imm16 != 0
                    || st.reg(reg::X8).is_const() != Some(allowed_id)
                {
                    return Err(VerifyError::UnauthorizedExit { pc });
                }
            }
            Instruction::Hlt { imm16 } => {
                if !config.allow_hlt_exit || imm16 != 0 {
                    return Err(VerifyError::UnauthorizedExit { pc });
                }
            }
            Instruction::Ret { rn } => {
                if !st.lr_valid || rn != reg::LR {
                    return Err(VerifyError::UnprovedIndirectJump { pc, rn });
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
            header_pc: config.code_base + (lp.header as u64) * 4,
            back_edge_pc: config.code_base + (lp.tail as u64) * 4,
            induction_reg: lp.induction_reg,
            step: lp.step,
            max_iterations: lp.max_iters,
        })
        .collect();

    let oracle_proof_id = match oracle {
        Some(o) => o.verify_obligations(bundle, config.code_base, &mem_obligations, &loop_obligations)?,
        None => None,
    };

    Ok(VerificationReport {
        decoded_instructions: n,
        reachable_instructions: reachable_count,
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
        Instruction::Movz { rd, .. }
        | Instruction::Movk { rd, .. }
        | Instruction::Movn { rd, .. }
        | Instruction::Adr { rd, .. }
        | Instruction::Adrp { rd, .. }
        | Instruction::AddImm { rd, .. }
        | Instruction::SubImm { rd, .. }
        | Instruction::SubsImm { rd, .. }
        | Instruction::AndImm { rd, .. }
        | Instruction::OrrImm { rd, .. }
        | Instruction::LslImm { rd, .. }
        | Instruction::LsrImm { rd, .. }
        | Instruction::AddReg { rd, .. }
        | Instruction::SubReg { rd, .. }
        | Instruction::SubsReg { rd, .. }
        | Instruction::AndReg { rd, .. }
        | Instruction::OrrReg { rd, .. }
        | Instruction::EorReg { rd, .. }
        | Instruction::LslReg { rd, .. }
        | Instruction::LsrReg { rd, .. }
        | Instruction::Mul { rd, .. }
        | Instruction::Csel { rd, .. } => {
            if rd == reg::XZR { None } else { Some(rd) }
        }
        Instruction::Ldrb { rt, .. }
        | Instruction::Ldrh { rt, .. }
        | Instruction::Ldrw { rt, .. }
        | Instruction::Ldrx { rt, .. } => {
            if rt == reg::XZR { None } else { Some(rt) }
        }
        Instruction::Bl { .. } => Some(reg::LR),
        _ => None,
    }
}

#[cfg(any(feature = "std", test))]
fn prove_bounded_loop(
    insns: &[Instruction],
    succs: &[[Option<usize>; 2]],
    header: usize,
    tail: usize,
    preheader: &AbsState,
    tail_dag: &AbsState,
    code_base: u64,
) -> Result<ProvedLoop, VerifyError> {
    let err = VerifyError::UnboundedLoop {
        back_edge_pc: code_base + (tail as u64) * 4,
        target_pc: code_base + (header as u64) * 4,
    };

    enum Pattern {
        IncLtReg { idx: u8, bound: u8 },
        IncLtImm { idx: u8, bound_val: u64 },
        DecNeZero { idx: u8 },
    }

    let pattern = match insns[tail] {
        Instruction::BCond { cond: Cond::Cc, .. } => match tail_dag.last_cmp {
            CmpTrack::RegReg { lhs, rhs } if lhs != reg::XZR && rhs != reg::XZR => {
                Pattern::IncLtReg { idx: lhs, bound: rhs }
            }
            CmpTrack::RegImm { lhs, imm } if lhs != reg::XZR => {
                Pattern::IncLtImm { idx: lhs, bound_val: imm }
            }
            _ => return Err(err),
        },
        Instruction::Cbnz { rt, .. } if rt != reg::XZR => Pattern::DecNeZero { idx: rt },
        Instruction::BCond { cond: Cond::Ne, .. } => match tail_dag.last_cmp {
            CmpTrack::RegImm { lhs, imm: 0 } if lhs != reg::XZR => Pattern::DecNeZero { idx: lhs },
            CmpTrack::RegReg { lhs, rhs } if lhs != reg::XZR && rhs == reg::XZR => {
                Pattern::DecNeZero { idx: lhs }
            }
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
        if let Some(rd) = inst_dest_reg(insns[pos]) {
            if Some(rd) == bound_reg_opt {
                return Err(err);
            }
            if rd == idx_reg {
                if update_idx.is_some() {
                    return Err(err);
                }
                match insns[pos] {
                    Instruction::AddImm { rn, imm12, shift12: false, .. }
                        if rn == idx_reg && imm12 > 0 =>
                    {
                        update_idx = Some((pos, imm12 as i32));
                    }
                    Instruction::SubImm { rn, imm12, shift12: false, .. }
                    | Instruction::SubsImm { rn, imm12, shift12: false, .. }
                        if rn == idx_reg && imm12 > 0 =>
                    {
                        update_idx = Some((pos, -(imm12 as i32)));
                    }
                    _ => return Err(err),
                }
            }
        }
    }

    let (upd_pos, step) = update_idx.ok_or(err)?;

    // Prove upd_pos dominates tail inside [header..=tail].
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

    let init = preheader.reg(idx_reg);
    let max_iters = match pattern {
        Pattern::IncLtReg { bound, .. } => {
            if step <= 0 {
                return Err(err);
            }
            let step_u = step as u64;
            let bnd = preheader.reg(bound);
            if bnd.max.checked_add(step_u).is_none() {
                return Err(err);
            }
            let span = bnd.max.saturating_sub(init.min);
            span.div_ceil(step_u).max(1)
        }
        Pattern::IncLtImm { bound_val, .. } => {
            if step <= 0 {
                return Err(err);
            }
            let step_u = step as u64;
            if bound_val.checked_add(step_u).is_none() {
                return Err(err);
            }
            let span = bound_val.saturating_sub(init.min);
            span.div_ceil(step_u).max(1)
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
fn run_abstract_fixpoint(
    insns: &[Instruction],
    succs: &[[Option<usize>; 2]],
    back_edges: &[(usize, usize)],
    entry_idx: usize,
    config: &VerifyConfig,
    layout: &RegionLayout,
    follow_back_edges: bool,
    states: &mut [Option<AbsState>],
) -> Result<(), VerifyError> {
    let n = insns.len();
    let mut visits = std::vec![0u32; n];
    let mut in_queue = std::vec![false; n];
    let mut queue = VecDeque::new();

    states[entry_idx] = Some(AbsState::entry(config.allow_entry_return));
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
        let pc = config.code_base + (u as u64) * 4;
        let inst = insns[u];

        let mut outs: [Option<(usize, AbsState)>; 2] = [None, None];
        match inst {
            Instruction::BCond { cond: Cond::Al | Cond::Nv, .. } => {
                if let Some(tgt) = succs[u][0] {
                    outs[0] = Some((tgt, st));
                }
            }
            Instruction::BCond { cond, .. } => {
                let (taken_st, fall_st) = refine_bcond(&st, cond);
                if let (Some(tgt), Some(ts)) = (succs[u][0], taken_st) {
                    outs[0] = Some((tgt, ts));
                }
                if let (Some(fall), Some(fs)) = (succs[u][1], fall_st) {
                    outs[1] = Some((fall, fs));
                }
            }
            Instruction::Cbz { rt, .. } => {
                let (taken_st, fall_st) = refine_eq_const(&st, rt, 0);
                if let (Some(tgt), Some(ts)) = (succs[u][0], taken_st) {
                    outs[0] = Some((tgt, ts));
                }
                if let (Some(fall), Some(fs)) = (succs[u][1], fall_st) {
                    outs[1] = Some((fall, fs));
                }
            }
            Instruction::Cbnz { rt, .. } => {
                let (eq_st, ne_st) = refine_eq_const(&st, rt, 0);
                if let (Some(tgt), Some(ts)) = (succs[u][0], ne_st) {
                    outs[0] = Some((tgt, ts));
                }
                if let (Some(fall), Some(fs)) = (succs[u][1], eq_st) {
                    outs[1] = Some((fall, fs));
                }
            }
            Instruction::Ret { .. }
            | Instruction::Br { .. }
            | Instruction::Svc { .. }
            | Instruction::Hvc { .. }
            | Instruction::Hlt { .. } => {}
            _ => {
                let next_st = step_abstract(&st, pc, inst, layout);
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
        return AbsVal::const_u64(res, prov);
    }
    match v.max.checked_add(k) {
        Some(hi) => AbsVal::range(v.min + k, hi, v.prov),
        None => AbsVal::top(),
    }
}

#[cfg(any(feature = "std", test))]
fn sub_u64_abs(v: AbsVal, k: u64, layout: &RegionLayout) -> AbsVal {
    if let Some(c) = v.is_const() {
        let res = c.wrapping_sub(k);
        let prov = if v.prov == Provenance::Scalar {
            layout.tag_const_prov(res)
        } else {
            v.prov
        };
        return AbsVal::const_u64(res, prov);
    }
    if v.min >= k {
        AbsVal::range(v.min - k, v.max - k, v.prov)
    } else {
        AbsVal::top()
    }
}

#[cfg(any(feature = "std", test))]
fn step_abstract(st: &AbsState, pc: u64, inst: Instruction, layout: &RegionLayout) -> AbsState {
    let mut next = *st;
    match inst {
        Instruction::Movz { rd, imm16, hw } => {
            let v = (imm16 as u64) << ((hw as u64) * 16);
            next.set_reg(rd, AbsVal::const_u64(v, layout.tag_const_prov(v)));
        }
        Instruction::Movn { rd, imm16, hw } => {
            let v = !((imm16 as u64) << ((hw as u64) * 16));
            next.set_reg(rd, AbsVal::const_u64(v, layout.tag_const_prov(v)));
        }
        Instruction::Movk { rd, imm16, hw } => {
            let shift = (hw as u64) * 16;
            let mask = !(0xFFFFu64 << shift);
            let cur = st.reg(rd);
            if let Some(c) = cur.is_const() {
                let v = (c & mask) | ((imm16 as u64) << shift);
                next.set_reg(rd, AbsVal::const_u64(v, layout.tag_const_prov(v)));
            } else {
                next.set_reg(rd, AbsVal::top());
            }
        }
        Instruction::Adr { rd, imm } => {
            let v = pc.wrapping_add((imm as i64) as u64);
            next.set_reg(rd, AbsVal::const_u64(v, layout.tag_const_prov(v)));
        }
        Instruction::Adrp { rd, imm } => {
            let v = (pc & !0xFFF).wrapping_add(imm as u64);
            next.set_reg(rd, AbsVal::const_u64(v, layout.tag_const_prov(v)));
        }
        Instruction::Bl { .. } => {
            next.set_reg(reg::LR, AbsVal::const_u64(pc.wrapping_add(4), Provenance::Code));
            next.lr_valid = true;
        }
        Instruction::AddImm { rd, rn, imm12, shift12 } => {
            let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
            next.set_reg(rd, add_u64_abs(st.reg(rn), imm, layout));
        }
        Instruction::SubImm { rd, rn, imm12, shift12 } => {
            let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
            next.set_reg(rd, sub_u64_abs(st.reg(rn), imm, layout));
        }
        Instruction::SubsImm { rd, rn, imm12, shift12 } => {
            let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
            next.set_reg(rd, sub_u64_abs(st.reg(rn), imm, layout));
            next.last_cmp = if rd == reg::XZR {
                CmpTrack::RegImm { lhs: rn, imm }
            } else {
                CmpTrack::RegImm { lhs: rd, imm: 0 }
            };
        }
        Instruction::AndImm { rd, rn, imm } => {
            let v = st.reg(rn);
            let res = if let Some(c) = v.is_const() {
                let r = c & imm;
                AbsVal::const_u64(r, layout.tag_const_prov(r))
            } else {
                let kz = v.known_zero | !imm;
                let ko = v.known_one & imm;
                let hi = v.max.min(imm).min(!kz);
                AbsVal {
                    min: ko.min(hi),
                    max: hi,
                    known_zero: kz,
                    known_one: ko,
                    prov: Provenance::Scalar,
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::OrrImm { rd, rn, imm } => {
            let v = st.reg(rn);
            let res = if let Some(c) = v.is_const() {
                let r = c | imm;
                AbsVal::const_u64(r, layout.tag_const_prov(r))
            } else {
                let ko = v.known_one | imm;
                let kz = v.known_zero & !imm;
                let lo = v.min.max(imm).max(ko);
                let hi = v.max.saturating_add(imm).min(!kz).max(lo);
                AbsVal {
                    min: lo,
                    max: hi,
                    known_zero: kz,
                    known_one: ko,
                    prov: Provenance::Scalar,
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::LslImm { rd, rn, shift } => {
            let v = st.reg(rn);
            let s = (shift & 63) as u32;
            let res = if s == 0 {
                v
            } else if let Some(c) = v.is_const() {
                let r = c << s;
                AbsVal::const_u64(r, layout.tag_const_prov(r))
            } else {
                let low_zeros = (1u64 << s) - 1;
                let kz = (v.known_zero << s) | low_zeros;
                let ko = v.known_one << s;
                if v.max <= (u64::MAX >> s) {
                    AbsVal {
                        min: (v.min << s).max(ko),
                        max: (v.max << s).min(!kz),
                        known_zero: kz,
                        known_one: ko,
                        prov: Provenance::Scalar,
                    }
                } else {
                    AbsVal {
                        min: ko,
                        max: !kz,
                        known_zero: kz,
                        known_one: ko,
                        prov: Provenance::Scalar,
                    }
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::LsrImm { rd, rn, shift } => {
            let v = st.reg(rn);
            let s = (shift & 63) as u32;
            let res = if s == 0 {
                v
            } else if let Some(c) = v.is_const() {
                AbsVal::const_u64(c >> s, Provenance::Scalar)
            } else {
                let hi_zeros = !0u64 << (64 - s);
                AbsVal {
                    min: v.min >> s,
                    max: v.max >> s,
                    known_zero: (v.known_zero >> s) | hi_zeros,
                    known_one: v.known_one >> s,
                    prov: Provenance::Scalar,
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::AddReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                let r = ca.wrapping_add(cb);
                let prov = a.prov.combine_add(b.prov);
                let fp = if prov == Provenance::Scalar {
                    layout.tag_const_prov(r)
                } else {
                    prov
                };
                AbsVal::const_u64(r, fp)
            } else {
                match a.max.checked_add(b.max) {
                    Some(hi) => AbsVal::range(a.min + b.min, hi, a.prov.combine_add(b.prov)),
                    None => AbsVal::top(),
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::SubReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca.wrapping_sub(cb), Provenance::Scalar)
            } else if a.min >= b.max {
                let prov = if b.prov == Provenance::Scalar { a.prov } else { Provenance::Scalar };
                AbsVal::range(a.min - b.max, a.max - b.min, prov)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::SubsReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca.wrapping_sub(cb), Provenance::Scalar)
            } else if a.min >= b.max {
                AbsVal::range(a.min - b.max, a.max - b.min, Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
            next.last_cmp = if rd == reg::XZR {
                CmpTrack::RegReg { lhs: rn, rhs: rm }
            } else {
                CmpTrack::RegImm { lhs: rd, imm: 0 }
            };
        }
        Instruction::AndReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca & cb, Provenance::Scalar)
            } else {
                let kz = a.known_zero | b.known_zero;
                let ko = a.known_one & b.known_one;
                let hi = a.max.min(b.max).min(!kz);
                AbsVal {
                    min: ko.min(hi),
                    max: hi,
                    known_zero: kz,
                    known_one: ko,
                    prov: Provenance::Scalar,
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::OrrReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca | cb, Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::EorReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca ^ cb, Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::LslReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca << (cb & 63), Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::LsrReg { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca >> (cb & 63), Provenance::Scalar)
            } else {
                AbsVal::range(0, a.max, Provenance::Scalar)
            };
            next.set_reg(rd, res);
        }
        Instruction::Mul { rd, rn, rm } => {
            let a = st.reg(rn);
            let b = st.reg(rm);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca.wrapping_mul(cb), Provenance::Scalar)
            } else {
                match a.max.checked_mul(b.max) {
                    Some(hi) => AbsVal::range(a.min * b.min, hi, Provenance::Scalar),
                    None => AbsVal::top(),
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::Csel { rd, rn, rm, cond } => {
            let (t_st, f_st) = refine_bcond(st, cond);
            let res = match (t_st, f_st) {
                (Some(ts), Some(fs)) => ts.reg(rn).join(fs.reg(rm)),
                (Some(ts), None) => ts.reg(rn),
                (None, Some(fs)) => fs.reg(rm),
                (None, None) => st.reg(rn).join(st.reg(rm)),
            };
            next.set_reg(rd, res);
        }
        Instruction::Ldrb { rt, .. } => {
            next.set_reg(rt, AbsVal::range(0, 0xFF, Provenance::Scalar));
        }
        Instruction::Ldrh { rt, .. } => {
            next.set_reg(rt, AbsVal::range(0, 0xFFFF, Provenance::Scalar));
        }
        Instruction::Ldrw { rt, .. } => {
            next.set_reg(rt, AbsVal::range(0, 0xFFFF_FFFF, Provenance::Scalar));
        }
        Instruction::Ldrx { rt, .. } => {
            next.set_reg(rt, AbsVal::top());
        }
        Instruction::Strb { .. }
        | Instruction::Strh { .. }
        | Instruction::Strw { .. }
        | Instruction::Strx { .. }
        | Instruction::Nop
        | Instruction::Csdb
        | Instruction::DsbSy
        | Instruction::Isb
        | Instruction::B { .. } => {}
        _ => {}
    }
    next
}

#[cfg(any(feature = "std", test))]
fn refine_lt_u_reg(st: &AbsState, r1: u8, r2: u8) -> (Option<AbsState>, Option<AbsState>) {
    let a = st.reg(r1);
    let b = st.reg(r2);

    let taken = if a.min >= b.max {
        None
    } else {
        let mut t = *st;
        if r1 != reg::XZR {
            let mut na = a;
            na.max = a.max.min(b.max.saturating_sub(1));
            t.regs[r1 as usize] = na.normalize();
        }
        if r2 != reg::XZR {
            let mut nb = b;
            nb.min = b.min.max(a.min.saturating_add(1));
            t.regs[r2 as usize] = nb.normalize();
        }
        Some(t)
    };

    let fall = if a.max < b.min {
        None
    } else {
        let mut f = *st;
        if r1 != reg::XZR {
            let mut na = a;
            na.min = a.min.max(b.min);
            f.regs[r1 as usize] = na.normalize();
        }
        if r2 != reg::XZR {
            let mut nb = b;
            nb.max = b.max.min(a.max);
            f.regs[r2 as usize] = nb.normalize();
        }
        Some(f)
    };

    (taken, fall)
}

#[cfg(any(feature = "std", test))]
fn refine_lt_u_imm(st: &AbsState, r1: u8, imm: u64) -> (Option<AbsState>, Option<AbsState>) {
    let a = st.reg(r1);

    // Taken: a <u imm
    let taken = if a.min >= imm {
        None
    } else {
        let mut t = *st;
        if r1 != reg::XZR {
            let mut na = a;
            na.max = a.max.min(imm.saturating_sub(1));
            t.regs[r1 as usize] = na.normalize();
        }
        Some(t)
    };

    // Fallthrough: a >=u imm
    let fall = if a.max < imm {
        None
    } else {
        let mut f = *st;
        if r1 != reg::XZR {
            let mut na = a;
            na.min = a.min.max(imm);
            f.regs[r1 as usize] = na.normalize();
        }
        Some(f)
    };

    (taken, fall)
}

#[cfg(any(feature = "std", test))]
fn refine_eq_const(st: &AbsState, r1: u8, c: u64) -> (Option<AbsState>, Option<AbsState>) {
    let a = st.reg(r1);
    let taken = if c < a.min || c > a.max {
        None
    } else {
        let mut t = *st;
        if r1 != reg::XZR {
            t.regs[r1 as usize] = AbsVal::const_u64(c, a.prov);
        }
        Some(t)
    };
    let fall = if a.is_const() == Some(c) {
        None
    } else {
        let mut f = *st;
        if r1 != reg::XZR && a.min == c && a.min < a.max {
            let mut na = a;
            na.min += 1;
            f.regs[r1 as usize] = na.normalize();
        } else if r1 != reg::XZR && a.max == c && a.min < a.max {
            let mut na = a;
            na.max -= 1;
            f.regs[r1 as usize] = na.normalize();
        }
        Some(f)
    };
    (taken, fall)
}

#[cfg(any(feature = "std", test))]
fn refine_bcond(st: &AbsState, cond: Cond) -> (Option<AbsState>, Option<AbsState>) {
    match st.last_cmp {
        CmpTrack::RegImm { lhs, imm } => match cond {
            Cond::Cc => refine_lt_u_imm(st, lhs, imm),
            Cond::Cs => {
                let (lt, ge) = refine_lt_u_imm(st, lhs, imm);
                (ge, lt)
            }
            Cond::Ls => match imm.checked_add(1) {
                Some(hi) => refine_lt_u_imm(st, lhs, hi),
                None => (Some(*st), None),
            },
            Cond::Hi => match imm.checked_add(1) {
                Some(hi) => {
                    let (le, gt) = refine_lt_u_imm(st, lhs, hi);
                    (gt, le)
                }
                None => (None, Some(*st)),
            },
            Cond::Eq => refine_eq_const(st, lhs, imm),
            Cond::Ne => {
                let (eq, ne) = refine_eq_const(st, lhs, imm);
                (ne, eq)
            }
            _ => (Some(*st), Some(*st)),
        },
        CmpTrack::RegReg { lhs, rhs } => match cond {
            Cond::Cc => refine_lt_u_reg(st, lhs, rhs),
            Cond::Cs => {
                let (lt, ge) = refine_lt_u_reg(st, lhs, rhs);
                (ge, lt)
            }
            Cond::Eq => {
                if let Some(c) = st.reg(rhs).is_const() {
                    refine_eq_const(st, lhs, c)
                } else {
                    (Some(*st), Some(*st))
                }
            }
            Cond::Ne => {
                if let Some(c) = st.reg(rhs).is_const() {
                    let (eq, ne) = refine_eq_const(st, lhs, c);
                    (ne, eq)
                } else {
                    (Some(*st), Some(*st))
                }
            }
            _ => (Some(*st), Some(*st)),
        },
        CmpTrack::None => (Some(*st), Some(*st)),
    }
}

#[cfg(any(feature = "std", test))]
fn verify_mem_op(
    pc: u64,
    st: &AbsState,
    rn: u8,
    offset: u16,
    width: u8,
    kind: MemAccessKind,
    layout: &RegionLayout,
) -> Result<MemoryObligation, VerifyError> {
    let base = st.reg(rn);
    let ea = add_u64_abs(base, offset as u64, layout);
    let region = layout.check_access(pc, ea.min, ea.max, width, kind)?;
    Ok(MemoryObligation {
        pc,
        kind,
        width_bytes: width,
        addr_min: ea.min,
        addr_max: ea.max,
        provenance: ea.prov,
        region,
    })
}

#[cfg(any(feature = "std", test))]
fn compute_wcet(
    succs: &[[Option<usize>; 2]],
    back_edges: &[(usize, usize)],
    proved_loops: &[ProvedLoop],
    entry_idx: usize,
    states: &[Option<AbsState>],
) -> u64 {
    let n = succs.len();
    let mut node_cost = std::vec![1u64; n];
    for i in 0..n {
        let mut mult = 1u64;
        for lp in proved_loops {
            if i >= lp.header && i <= lp.tail {
                mult = mult.saturating_mul(lp.max_iters);
            }
        }
        node_cost[i] = mult;
    }

    let mut memo: Vec<Option<u64>> = std::vec![None; n];
    fn longest(
        u: usize,
        succs: &[[Option<usize>; 2]],
        back_edges: &[(usize, usize)],
        states: &[Option<AbsState>],
        node_cost: &[u64],
        memo: &mut [Option<u64>],
    ) -> u64 {
        if let Some(v) = memo[u] {
            return v;
        }
        let mut best_child = 0u64;
        for dst in succs[u].into_iter().flatten() {
            if back_edges.contains(&(u, dst)) || states[dst].is_none() {
                continue;
            }
            best_child = best_child.max(longest(dst, succs, back_edges, states, node_cost, memo));
        }
        let total = node_cost[u].saturating_add(best_child);
        memo[u] = Some(total);
        total
    }

    longest(entry_idx, succs, back_edges, states, &node_cost, &mut memo)
}
