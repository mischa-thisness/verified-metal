//! Static RV64IM machine-code verifier & 64-bit abstract-interval / provenance lifter.
//!
//! Directly inspects raw 32-bit RV64IM instruction words inside a `.pcbm` bundle's
//! `.text` section without trusting any source code or compiler:
//! 1. Instruction whitelist & W^X Control-Flow Integrity (CFI).
//! 2. Total bounded execution (exact CFG cycle detection, induction-variable ranking
//!    witnesses, and static WCET cycle proof).
//! 3. Path-sensitive 64-bit unsigned interval + known-bits + pointer-provenance
//!    abstract interpretation proving every Load/Store lands strictly inside
//!    authorized Arena / MMIO windows and never touches Stage-0 Monitor RAM.

#[cfg(any(feature = "std", test))]
extern crate std;

use core::fmt;

#[cfg(any(feature = "std", test))]
use std::collections::VecDeque;
#[cfg(any(feature = "std", test))]
use std::vec::Vec;

use vm_pcbm_format::{ISA_RV64GC, PcbmBundle};

#[cfg(any(feature = "std", test))]
use crate::decode::{Instruction, decode, reg};
use crate::kernel::{
    PCBM_ECALL_EXIT, STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE, UMODE_CODE_BASE,
};

/// Verification policy configuration for [`verify_bundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyConfig {
    /// Physical load address where `.text` will be mapped in U-mode (`R|X`).
    pub code_base: u64,
    /// Stage-0 Monitor RAM base address (strictly forbidden to U-mode workloads).
    pub monitor_base: u64,
    /// Stage-0 Monitor RAM size in bytes.
    pub monitor_size: u64,
    /// Authorized U-mode exit `ECALL` ABI constant in `a7` (`Some(93)` by default).
    /// Set to `None` to reject every `ECALL` instruction unconditionally.
    pub exit_ecall_id: Option<u64>,
    /// Allow returning to caller via `JALR x0, ra, 0` using the entry `ra` register.
    pub allow_entry_return: bool,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            code_base: UMODE_CODE_BASE,
            monitor_base: STAGE0_MONITOR_BASE,
            monitor_size: STAGE0_MONITOR_SIZE,
            exit_ecall_id: Some(PCBM_ECALL_EXIT),
            allow_entry_return: false,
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
        if self == other {
            self
        } else {
            Self::Unknown
        }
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
        if self.min == self.max {
            Some(self.min)
        } else {
            None
        }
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

/// Structured memory safety proof obligation emitted for every reachable Load/Store
/// (consumable directly by an external SMT refutation backend such as `metal-smt`).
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

/// Pluggable SMT refutation oracle interface for future `metal-smt` integration.
///
/// The abstract verifier first proves CFI, termination, and interval safety, then
/// passes all lifted [`MemoryObligation`]s and [`LoopObligation`]s to any attached
/// oracle for independent bitvector SMT refutation / `LRAT` proof emission.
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
    UnauthorizedEcall { pc: u64 },
    OutOfBoundsControlFlow { pc: u64, target: i128 },
    UnalignedControlFlow { pc: u64, target: i128 },
    UnprovedIndirectJump { pc: u64, rs1: u8, imm: i32 },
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
            Self::WrongIsa(id) => write!(f, "expected RV64GC ISA ({ISA_RV64GC}), got {id}"),
            Self::AddressOverflow { pc } => {
                write!(f, "64-bit effective address overflow at PC 0x{pc:08x}")
            }
            Self::CodeRegionOverlap => {
                write!(f, "code window overlaps Monitor, Arena, or MMIO window")
            }
            Self::IllegalInstruction { pc, word } => {
                write!(f, "illegal RV64IM word 0x{word:08x} at PC 0x{pc:08x}")
            }
            Self::PrivilegedInstruction { pc, word } => {
                write!(f, "forbidden privileged/CSR instruction 0x{word:08x} at PC 0x{pc:08x}")
            }
            Self::UnauthorizedEcall { pc } => {
                write!(f, "unauthorized ECALL escape at PC 0x{pc:08x}")
            }
            Self::OutOfBoundsControlFlow { pc, target } => {
                write!(f, "branch/jump at PC 0x{pc:08x} escapes code section (target 0x{target:x})")
            }
            Self::UnalignedControlFlow { pc, target } => {
                write!(f, "unaligned branch/jump target 0x{target:x} at PC 0x{pc:08x}")
            }
            Self::UnprovedIndirectJump { pc, rs1, imm } => {
                write!(f, "unproved indirect JALR x{rs1}+{imm} at PC 0x{pc:08x}")
            }
            Self::FallthroughPastCodeEnd { pc } => {
                write!(f, "reachable fallthrough past end of .text at PC 0x{pc:08x}")
            }
            Self::UnboundedLoop {
                back_edge_pc,
                target_pc,
            } => write!(
                f,
                "unbounded loop back-edge 0x{back_edge_pc:08x} -> 0x{target_pc:08x} lacks proved ranking witness"
            ),
            Self::WcetExceeded { proved, budget } => {
                write!(f, "proved WCET ({proved} cycles) exceeds header budget ({budget} cycles)")
            }
            Self::MonitorVaultViolation {
                pc,
                addr_min,
                addr_max,
            } => write!(
                f,
                "Stage-0 Monitor RAM vault violation at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::ArenaOutOfBounds {
                pc,
                addr_min,
                addr_max,
                arena_end,
            } => write!(
                f,
                "Arena out-of-bounds access at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}] exceeds 0x{arena_end:x}"
            ),
            Self::UnauthorizedMmio {
                pc,
                addr_min,
                addr_max,
            } => write!(
                f,
                "unauthorized MMIO access at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::WxViolation {
                pc,
                addr_min,
                addr_max,
            } => write!(
                f,
                "W^X violation (write to executable code) at PC 0x{pc:08x}: [0x{addr_min:x}, 0x{addr_max:x}]"
            ),
            Self::UnauthorizedMemoryAccess {
                pc,
                addr_min,
                addr_max,
            } => write!(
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

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AbsState {
    regs: [AbsVal; 32],
    ra_valid: bool,
}

#[cfg(any(feature = "std", test))]
impl AbsState {
    fn entry(allow_entry_return: bool) -> Self {
        let mut regs = [AbsVal::top(); 32];
        regs[0] = AbsVal::const_u64(0, Provenance::Scalar);
        Self {
            regs,
            ra_valid: allow_entry_return,
        }
    }

    fn reg(&self, r: u8) -> AbsVal {
        if r == 0 {
            AbsVal::const_u64(0, Provenance::Scalar)
        } else {
            self.regs[(r & 0x1F) as usize]
        }
    }

    fn set_reg(&mut self, r: u8, val: AbsVal) {
        let idx = (r & 0x1F) as usize;
        if idx != 0 {
            self.regs[idx] = val.normalize();
            if idx == reg::RA as usize {
                self.ra_valid = false;
            }
        }
    }

    fn join(&self, other: &Self) -> Self {
        let mut out = *self;
        for i in 1..32 {
            out.regs[i] = self.regs[i].join(other.regs[i]);
        }
        out.regs[0] = AbsVal::const_u64(0, Provenance::Scalar);
        out.ra_valid = self.ra_valid && other.ra_valid;
        out
    }

    fn widen(&self, new: &Self) -> Self {
        let mut out = *self;
        for i in 1..32 {
            out.regs[i] = AbsVal::widen(self.regs[i], new.regs[i]);
        }
        out.regs[0] = AbsVal::const_u64(0, Provenance::Scalar);
        out.ra_valid = self.ra_valid && new.ra_valid;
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

        // 1. Explicit Stage-0 Monitor Vault exclusion check.
        //    Use inclusive/exclusive overlap safely even if ea_last_max == u64::MAX.
        if self.monitor_base < self.monitor_end
            && ea_min < self.monitor_end
            && ea_last_max >= self.monitor_base
        {
            // If interval is completely unbounded [0, u64::MAX], prefer ArenaOutOfBounds if
            // it came from Arena, otherwise if specifically targeting Monitor RAM report vault violation!
            if ea_min >= self.monitor_base && ea_min < self.monitor_end {
                return Err(VerifyError::MonitorVaultViolation {
                    pc,
                    addr_min: ea_min,
                    addr_max: ea_last_max,
                });
            }
        }

        // 2. Strict containment in Authorized Arena [arena_base, arena_end).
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
        // Heuristic diagnostic for peripheral MMIO range (e.g., 0x1000_0000..0x2000_0000 on QEMU virt).
        if ea_min >= 0x0000_1000 && ea_last_max < 0x8000_0000 {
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

/// Verify a `.pcbm` v1 RV64IM bundle statically without executing a single instruction.
#[cfg(any(feature = "std", test))]
pub fn verify_bundle(
    bundle: &PcbmBundle<'_>,
    config: &VerifyConfig,
) -> Result<VerificationReport, VerifyError> {
    verify_bundle_internal(bundle, config, None)
}

/// Verify a `.pcbm` v1 RV64IM bundle and cross-check all lifted obligations through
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
    if hdr.isa_id != ISA_RV64GC {
        return Err(VerifyError::WrongIsa(hdr.isa_id));
    }

    let code_end = config
        .code_base
        .checked_add(hdr.text_size as u64)
        .ok_or(VerifyError::AddressOverflow {
            pc: config.code_base,
        })?;
    let arena_end = hdr.arena_end().ok_or(VerifyError::AddressOverflow {
        pc: config.code_base,
    })?;
    let mmio_end = hdr.mmio_end().ok_or(VerifyError::AddressOverflow {
        pc: config.code_base,
    })?;
    let monitor_end = config
        .monitor_base
        .checked_add(config.monitor_size)
        .ok_or(VerifyError::AddressOverflow {
            pc: config.monitor_base,
        })?;

    if RegionLayout::overlaps(config.code_base, code_end, hdr.arena_base, arena_end)
        || RegionLayout::overlaps(config.code_base, code_end, hdr.mmio_base, mmio_end)
        || RegionLayout::overlaps(
            config.code_base,
            code_end,
            config.monitor_base,
            monitor_end,
        )
        || RegionLayout::overlaps(
            hdr.arena_base,
            arena_end,
            config.monitor_base,
            monitor_end,
        )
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
    let mut words = Vec::with_capacity(n);

    // Pass 1: Decode ALL machine words + Instruction Whitelist + Direct-Target CFI.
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
            Instruction::Csrrw { .. }
            | Instruction::Csrrs { .. }
            | Instruction::Csrrc { .. }
            | Instruction::Csrrwi { .. }
            | Instruction::Mret
            | Instruction::Wfi
            | Instruction::Ebreak => {
                return Err(VerifyError::PrivilegedInstruction { pc, word });
            }
            Instruction::Jalr { rd, rs1, imm } => {
                if !(rd == 0 && rs1 == reg::RA && imm == 0) {
                    return Err(VerifyError::UnprovedIndirectJump { pc, rs1, imm });
                }
            }
            Instruction::Jal { imm, .. }
            | Instruction::Beq { imm, .. }
            | Instruction::Bne { imm, .. }
            | Instruction::Blt { imm, .. }
            | Instruction::Bge { imm, .. }
            | Instruction::Bltu { imm, .. }
            | Instruction::Bgeu { imm, .. } => {
                let target = (pc as i128) + (imm as i128);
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
        words.push(word);
    }

    let entry_idx = (hdr.entry_offset / 4) as usize;

    // Pass 2: Build exact CFG, find reachable nodes and ALL DFS back-edges.
    let mut succs: Vec<[Option<usize>; 2]> = std::vec![[None, None]; n];
    for i in 0..n {
        let pc = config.code_base + (i as u64) * 4;
        match insns[i] {
            Instruction::Jal { imm, .. } => {
                let tgt = (((pc as i128) + (imm as i128) - (config.code_base as i128)) / 4) as usize;
                succs[i][0] = Some(tgt);
            }
            Instruction::Jalr { .. } | Instruction::Ecall => {}
            Instruction::Beq { imm, .. }
            | Instruction::Bne { imm, .. }
            | Instruction::Blt { imm, .. }
            | Instruction::Bge { imm, .. }
            | Instruction::Bltu { imm, .. }
            | Instruction::Bgeu { imm, .. } => {
                let tgt = (((pc as i128) + (imm as i128) - (config.code_base as i128)) / 4) as usize;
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

    // 0 = unvisited, 1 = on DFS stack, 2 = done
    let mut color = std::vec![0u8; n];
    let mut back_edges: Vec<(usize, usize)> = Vec::new();
    dfs_cfg(entry_idx, &succs, &mut color, &mut back_edges);

    // Check reachable fallthrough past end of `.text`.
    for i in 0..n {
        if color[i] == 0 {
            continue;
        }
        let needs_fallthrough = !matches!(
            insns[i],
            Instruction::Jal { .. } | Instruction::Jalr { .. } | Instruction::Ecall
        );
        if needs_fallthrough && i + 1 >= n {
            return Err(VerifyError::FallthroughPastCodeEnd {
                pc: config.code_base + (i as u64) * 4,
            });
        }
    }

    // Immediate structural validation of back-edges: reject unconditional loops and
    // irreducible multi-entry loops before abstract interpretation.
    for &(tail, header) in &back_edges {
        let tail_pc = config.code_base + (tail as u64) * 4;
        let hdr_pc = config.code_base + (header as u64) * 4;
        if header > tail {
            return Err(VerifyError::UnboundedLoop {
                back_edge_pc: tail_pc,
                target_pc: hdr_pc,
            });
        }
        match insns[tail] {
            Instruction::Jal { .. } => {
                return Err(VerifyError::UnboundedLoop {
                    back_edge_pc: tail_pc,
                    target_pc: hdr_pc,
                });
            }
            Instruction::Beq { rs1, rs2, .. }
            | Instruction::Bge { rs1, rs2, .. }
            | Instruction::Bgeu { rs1, rs2, .. }
                if rs1 == rs2 =>
            {
                return Err(VerifyError::UnboundedLoop {
                    back_edge_pc: tail_pc,
                    target_pc: hdr_pc,
                });
            }
            _ => {}
        }
        // Reject jumps from outside [header..=tail] into the interior (header+1..=tail).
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

    // Pass 3A: Pre-loop abstract propagation along the forward DAG (ignoring back-edges)
    // to obtain exact sound preheader entry states for every loop header.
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
        let lp = prove_bounded_loop(&insns, &succs, header, tail, &preheader, config.code_base)?;
        proved_loops.push(lp);
    }

    // Pass 3C: Full path-sensitive abstract interpretation over the COMPLETE CFG
    // (including all proved back-edges) with widening-and-branch-narrowing.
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

    // Pass 4: Verify EVERY reachable Load/Store, ECALL, and JALR against converged invariants.
    let mut mem_obligations = Vec::new();
    let mut reachable_count = 0usize;

    for i in 0..n {
        let Some(st) = states[i] else {
            continue;
        };
        reachable_count += 1;
        let pc = config.code_base + (i as u64) * 4;

        match insns[i] {
            Instruction::Lb { rs1, imm, .. } | Instruction::Lbu { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 1, MemAccessKind::Load, &layout)?);
            }
            Instruction::Lh { rs1, imm, .. } | Instruction::Lhu { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 2, MemAccessKind::Load, &layout)?);
            }
            Instruction::Lw { rs1, imm, .. } | Instruction::Lwu { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 4, MemAccessKind::Load, &layout)?);
            }
            Instruction::Ld { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 8, MemAccessKind::Load, &layout)?);
            }
            Instruction::Sb { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 1, MemAccessKind::Store, &layout)?);
            }
            Instruction::Sh { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 2, MemAccessKind::Store, &layout)?);
            }
            Instruction::Sw { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 4, MemAccessKind::Store, &layout)?);
            }
            Instruction::Sd { rs1, imm, .. } => {
                mem_obligations.push(verify_mem_op(pc, &st, rs1, imm, 8, MemAccessKind::Store, &layout)?);
            }
            Instruction::Ecall => {
                let Some(allowed_id) = config.exit_ecall_id else {
                    return Err(VerifyError::UnauthorizedEcall { pc });
                };
                if st.reg(reg::A7).is_const() != Some(allowed_id) {
                    return Err(VerifyError::UnauthorizedEcall { pc });
                }
            }
            Instruction::Jalr { rs1, imm, .. } => {
                if !st.ra_valid {
                    return Err(VerifyError::UnprovedIndirectJump { pc, rs1, imm });
                }
            }
            _ => {}
        }
    }

    // Exact static WCET calculation over the forward DAG weighted by proved loop counts.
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
        Instruction::Lui { rd, .. }
        | Instruction::Auipc { rd, .. }
        | Instruction::Jal { rd, .. }
        | Instruction::Jalr { rd, .. }
        | Instruction::Lb { rd, .. }
        | Instruction::Lh { rd, .. }
        | Instruction::Lw { rd, .. }
        | Instruction::Ld { rd, .. }
        | Instruction::Lbu { rd, .. }
        | Instruction::Lhu { rd, .. }
        | Instruction::Lwu { rd, .. }
        | Instruction::Addi { rd, .. }
        | Instruction::Slti { rd, .. }
        | Instruction::Sltiu { rd, .. }
        | Instruction::Xori { rd, .. }
        | Instruction::Ori { rd, .. }
        | Instruction::Andi { rd, .. }
        | Instruction::Slli { rd, .. }
        | Instruction::Srli { rd, .. }
        | Instruction::Srai { rd, .. }
        | Instruction::Add { rd, .. }
        | Instruction::Sub { rd, .. }
        | Instruction::Sll { rd, .. }
        | Instruction::Slt { rd, .. }
        | Instruction::Sltu { rd, .. }
        | Instruction::Xor { rd, .. }
        | Instruction::Srl { rd, .. }
        | Instruction::Sra { rd, .. }
        | Instruction::Or { rd, .. }
        | Instruction::And { rd, .. }
        | Instruction::Mul { rd, .. }
        | Instruction::Mulhu { rd, .. }
        | Instruction::Addiw { rd, .. }
        | Instruction::Addw { rd, .. }
        | Instruction::Csrrw { rd, .. }
        | Instruction::Csrrs { rd, .. }
        | Instruction::Csrrc { rd, .. }
        | Instruction::Csrrwi { rd, .. } => {
            if rd == 0 {
                None
            } else {
                Some(rd)
            }
        }
        _ => None,
    }
}

/// Prove that the loop body `[header..=tail]` terminates via a strictly monotone
/// induction variable with no 64-bit wraparound.
#[cfg(any(feature = "std", test))]
fn prove_bounded_loop(
    insns: &[Instruction],
    succs: &[[Option<usize>; 2]],
    header: usize,
    tail: usize,
    preheader: &AbsState,
    code_base: u64,
) -> Result<ProvedLoop, VerifyError> {
    let err = VerifyError::UnboundedLoop {
        back_edge_pc: code_base + (tail as u64) * 4,
        target_pc: code_base + (header as u64) * 4,
    };

    // Determine candidate (induction_reg, bound_reg, is_strict_lt, is_bne, decrementing).
    enum Pattern {
        IncLt { idx: u8, bound: u8 },
        IncNe { idx: u8, bound: u8 },
        DecNeZero { idx: u8 },
        DecGtZero { idx: u8 },
    }

    let pattern = match insns[tail] {
        Instruction::Bltu { rs1, rs2, .. } if rs1 != 0 && rs2 != 0 => Pattern::IncLt {
            idx: rs1,
            bound: rs2,
        },
        Instruction::Bltu { rs1, rs2, .. } if rs1 == 0 && rs2 != 0 => Pattern::DecGtZero { idx: rs2 },
        Instruction::Bne { rs1, rs2, .. } if rs1 != 0 && rs2 != 0 => Pattern::IncNe {
            idx: rs1,
            bound: rs2,
        },
        Instruction::Bne { rs1, rs2, .. } if rs1 != 0 && rs2 == 0 => Pattern::DecNeZero { idx: rs1 },
        Instruction::Bne { rs1, rs2, .. } if rs1 == 0 && rs2 != 0 => Pattern::DecNeZero { idx: rs2 },
        _ => return Err(err),
    };

    let (idx_reg, bound_reg_opt) = match pattern {
        Pattern::IncLt { idx, bound } | Pattern::IncNe { idx, bound } => (idx, Some(bound)),
        Pattern::DecNeZero { idx } | Pattern::DecGtZero { idx } => (idx, None),
    };

    // Find ALL writes to idx_reg (and verify bound_reg is loop-invariant) within [header..=tail].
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
                    Instruction::Addi { rs1, imm, .. } if rs1 == idx_reg && imm != 0 => {
                        update_idx = Some((pos, imm));
                    }
                    _ => return Err(err),
                }
            }
        }
    }

    let (upd_pos, step) = update_idx.ok_or(err)?;

    // Prove upd_pos is executed unconditionally on EVERY path from header to tail inside [header..=tail]:
    // perform DFS from header skipping upd_pos; if tail is reachable without visiting upd_pos, reject!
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
        Pattern::IncLt { bound, .. } => {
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
        Pattern::IncNe { bound, .. } => {
            if step != 1 {
                return Err(err);
            }
            let bnd = preheader.reg(bound);
            if bnd.max == u64::MAX || init.max > bnd.min {
                return Err(err);
            }
            bnd.max.saturating_sub(init.min).max(1)
        }
        Pattern::DecNeZero { .. } => {
            if step != -1 || init.min == 0 || init.max == u64::MAX {
                return Err(err);
            }
            init.max
        }
        Pattern::DecGtZero { .. } => {
            if step >= 0 || init.max == u64::MAX {
                return Err(err);
            }
            let dec = (-step) as u64;
            if init.min < dec {
                return Err(err);
            }
            init.max.div_ceil(dec).max(1)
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

        let st = match states[u] {
            Some(s) => s,
            None => continue,
        };
        let pc = config.code_base + (u as u64) * 4;
        let inst = insns[u];

        // Evaluate transfer function -> up to 2 outgoing (target_idx, refined_state) pairs.
        let mut outs: [Option<(usize, AbsState)>; 2] = [None, None];
        match inst {
            Instruction::Beq { rs1, rs2, .. }
            | Instruction::Bne { rs1, rs2, .. }
            | Instruction::Blt { rs1, rs2, .. }
            | Instruction::Bge { rs1, rs2, .. }
            | Instruction::Bltu { rs1, rs2, .. }
            | Instruction::Bgeu { rs1, rs2, .. } => {
                let (taken_st, fall_st) = refine_branch(&st, inst, rs1, rs2);
                if let (Some(tgt), Some(ts)) = (succs[u][0], taken_st) {
                    outs[0] = Some((tgt, ts));
                }
                if let (Some(fall), Some(fs)) = (succs[u][1], fall_st) {
                    outs[1] = Some((fall, fs));
                }
            }
            Instruction::Jalr { .. } | Instruction::Ecall => {}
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
fn add_const_abs(v: AbsVal, imm: i32, layout: &RegionLayout) -> AbsVal {
    if let Some(c) = v.is_const() {
        let res = c.wrapping_add((imm as i64) as u64);
        let prov = if v.prov == Provenance::Scalar {
            layout.tag_const_prov(res)
        } else {
            v.prov
        };
        return AbsVal::const_u64(res, prov);
    }
    if imm >= 0 {
        let k = imm as u64;
        match v.max.checked_add(k) {
            Some(hi) => AbsVal::range(v.min + k, hi, v.prov),
            None => AbsVal::top(),
        }
    } else {
        let d = (-(imm as i64)) as u64;
        if v.min >= d {
            AbsVal::range(v.min - d, v.max - d, v.prov)
        } else {
            AbsVal::top()
        }
    }
}

#[cfg(any(feature = "std", test))]
fn step_abstract(st: &AbsState, pc: u64, inst: Instruction, layout: &RegionLayout) -> AbsState {
    let mut next = *st;
    match inst {
        Instruction::Lui { rd, imm } => {
            let v = (imm as i64) as u64;
            next.set_reg(rd, AbsVal::const_u64(v, layout.tag_const_prov(v)));
        }
        Instruction::Auipc { rd, imm } => {
            let v = pc.wrapping_add((imm as i64) as u64);
            next.set_reg(rd, AbsVal::const_u64(v, layout.tag_const_prov(v)));
        }
        Instruction::Jal { rd, .. } => {
            let ret_pc = pc.wrapping_add(4);
            next.set_reg(rd, AbsVal::const_u64(ret_pc, Provenance::Code));
            if rd == reg::RA {
                next.ra_valid = true;
            }
        }
        Instruction::Addi { rd, rs1, imm } => {
            let res = add_const_abs(st.reg(rs1), imm, layout);
            next.set_reg(rd, res);
        }
        Instruction::Andi { rd, rs1, imm } => {
            let v = st.reg(rs1);
            let mask = (imm as i64) as u64;
            let res = if let Some(c) = v.is_const() {
                let r = c & mask;
                AbsVal::const_u64(r, layout.tag_const_prov(r))
            } else {
                let kz = v.known_zero | !mask;
                let ko = v.known_one & mask;
                let hi = v.max.min(mask).min(!kz);
                let lo = ko.min(hi);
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
        Instruction::Ori { rd, rs1, imm } => {
            let v = st.reg(rs1);
            let mask = (imm as i64) as u64;
            let res = if let Some(c) = v.is_const() {
                let r = c | mask;
                AbsVal::const_u64(r, layout.tag_const_prov(r))
            } else {
                let ko = v.known_one | mask;
                let kz = v.known_zero & !mask;
                let lo = v.min.max(mask).max(ko);
                let hi = v.max.saturating_add(mask).min(!kz).max(lo);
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
        Instruction::Xori { rd, rs1, imm } => {
            let v = st.reg(rs1);
            let mask = (imm as i64) as u64;
            let res = if let Some(c) = v.is_const() {
                AbsVal::const_u64(c ^ mask, Provenance::Scalar)
            } else {
                let kz = (v.known_zero & !mask) | (v.known_one & mask);
                let ko = (v.known_zero & mask) | (v.known_one & !mask);
                AbsVal {
                    min: ko,
                    max: (!kz).min(v.max.saturating_add(mask)).max(ko),
                    known_zero: kz,
                    known_one: ko,
                    prov: Provenance::Scalar,
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::Slli { rd, rs1, shamt } => {
            let v = st.reg(rs1);
            let s = (shamt & 63) as u32;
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
        Instruction::Srli { rd, rs1, shamt } => {
            let v = st.reg(rs1);
            let s = (shamt & 63) as u32;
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
        Instruction::Srai { rd, rs1, shamt } => {
            let v = st.reg(rs1);
            let s = (shamt & 63) as u32;
            let res = if let Some(c) = v.is_const() {
                AbsVal::const_u64(((c as i64) >> s) as u64, Provenance::Scalar)
            } else if (v.max >> 63) == 0 {
                AbsVal::range(v.min >> s, v.max >> s, Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::Add { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                let r = ca.wrapping_add(cb);
                let prov = a.prov.combine_add(b.prov);
                let final_prov = if prov == Provenance::Scalar {
                    layout.tag_const_prov(r)
                } else {
                    prov
                };
                AbsVal::const_u64(r, final_prov)
            } else {
                match a.max.checked_add(b.max) {
                    Some(hi) => AbsVal::range(a.min + b.min, hi, a.prov.combine_add(b.prov)),
                    None => AbsVal::top(),
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::Sub { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca.wrapping_sub(cb), Provenance::Scalar)
            } else if a.min >= b.max {
                let prov = if b.prov == Provenance::Scalar {
                    a.prov
                } else {
                    Provenance::Scalar
                };
                AbsVal::range(a.min - b.max, a.max - b.min, prov)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::And { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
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
        Instruction::Or { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca | cb, Provenance::Scalar)
            } else {
                let ko = a.known_one | b.known_one;
                let kz = a.known_zero & b.known_zero;
                let lo = a.min.max(b.min).max(ko);
                let hi = a.max.saturating_add(b.max).min(!kz).max(lo);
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
        Instruction::Xor { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca ^ cb, Provenance::Scalar)
            } else {
                let kz = (a.known_zero & b.known_zero) | (a.known_one & b.known_one);
                let ko = (a.known_zero & b.known_one) | (a.known_one & b.known_zero);
                AbsVal {
                    min: ko,
                    max: (!kz).min(a.max.saturating_add(b.max)).max(ko),
                    known_zero: kz,
                    known_one: ko,
                    prov: Provenance::Scalar,
                }
            };
            next.set_reg(rd, res);
        }
        Instruction::Sll { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                let r = ca << (cb & 63);
                AbsVal::const_u64(r, layout.tag_const_prov(r))
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::Srl { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(ca >> (cb & 63), Provenance::Scalar)
            } else {
                AbsVal::range(0, a.max, Provenance::Scalar)
            };
            next.set_reg(rd, res);
        }
        Instruction::Sra { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                AbsVal::const_u64(((ca as i64) >> (cb & 63)) as u64, Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::Sltiu { rd, rs1, imm } => {
            let a = st.reg(rs1);
            let k = (imm as i64) as u64;
            let res = if a.max < k {
                AbsVal::const_u64(1, Provenance::Scalar)
            } else if a.min >= k {
                AbsVal::const_u64(0, Provenance::Scalar)
            } else {
                AbsVal::range(0, 1, Provenance::Scalar)
            };
            next.set_reg(rd, res);
        }
        Instruction::Sltu { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if a.max < b.min {
                AbsVal::const_u64(1, Provenance::Scalar)
            } else if a.min >= b.max {
                AbsVal::const_u64(0, Provenance::Scalar)
            } else {
                AbsVal::range(0, 1, Provenance::Scalar)
            };
            next.set_reg(rd, res);
        }
        Instruction::Slti { rd, .. } | Instruction::Slt { rd, .. } => {
            next.set_reg(rd, AbsVal::range(0, 1, Provenance::Scalar));
        }
        Instruction::Mul { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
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
        Instruction::Mulhu { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let lo = (((a.min as u128) * (b.min as u128)) >> 64) as u64;
            let hi = (((a.max as u128) * (b.max as u128)) >> 64) as u64;
            next.set_reg(rd, AbsVal::range(lo, hi, Provenance::Scalar));
        }
        Instruction::Addiw { rd, rs1, imm } => {
            let a = st.reg(rs1);
            let res = if let Some(ca) = a.is_const() {
                let r = ((ca.wrapping_add((imm as i64) as u64) as i32) as i64) as u64;
                AbsVal::const_u64(r, Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::Addw { rd, rs1, rs2 } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            let res = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
                let r = ((ca.wrapping_add(cb) as i32) as i64) as u64;
                AbsVal::const_u64(r, Provenance::Scalar)
            } else {
                AbsVal::top()
            };
            next.set_reg(rd, res);
        }
        Instruction::Lbu { rd, .. } => next.set_reg(rd, AbsVal::range(0, 0xFF, Provenance::Scalar)),
        Instruction::Lhu { rd, .. } => {
            next.set_reg(rd, AbsVal::range(0, 0xFFFF, Provenance::Scalar));
        }
        Instruction::Lwu { rd, .. } => {
            next.set_reg(rd, AbsVal::range(0, 0xFFFF_FFFF, Provenance::Scalar));
        }
        Instruction::Lb { rd, .. }
        | Instruction::Lh { rd, .. }
        | Instruction::Lw { rd, .. }
        | Instruction::Ld { rd, .. } => next.set_reg(rd, AbsVal::top()),
        Instruction::Sb { .. }
        | Instruction::Sh { .. }
        | Instruction::Sw { .. }
        | Instruction::Sd { .. }
        | Instruction::Fence
        | Instruction::FenceI => {}
        _ => {}
    }
    next
}

#[cfg(any(feature = "std", test))]
fn refine_lt_u(st: &AbsState, r1: u8, r2: u8) -> (Option<AbsState>, Option<AbsState>) {
    let a = st.reg(r1);
    let b = st.reg(r2);

    // Taken: a < b
    let taken = if a.min >= b.max {
        None
    } else {
        let mut t = *st;
        let new_a_max = a.max.min(b.max.saturating_sub(1));
        let new_b_min = b.min.max(a.min.saturating_add(1));
        if r1 != 0 {
            let mut na = a;
            na.max = new_a_max;
            t.regs[r1 as usize] = na.normalize();
        }
        if r2 != 0 {
            let mut nb = b;
            nb.min = new_b_min;
            t.regs[r2 as usize] = nb.normalize();
        }
        Some(t)
    };

    // Fallthrough: a >= b
    let fall = if a.max < b.min {
        None
    } else {
        let mut f = *st;
        let new_a_min = a.min.max(b.min);
        let new_b_max = b.max.min(a.max);
        if r1 != 0 {
            let mut na = a;
            na.min = new_a_min;
            f.regs[r1 as usize] = na.normalize();
        }
        if r2 != 0 {
            let mut nb = b;
            nb.max = new_b_max;
            f.regs[r2 as usize] = nb.normalize();
        }
        Some(f)
    };

    (taken, fall)
}

#[cfg(any(feature = "std", test))]
fn refine_eq(st: &AbsState, r1: u8, r2: u8) -> (Option<AbsState>, Option<AbsState>) {
    let a = st.reg(r1);
    let b = st.reg(r2);

    let lo = a.min.max(b.min);
    let hi = a.max.min(b.max);
    let taken = if lo > hi {
        None
    } else {
        let mut t = *st;
        let kz = a.known_zero | b.known_zero;
        let ko = a.known_one | b.known_one;
        if (kz & ko) != 0 {
            None
        } else {
            let merged = AbsVal {
                min: lo,
                max: hi,
                known_zero: kz,
                known_one: ko,
                prov: if a.prov == b.prov { a.prov } else { a.prov.join(b.prov) },
            }
            .normalize();
            if r1 != 0 {
                t.regs[r1 as usize] = merged;
            }
            if r2 != 0 {
                t.regs[r2 as usize] = merged;
            }
            Some(t)
        }
    };

    let fall = if let (Some(ca), Some(cb)) = (a.is_const(), b.is_const()) {
        if ca == cb { None } else { Some(*st) }
    } else {
        let mut f = *st;
        if let Some(cb) = b.is_const() {
            if r1 != 0 && a.min == cb && a.min < a.max {
                let mut na = a;
                na.min += 1;
                f.regs[r1 as usize] = na.normalize();
            } else if r1 != 0 && a.max == cb && a.min < a.max {
                let mut na = a;
                na.max -= 1;
                f.regs[r1 as usize] = na.normalize();
            }
        }
        Some(f)
    };

    (taken, fall)
}

#[cfg(any(feature = "std", test))]
fn refine_branch(
    st: &AbsState,
    inst: Instruction,
    rs1: u8,
    rs2: u8,
) -> (Option<AbsState>, Option<AbsState>) {
    match inst {
        Instruction::Bltu { .. } => refine_lt_u(st, rs1, rs2),
        Instruction::Bgeu { .. } => {
            let (lt, ge) = refine_lt_u(st, rs1, rs2);
            (ge, lt)
        }
        Instruction::Beq { .. } => refine_eq(st, rs1, rs2),
        Instruction::Bne { .. } => {
            let (eq, ne) = refine_eq(st, rs1, rs2);
            (ne, eq)
        }
        Instruction::Blt { .. } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            if (a.max >> 63) == 0 && (b.max >> 63) == 0 {
                refine_lt_u(st, rs1, rs2)
            } else {
                (Some(*st), Some(*st))
            }
        }
        Instruction::Bge { .. } => {
            let a = st.reg(rs1);
            let b = st.reg(rs2);
            if (a.max >> 63) == 0 && (b.max >> 63) == 0 {
                let (lt, ge) = refine_lt_u(st, rs1, rs2);
                (ge, lt)
            } else {
                (Some(*st), Some(*st))
            }
        }
        _ => (Some(*st), Some(*st)),
    }
}

#[cfg(any(feature = "std", test))]
fn verify_mem_op(
    pc: u64,
    st: &AbsState,
    rs1: u8,
    imm: i32,
    width: u8,
    kind: MemAccessKind,
    layout: &RegionLayout,
) -> Result<MemoryObligation, VerifyError> {
    let base = st.reg(rs1);
    let ea = add_const_abs(base, imm, layout);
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

/// Compute exact worst-case execution cycles over the forward DAG weighted by proved loop counts.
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
