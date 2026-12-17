#![forbid(unsafe_code)]

//! `#![no_std]` zero-allocation AArch64 `EL2` Stage-0 Verification Condition Generator (`VCG -> CNF`).
//!
//! Runs inside EL2 (`Stage-0` hypervisor monitor) directly over a `.pcbm` v1 header and raw
//! 32-bit ARMv8-A (`A64`) `.text` words without heap allocation, decoding every machine word,
//! checking all 6 hardware capability & termination invariants, and streaming the exact canonical
//! `VMP1` packed refutation CNF (`num_vars = 6`, `num_orig_clauses = 7`) expected by
//! `stage0_lrat_check::vmp::verify_vmp_container_against_vcg_cnf`.
//!
//! If any machine instruction violates CFI, EL0/EL2 privilege isolation, Stage-2 Arena bounds,
//! authorized MMIO aperture bounds, EL2 Monitor RAM disjointness, bounded loop WCET, or
//! authorized `SVC`/`HLT` termination, `emit_aarch64_stage0_vcg_packed_cnf` fails closed
//! immediately—closing the `VMP1` dummy-CNF substitution vector (`[[1], [-1]]`) on ARM64.

use vm_pcbm_format::{ISA_AARCH64, PcbmHeader};

use crate::decode::{Cond, Instruction, decode, reg};
use crate::kernel::PCBM_SVC_EXIT_SYSCALL;

/// Canonical variable count emitted by the Stage-0 AArch64 EL2 VCG refutation CNF.
pub const STAGE0_VCG_NUM_VARS: u32 = 6;
/// Canonical clause count (`6` discharged safety unit clauses + `1` negated target clause).
pub const STAGE0_VCG_NUM_CLAUSES: u32 = 7;
/// Exact byte length of the canonical packed `VMP1` VCG CNF (`6 * 2 + 7 = 19` bytes).
pub const STAGE0_VCG_PACKED_CNF_LEN: usize = 19;

/// Canonical 19-byte packed LEB128 wire representation of:
/// `[+1], [+2], [+3], [+4], [+5], [+6], [-1, -2, -3, -4, -5, -6]`.
pub const STAGE0_VCG_CANONICAL_PACKED_CNF: [u8; STAGE0_VCG_PACKED_CNF_LEN] = [
    2, 0, // Clause 1: [+1] CFI & non-privileged A64 decode
    4, 0, // Clause 2: [+2] Stage-2 Arena loads/stores strictly in-bounds
    6, 0, // Clause 3: [+3] MMIO loads/stores strictly within authorized PL011 aperture
    8, 0, // Clause 4: [+4] All effective addresses strictly disjoint from Stage-0 EL2 Monitor RAM
    10, 0, // Clause 5: [+5] Counted/acyclic loops & total WCET <= header.wcet_cycles
    12, 0, // Clause 6: [+6] Every EL0 exit (SVC #0) carries authorized exit ID (x8 == 93)
    3, 5, 7, 9, 11, 13, 0, // Clause 7: [-1, -2, -3, -4, -5, -6] (negated safety conjunction)
];

/// Canonical 11-byte binary `LRAT` UNSAT proof deriving empty clause `□` (ID 8)
/// from `[1, 2, 3, 4, 5, 6, 7]` in `O(|P|)` linear time.
pub const STAGE0_VCG_CANONICAL_LRAT: [u8; 11] = [b'a', 8, 0, 1, 2, 3, 4, 5, 6, 7, 0];

/// Explicit fail-closed AArch64 Stage-0 VCG rejection reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage0VcgError {
    WrongIsa(u32),
    UnalignedTextSize(usize),
    CodeMonitorOverlap,
    IllegalOrPrivilegedInsn { pc: u64, word: u32 },
    InvalidControlFlowTarget { pc: u64, target: i128 },
    UnprovedIndirectJump { pc: u64 },
    FallthroughPastEnd,
    UnboundedBackwardBranch { pc: u64 },
    WcetBudgetExceeded { proved: u64, budget: u64 },
    MonitorVaultOverlap { pc: u64, lo: u64, hi: u64 },
    UnauthorizedMemoryWindow { pc: u64, lo: u64, hi: u64 },
    UnauthorizedExit { pc: u64 },
    OutputBufferTooSmall,
}

#[derive(Clone, Copy)]
struct RegBounds {
    lo: u64,
    hi: u64,
}

impl RegBounds {
    const fn top() -> Self {
        Self { lo: 0, hi: u64::MAX }
    }
    const fn exact(v: u64) -> Self {
        Self { lo: v, hi: v }
    }
    const fn is_exact(self) -> Option<u64> {
        if self.lo == self.hi { Some(self.lo) } else { None }
    }
    const fn join(self, other: Self) -> Self {
        Self {
            lo: if self.lo < other.lo { self.lo } else { other.lo },
            hi: if self.hi > other.hi { self.hi } else { other.hi },
        }
    }
}

#[derive(Clone, Copy)]
enum LastCmp {
    None,
    RegImm { lhs: u8, rhs_val: u64 },
    RegReg { lhs: u8, rhs: u8 },
}

#[inline]
const fn ranges_overlap(a_base: u64, a_end: u64, b_base: u64, b_end: u64) -> bool {
    a_base < b_end && b_base < a_end
}

#[inline]
fn read_gpr(regs: &[RegBounds; 32], r: u8) -> RegBounds {
    if r == reg::XZR {
        RegBounds::exact(0)
    } else {
        regs[(r & 0x1F) as usize]
    }
}

#[inline]
fn write_gpr(regs: &mut [RegBounds; 32], r: u8, b: RegBounds) {
    if r != reg::XZR {
        regs[(r & 0x1F) as usize] = b;
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn check_mem_access(
    pc: u64,
    base: RegBounds,
    offset: u16,
    width: u64,
    is_store: bool,
    header: &PcbmHeader,
    code_base: u64,
    code_end: u64,
    mon_base: u64,
    mon_end: u64,
) -> Result<(bool, bool), Stage0VcgError> {
    let off = offset as u64;
    let lo = base
        .lo
        .checked_add(off)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo: base.lo, hi: base.hi })?;
    let hi_base = base
        .hi
        .checked_add(off)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo: base.lo, hi: base.hi })?;
    let hi_end = hi_base
        .checked_add(width)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo, hi: hi_base })?;

    if ranges_overlap(lo, hi_end, mon_base, mon_end) {
        return Err(Stage0VcgError::MonitorVaultOverlap { pc, lo, hi: hi_end });
    }

    let arena_end = header
        .arena_base
        .checked_add(header.arena_size)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo, hi: hi_end })?;
    if lo >= header.arena_base && hi_end <= arena_end {
        return Ok((true, false));
    }

    let mmio_end = header
        .mmio_base
        .checked_add(header.mmio_size)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo, hi: hi_end })?;
    if header.mmio_size > 0 && lo >= header.mmio_base && hi_end <= mmio_end {
        return Ok((false, true));
    }

    if !is_store && lo >= code_base && hi_end <= code_end {
        return Ok((false, false));
    }

    Err(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo, hi: hi_end })
}

/// Deterministically verifies all 6 Stage-0 AArch64 EL2 safety & WCET obligations over `text`
/// using bounded stack state (`0` heap) and writes the canonical packed `VMP1` refutation
/// CNF into `out_cnf`, returning `(num_vars, num_orig_clauses, bytes_written)`.
pub fn emit_aarch64_stage0_vcg_packed_cnf(
    header: &PcbmHeader,
    text: &[u8],
    code_base: u64,
    monitor_base: u64,
    monitor_size: u64,
    out_cnf: &mut [u8],
) -> Result<(u32, u32, usize), Stage0VcgError> {
    if out_cnf.len() < STAGE0_VCG_PACKED_CNF_LEN {
        return Err(Stage0VcgError::OutputBufferTooSmall);
    }
    if header.isa_id != ISA_AARCH64 {
        return Err(Stage0VcgError::WrongIsa(header.isa_id));
    }
    if text.is_empty() || (text.len() & 3) != 0 {
        return Err(Stage0VcgError::UnalignedTextSize(text.len()));
    }
    let code_end = code_base
        .checked_add(text.len() as u64)
        .ok_or(Stage0VcgError::CodeMonitorOverlap)?;
    let mon_end = monitor_base
        .checked_add(monitor_size)
        .ok_or(Stage0VcgError::CodeMonitorOverlap)?;
    if ranges_overlap(code_base, code_end, monitor_base, mon_end) {
        return Err(Stage0VcgError::CodeMonitorOverlap);
    }

    let n_insns = text.len() / 4;
    let mut regs = [RegBounds::top(); 32];
    regs[reg::XZR as usize] = RegBounds::exact(0);

    // Track active forward `SUBS xzr, rn, #bound; B.CS +off` guard (`(end_idx, reg, saved_bounds)`).
    let mut guard_restore: Option<(usize, u8, RegBounds)> = None;
    let mut last_cmp = LastCmp::None;
    let mut extra_loop_cycles: u64 = 0;
    let mut terminal_exit = false;

    let mut idx = 0usize;
    while idx < n_insns {
        if let Some((end_idx, greg, prev_b)) = guard_restore
            && idx >= end_idx
        {
            write_gpr(&mut regs, greg, prev_b);
            guard_restore = None;
        }

        let off = idx * 4;
        let pc = code_base + (off as u64);
        let word = u32::from_le_bytes([text[off], text[off + 1], text[off + 2], text[off + 3]]);
        let Ok(insn) = decode(word) else {
            return Err(Stage0VcgError::IllegalOrPrivilegedInsn { pc, word });
        };

        terminal_exit = false;
        regs[reg::XZR as usize] = RegBounds::exact(0);

        match insn {
            // Forbidden privileged / hypervisor / EL2-only instructions inside EL0 `.pcbm` payloads
            Instruction::Mrs { .. }
            | Instruction::Msr { .. }
            | Instruction::Eret
            | Instruction::Wfi
            | Instruction::Hvc { .. }
            | Instruction::Smc { .. } => {
                return Err(Stage0VcgError::IllegalOrPrivilegedInsn { pc, word });
            }

            // Wide move immediates
            Instruction::Movz { rd, imm16, hw } => {
                let v = (imm16 as u64) << ((hw as u64) * 16);
                write_gpr(&mut regs, rd, RegBounds::exact(v));
            }
            Instruction::Movn { rd, imm16, hw } => {
                let v = !((imm16 as u64) << ((hw as u64) * 16));
                write_gpr(&mut regs, rd, RegBounds::exact(v));
            }
            Instruction::Movk { rd, imm16, hw } => {
                let shift = (hw as u64) * 16;
                let mask = !(0xFFFFu64 << shift);
                let cur = read_gpr(&regs, rd);
                if let Some(c) = cur.is_exact() {
                    let v = (c & mask) | ((imm16 as u64) << shift);
                    write_gpr(&mut regs, rd, RegBounds::exact(v));
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }

            // PC-relative addressing
            Instruction::Adr { rd, imm } => {
                write_gpr(&mut regs, rd, RegBounds::exact(pc.wrapping_add(imm as i64 as u64)));
            }
            Instruction::Adrp { rd, imm } => {
                let page = pc & !0xFFF;
                write_gpr(&mut regs, rd, RegBounds::exact(page.wrapping_add(imm as u64)));
            }

            // Immediate arithmetic & logic
            Instruction::AddImm { rd, rn, imm12, shift12 } => {
                let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
                let b = read_gpr(&regs, rn);
                if let Some(c) = b.is_exact() {
                    write_gpr(&mut regs, rd, RegBounds::exact(c.wrapping_add(imm)));
                } else if let Some(hi) = b.hi.checked_add(imm) {
                    write_gpr(&mut regs, rd, RegBounds { lo: b.lo + imm, hi });
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::SubImm { rd, rn, imm12, shift12 } => {
                let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
                let b = read_gpr(&regs, rn);
                if let Some(c) = b.is_exact() {
                    write_gpr(&mut regs, rd, RegBounds::exact(c.wrapping_sub(imm)));
                } else if b.lo >= imm {
                    write_gpr(&mut regs, rd, RegBounds { lo: b.lo - imm, hi: b.hi - imm });
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::SubsImm { rd, rn, imm12, shift12 } => {
                let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
                let b = read_gpr(&regs, rn);
                last_cmp = LastCmp::RegImm { lhs: rn, rhs_val: imm };
                if let Some(c) = b.is_exact() {
                    write_gpr(&mut regs, rd, RegBounds::exact(c.wrapping_sub(imm)));
                } else if b.lo >= imm {
                    write_gpr(&mut regs, rd, RegBounds { lo: b.lo - imm, hi: b.hi - imm });
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::AndImm { rd, rn, imm } => {
                let b = read_gpr(&regs, rn);
                if let Some(c) = b.is_exact() {
                    write_gpr(&mut regs, rd, RegBounds::exact(c & imm));
                } else {
                    write_gpr(&mut regs, rd, RegBounds { lo: 0, hi: imm.min(b.hi) });
                }
            }
            Instruction::OrrImm { rd, rn, imm } => {
                let b = read_gpr(&regs, rn);
                if let Some(c) = b.is_exact() {
                    write_gpr(&mut regs, rd, RegBounds::exact(c | imm));
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::LslImm { rd, rn, shift } => {
                let b = read_gpr(&regs, rn);
                if let Some(c) = b.is_exact() {
                    write_gpr(&mut regs, rd, RegBounds::exact(c << (shift & 63)));
                } else if shift < 64 && b.hi <= (u64::MAX >> shift) {
                    write_gpr(&mut regs, rd, RegBounds { lo: b.lo << shift, hi: b.hi << shift });
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::LsrImm { rd, rn, shift } => {
                let b = read_gpr(&regs, rn);
                let s = shift & 63;
                write_gpr(&mut regs, rd, RegBounds { lo: b.lo >> s, hi: b.hi >> s });
            }

            // Register arithmetic & logic
            Instruction::AddReg { rd, rn, rm } => {
                let a = read_gpr(&regs, rn);
                let b = read_gpr(&regs, rm);
                if let (Some(lo), Some(hi)) = (a.lo.checked_add(b.lo), a.hi.checked_add(b.hi)) {
                    write_gpr(&mut regs, rd, RegBounds { lo, hi });
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::SubReg { rd, rn, rm } => {
                let a = read_gpr(&regs, rn);
                let b = read_gpr(&regs, rm);
                if let (Some(ca), Some(cb)) = (a.is_exact(), b.is_exact()) {
                    write_gpr(&mut regs, rd, RegBounds::exact(ca.wrapping_sub(cb)));
                } else if a.lo >= b.hi {
                    write_gpr(&mut regs, rd, RegBounds { lo: a.lo - b.hi, hi: a.hi - b.lo });
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::SubsReg { rd, rn, rm } => {
                let a = read_gpr(&regs, rn);
                let b = read_gpr(&regs, rm);
                last_cmp = LastCmp::RegReg { lhs: rn, rhs: rm };
                if let (Some(ca), Some(cb)) = (a.is_exact(), b.is_exact()) {
                    write_gpr(&mut regs, rd, RegBounds::exact(ca.wrapping_sub(cb)));
                } else if a.lo >= b.hi {
                    write_gpr(&mut regs, rd, RegBounds { lo: a.lo - b.hi, hi: a.hi - b.lo });
                } else {
                    write_gpr(&mut regs, rd, RegBounds::top());
                }
            }
            Instruction::AndReg { rd, rn, rm } => {
                let a = read_gpr(&regs, rn);
                let b = read_gpr(&regs, rm);
                if let (Some(ca), Some(cb)) = (a.is_exact(), b.is_exact()) {
                    write_gpr(&mut regs, rd, RegBounds::exact(ca & cb));
                } else {
                    write_gpr(&mut regs, rd, RegBounds { lo: 0, hi: a.hi.min(b.hi) });
                }
            }
            Instruction::OrrReg { rd, rn, rm }
            | Instruction::EorReg { rd, rn, rm }
            | Instruction::LslReg { rd, rn, rm }
            | Instruction::LsrReg { rd, rn, rm }
            | Instruction::Mul { rd, rn, rm } => {
                let _ = (rn, rm);
                write_gpr(&mut regs, rd, RegBounds::top());
            }
            Instruction::Csel { rd, rn, rm, .. } => {
                let a = read_gpr(&regs, rn);
                let b = read_gpr(&regs, rm);
                write_gpr(&mut regs, rd, a.join(b));
            }

            // Memory Loads
            Instruction::Ldrb { rt, rn, offset } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    1,
                    false,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                write_gpr(&mut regs, rt, RegBounds { lo: 0, hi: 0xFF });
            }
            Instruction::Ldrh { rt, rn, offset } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    2,
                    false,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                write_gpr(&mut regs, rt, RegBounds { lo: 0, hi: 0xFFFF });
            }
            Instruction::Ldrw { rt, rn, offset } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    4,
                    false,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                write_gpr(&mut regs, rt, RegBounds { lo: 0, hi: 0xFFFF_FFFF });
            }
            Instruction::Ldrx { rt, rn, offset } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    8,
                    false,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                write_gpr(&mut regs, rt, RegBounds::top());
            }

            // Memory Stores
            Instruction::Strb { rn, offset, .. } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    1,
                    true,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
            }
            Instruction::Strh { rn, offset, .. } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    2,
                    true,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
            }
            Instruction::Strw { rn, offset, .. } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    4,
                    true,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
            }
            Instruction::Strx { rn, offset, .. } => {
                check_mem_access(
                    pc,
                    read_gpr(&regs, rn),
                    offset,
                    8,
                    true,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
            }

            // Branches & CFI
            Instruction::B { imm26 } => {
                let target = (off as i128) + (imm26 as i128);
                if target < 0 || (target & 3) != 0 || (target as usize) >= text.len() {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                if imm26 <= 0 {
                    return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                }
            }
            Instruction::Bl { imm26 } => {
                let target = (off as i128) + (imm26 as i128);
                if target < 0 || (target & 3) != 0 || (target as usize) >= text.len() || imm26 <= 0 {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                write_gpr(&mut regs, reg::LR, RegBounds::exact(pc + 4));
            }
            Instruction::Br { .. } | Instruction::Ret { .. } => {
                return Err(Stage0VcgError::UnprovedIndirectJump { pc });
            }
            Instruction::BCond { cond, imm19 } => {
                let target = (off as i128) + (imm19 as i128);
                if target < 0 || (target & 3) != 0 || (target as usize) >= text.len() {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                let target_idx = (target as usize) / 4;
                if imm19 < 0 {
                    // Backward loop branch: require counted `SUBS xzr, iv, bound; B.LO back`
                    // with exact positive bound <= wcet_cycles and monotone `ADD iv, iv, #1`!
                    if cond != Cond::Cc {
                        return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                    }
                    let (iv_reg, limit) = match last_cmp {
                        LastCmp::RegReg { lhs, rhs } => {
                            let Some(lim) = read_gpr(&regs, rhs).is_exact() else {
                                return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                            };
                            (lhs, lim)
                        }
                        LastCmp::RegImm { lhs, rhs_val } => (lhs, rhs_val),
                        LastCmp::None => {
                            return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                        }
                    };
                    if iv_reg == reg::XZR || limit == 0 || limit > (header.wcet_cycles as u64) {
                        return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                    }
                    // Verify loop body contains an unconditional `ADD iv, iv, #1` step.
                    let mut has_inc = false;
                    let mut scan = target_idx;
                    while scan < idx {
                        let soff = scan * 4;
                        let sw = u32::from_le_bytes([
                            text[soff],
                            text[soff + 1],
                            text[soff + 2],
                            text[soff + 3],
                        ]);
                        if let Ok(Instruction::AddImm { rd, rn, imm12: 1, shift12: false }) = decode(sw)
                            && rd == iv_reg
                            && rn == iv_reg
                        {
                            has_inc = true;
                        }
                        scan += 1;
                    }
                    if !has_inc {
                        return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                    }

                    let body_len = (idx - target_idx + 1) as u64;
                    extra_loop_cycles =
                        extra_loop_cycles.saturating_add(body_len.saturating_mul(limit - 1));

                    // Widen induction register across loop body `[0, limit - 1]` and re-verify body memory ops!
                    write_gpr(&mut regs, iv_reg, RegBounds { lo: 0, hi: limit - 1 });
                    let mut b_idx = target_idx;
                    while b_idx < idx {
                        let boff = b_idx * 4;
                        let bpc = code_base + (boff as u64);
                        let bw = u32::from_le_bytes([
                            text[boff],
                            text[boff + 1],
                            text[boff + 2],
                            text[boff + 3],
                        ]);
                        if let Ok(binsn) = decode(bw) {
                            match binsn {
                                Instruction::AddReg { rd, rn, rm } if rd != reg::XZR => {
                                    let ra = read_gpr(&regs, rn);
                                    let rb = read_gpr(&regs, rm);
                                    if let (Some(lo), Some(hi)) =
                                        (ra.lo.checked_add(rb.lo), ra.hi.checked_add(rb.hi))
                                    {
                                        write_gpr(&mut regs, rd, RegBounds { lo, hi });
                                    } else {
                                        write_gpr(&mut regs, rd, RegBounds::top());
                                    }
                                }
                                Instruction::Ldrb { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        1,
                                        false,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                Instruction::Ldrh { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        2,
                                        false,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                Instruction::Ldrw { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        4,
                                        false,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                Instruction::Ldrx { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        8,
                                        false,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                Instruction::Strb { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        1,
                                        true,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                Instruction::Strh { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        2,
                                        true,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                Instruction::Strw { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        4,
                                        true,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                Instruction::Strx { rn, offset, .. } => {
                                    check_mem_access(
                                        bpc,
                                        read_gpr(&regs, rn),
                                        offset,
                                        8,
                                        true,
                                        header,
                                        code_base,
                                        code_end,
                                        monitor_base,
                                        mon_end,
                                    )?;
                                }
                                _ => {}
                            }
                        }
                        b_idx += 1;
                    }
                } else if cond == Cond::Cs {
                    // Forward `B.HS +off`: on fallthrough, lhs <u bound!
                    let narrowed = match last_cmp {
                        LastCmp::RegImm { lhs, rhs_val } if lhs != reg::XZR && rhs_val > 0 => {
                            Some((lhs, rhs_val))
                        }
                        LastCmp::RegReg { lhs, rhs } if lhs != reg::XZR => {
                            read_gpr(&regs, rhs).is_exact().filter(|&v| v > 0).map(|v| (lhs, v))
                        }
                        _ => None,
                    };
                    if let Some((lhs, bound)) = narrowed {
                        let prev = read_gpr(&regs, lhs);
                        write_gpr(
                            &mut regs,
                            lhs,
                            RegBounds {
                                lo: prev.lo.min(bound - 1),
                                hi: prev.hi.min(bound - 1),
                            },
                        );
                        guard_restore = Some((target_idx, lhs, prev));
                    }
                }
            }
            Instruction::Cbz { imm19, .. } | Instruction::Cbnz { imm19, .. } => {
                let target = (off as i128) + (imm19 as i128);
                if target < 0 || (target & 3) != 0 || (target as usize) >= text.len() {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                if imm19 <= 0 {
                    return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                }
            }

            // Barriers (no-ops on GPR values, preserve last_cmp)
            Instruction::Nop | Instruction::Csdb | Instruction::DsbSy | Instruction::Isb => {}

            // Authorized EL0 exit (`SVC #0` with `x8 == 93`) or clean `HLT #0`
            Instruction::Svc { imm16 } => {
                if imm16 != 0 || read_gpr(&regs, reg::X8).is_exact() != Some(PCBM_SVC_EXIT_SYSCALL) {
                    return Err(Stage0VcgError::UnauthorizedExit { pc });
                }
                terminal_exit = true;
            }
            Instruction::Hlt { imm16 } => {
                if imm16 != 0 || read_gpr(&regs, reg::X8).is_exact() != Some(PCBM_SVC_EXIT_SYSCALL) {
                    return Err(Stage0VcgError::UnauthorizedExit { pc });
                }
                terminal_exit = true;
            }
        }

        idx += 1;
    }

    if !terminal_exit {
        return Err(Stage0VcgError::FallthroughPastEnd);
    }

    let proved_wcet = (n_insns as u64).saturating_add(extra_loop_cycles);
    if proved_wcet > (header.wcet_cycles as u64) {
        return Err(Stage0VcgError::WcetBudgetExceeded {
            proved: proved_wcet,
            budget: header.wcet_cycles as u64,
        });
    }

    out_cnf[..STAGE0_VCG_PACKED_CNF_LEN].copy_from_slice(&STAGE0_VCG_CANONICAL_PACKED_CNF);
    Ok((STAGE0_VCG_NUM_VARS, STAGE0_VCG_NUM_CLAUSES, STAGE0_VCG_PACKED_CNF_LEN))
}
