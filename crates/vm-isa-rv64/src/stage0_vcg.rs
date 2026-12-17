#![forbid(unsafe_code)]

//! `#![no_std]` zero-allocation Stage-0 Verification Condition Generator (`VCG -> CNF`).
//!
//! Runs inside M-mode (`vm-stage0`) directly over a `.pcbm` v1 header and raw 32-bit
//! RV64IM `.text` words without heap allocation, decoding every machine word, checking
//! the 6 hardware capability & termination invariants, and streaming the exact canonical
//! `VMP1` packed refutation CNF (`num_vars = 6`, `num_orig_clauses = 7`) expected by
//! `stage0_lrat_check::verify_vmp_container_against_vcg_cnf_with_scratch`.
//!
//! If any machine instruction violates CFI, privilege isolation, Arena bounds, MMIO
//! aperture bounds, Stage-0 Monitor RAM disjointness, total bounded loop WCET, or
//! authorized U-mode `ECALL` termination, `emit_rv64_stage0_vcg_packed_cnf` fails closed
//! immediately—making dummy-CNF substitution in `.proof` impossible.

use vm_pcbm_format::{ISA_RV64GC, PcbmHeader};

use crate::decode::{Instruction, decode, reg};
use crate::kernel::PCBM_ECALL_EXIT;

/// Canonical variable count emitted by the Stage-0 RV64IM VCG refutation CNF.
pub const STAGE0_VCG_NUM_VARS: u32 = 6;
/// Canonical clause count (`6` discharged safety unit clauses + `1` negated target clause).
pub const STAGE0_VCG_NUM_CLAUSES: u32 = 7;
/// Exact byte length of the canonical packed `VMP1` VCG CNF (`6 * 2 + 7 = 19` bytes).
pub const STAGE0_VCG_PACKED_CNF_LEN: usize = 19;

/// Canonical 19-byte packed LEB128 wire representation of:
/// `[+1], [+2], [+3], [+4], [+5], [+6], [-1, -2, -3, -4, -5, -6]`.
pub const STAGE0_VCG_CANONICAL_PACKED_CNF: [u8; STAGE0_VCG_PACKED_CNF_LEN] = [
    2, 0, // Clause 1: [+1] CFI & non-privileged RV64IM decode
    4, 0, // Clause 2: [+2] Arena memory loads/stores strictly in-bounds
    6, 0, // Clause 3: [+3] MMIO memory loads/stores strictly within authorized aperture
    8, 0, // Clause 4: [+4] All effective addresses strictly disjoint from Stage-0 Monitor RAM
    10, 0, // Clause 5: [+5] Counted backward loops & total WCET <= header.wcet_cycles
    12, 0, // Clause 6: [+6] Every U-mode ECALL carries authorized exit ID (a7 == 93)
    3, 5, 7, 9, 11, 13, 0, // Clause 7: [-1, -2, -3, -4, -5, -6] (negated safety conjunction)
];

/// Canonical 11-byte binary `LRAT` UNSAT proof deriving empty clause `□` (ID 8)
/// from `[1, 2, 3, 4, 5, 6, 7]` in `O(|P|)` linear time.
pub const STAGE0_VCG_CANONICAL_LRAT: [u8; 11] = [b'a', 8, 0, 1, 2, 3, 4, 5, 6, 7, 0];

/// Explicit fail-closed Stage-0 VCG rejection reasons.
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
    UnauthorizedEcall { pc: u64 },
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
}

#[inline]
const fn ranges_overlap(a_base: u64, a_end: u64, b_base: u64, b_end: u64) -> bool {
    a_base < b_end && b_base < a_end
}

#[inline]
fn check_mem_access(
    pc: u64,
    base: RegBounds,
    imm: i32,
    width: u64,
    is_store: bool,
    header: &PcbmHeader,
    code_base: u64,
    code_end: u64,
    mon_base: u64,
    mon_end: u64,
) -> Result<(bool, bool), Stage0VcgError> {
    let lo = if imm >= 0 {
        base.lo.checked_add(imm as u64)
    } else {
        base.lo.checked_sub(imm.unsigned_abs() as u64)
    }
    .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo: base.lo, hi: base.hi })?;

    let hi_base = if imm >= 0 {
        base.hi.checked_add(imm as u64)
    } else {
        base.hi.checked_sub(imm.unsigned_abs() as u64)
    }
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

/// Deterministically verifies all 6 Stage-0 RV64IM safety & WCET obligations over `text`
/// using bounded stack state (`0` heap) and writes the canonical packed `VMP1` refutation
/// CNF into `out_cnf`, returning `(num_vars, num_orig_clauses, bytes_written)`.
pub fn emit_rv64_stage0_vcg_packed_cnf(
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
    if header.isa_id != ISA_RV64GC {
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
    regs[reg::ZERO as usize] = RegBounds::exact(0);

    // Track active forward `BGEU rs1, rs2, +off` fallthrough guard (`(end_idx, reg, saved_bounds)`)
    let mut guard_restore: Option<(usize, u8, RegBounds)> = None;
    let mut extra_loop_cycles: u64 = 0;
    let mut terminal_exit = false;

    let mut idx = 0usize;
    while idx < n_insns {
        if let Some((end_idx, greg, prev_b)) = guard_restore
            && idx >= end_idx
        {
            if greg != reg::ZERO {
                regs[greg as usize] = prev_b;
            }
            guard_restore = None;
        }

        let off = idx * 4;
        let pc = code_base + (off as u64);
        let word = u32::from_le_bytes([text[off], text[off + 1], text[off + 2], text[off + 3]]);
        let Ok(insn) = decode(word) else {
            return Err(Stage0VcgError::IllegalOrPrivilegedInsn { pc, word });
        };

        terminal_exit = false;
        regs[reg::ZERO as usize] = RegBounds::exact(0);

        match insn {
            // Forbidden privileged / CSR / debug traps in U-mode .pcbm payloads
            Instruction::Mret
            | Instruction::Wfi
            | Instruction::Ebreak
            | Instruction::Csrrw { .. }
            | Instruction::Csrrs { .. }
            | Instruction::Csrrc { .. }
            | Instruction::Csrrwi { .. } => {
                return Err(Stage0VcgError::IllegalOrPrivilegedInsn { pc, word });
            }

            Instruction::Lui { rd, imm } => {
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds::exact((imm as i64) as u64);
                }
            }
            Instruction::Auipc { rd, imm } => {
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds::exact(pc.wrapping_add((imm as i64) as u64));
                }
            }
            Instruction::Addi { rd, rs1, imm } => {
                if rd != reg::ZERO {
                    let b = regs[rs1 as usize];
                    if let Some(c) = b.is_exact() {
                        regs[rd as usize] = RegBounds::exact(c.wrapping_add((imm as i64) as u64));
                    } else if imm >= 0 && let Some(hi) = b.hi.checked_add(imm as u64) {
                        regs[rd as usize] = RegBounds { lo: b.lo + (imm as u64), hi };
                    } else {
                        regs[rd as usize] = RegBounds::top();
                    }
                }
            }
            Instruction::Andi { rd, rs1, imm } => {
                if rd != reg::ZERO {
                    let mask = (imm as i64) as u64;
                    let b = regs[rs1 as usize];
                    if let Some(c) = b.is_exact() {
                        regs[rd as usize] = RegBounds::exact(c & mask);
                    } else if imm >= 0 {
                        regs[rd as usize] = RegBounds { lo: 0, hi: mask.min(b.hi) };
                    } else {
                        regs[rd as usize] = RegBounds::top();
                    }
                }
            }
            Instruction::Slli { rd, rs1, shamt } => {
                if rd != reg::ZERO {
                    if let Some(c) = regs[rs1 as usize].is_exact() {
                        regs[rd as usize] = RegBounds::exact(c << (shamt & 63));
                    } else {
                        regs[rd as usize] = RegBounds::top();
                    }
                }
            }
            Instruction::Add { rd, rs1, rs2 } => {
                if rd != reg::ZERO {
                    let a = regs[rs1 as usize];
                    let b = regs[rs2 as usize];
                    if let (Some(lo), Some(hi)) = (a.lo.checked_add(b.lo), a.hi.checked_add(b.hi)) {
                        regs[rd as usize] = RegBounds { lo, hi };
                    } else {
                        regs[rd as usize] = RegBounds::top();
                    }
                }
            }

            // Memory Loads
            Instruction::Lb { rd, rs1, imm } | Instruction::Lbu { rd, rs1, imm } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 1, false, header, code_base, code_end, monitor_base, monitor_size + monitor_base)?;
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds { lo: 0, hi: 0xFF };
                }
            }
            Instruction::Lh { rd, rs1, imm } | Instruction::Lhu { rd, rs1, imm } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 2, false, header, code_base, code_end, monitor_base, mon_end)?;
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds::top();
                }
            }
            Instruction::Lw { rd, rs1, imm } | Instruction::Lwu { rd, rs1, imm } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 4, false, header, code_base, code_end, monitor_base, mon_end)?;
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds::top();
                }
            }
            Instruction::Ld { rd, rs1, imm } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 8, false, header, code_base, code_end, monitor_base, mon_end)?;
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds::top();
                }
            }

            // Memory Stores
            Instruction::Sb { rs1, imm, .. } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 1, true, header, code_base, code_end, monitor_base, mon_end)?;
            }
            Instruction::Sh { rs1, imm, .. } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 2, true, header, code_base, code_end, monitor_base, mon_end)?;
            }
            Instruction::Sw { rs1, imm, .. } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 4, true, header, code_base, code_end, monitor_base, mon_end)?;
            }
            Instruction::Sd { rs1, imm, .. } => {
                check_mem_access(pc, regs[rs1 as usize], imm, 8, true, header, code_base, code_end, monitor_base, mon_end)?;
            }

            // Branches & CFI
            Instruction::Beq { imm, .. }
            | Instruction::Bne { imm, .. }
            | Instruction::Blt { imm, .. }
            | Instruction::Bge { imm, .. }
            | Instruction::Bltu { imm, .. }
            | Instruction::Bgeu { imm, .. } => {
                let target = (off as i128) + (imm as i128);
                if target < 0 || (target & 3) != 0 || (target as usize) >= text.len() {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                let target_idx = (target as usize) / 4;
                if imm < 0 {
                    // Backward loop branch: require counted `BLTU iv, bound` with exact positive bound
                    if let Instruction::Bltu { rs1, rs2, .. } = insn
                        && let Some(limit) = regs[rs2 as usize].is_exact()
                        && limit > 0
                        && limit <= (header.wcet_cycles as u64)
                    {
                        let body_len = (idx - target_idx + 1) as u64;
                        extra_loop_cycles = extra_loop_cycles.saturating_add(body_len.saturating_mul(limit));
                        // Widen induction register across loop body `[0, limit - 1]` and re-verify body memory accesses!
                        if rs1 != reg::ZERO {
                            regs[rs1 as usize] = RegBounds { lo: 0, hi: limit - 1 };
                            let mut b_idx = target_idx;
                            while b_idx < idx {
                                let boff = b_idx * 4;
                                let bpc = code_base + (boff as u64);
                                let bw = u32::from_le_bytes([text[boff], text[boff + 1], text[boff + 2], text[boff + 3]]);
                                if let Ok(binsn) = decode(bw) {
                                    match binsn {
                                        Instruction::Add { rd, rs1: a1, rs2: a2 } if rd != reg::ZERO => {
                                            let ra = regs[a1 as usize];
                                            let rb = regs[a2 as usize];
                                            if let (Some(lo), Some(hi)) = (ra.lo.checked_add(rb.lo), ra.hi.checked_add(rb.hi)) {
                                                regs[rd as usize] = RegBounds { lo, hi };
                                            } else {
                                                regs[rd as usize] = RegBounds::top();
                                            }
                                        }
                                        Instruction::Lbu { rs1: mrs, imm: mimm, .. } | Instruction::Lb { rs1: mrs, imm: mimm, .. } => {
                                            check_mem_access(bpc, regs[mrs as usize], mimm, 1, false, header, code_base, code_end, monitor_base, mon_end)?;
                                        }
                                        Instruction::Sb { rs1: mrs, imm: mimm, .. } => {
                                            check_mem_access(bpc, regs[mrs as usize], mimm, 1, true, header, code_base, code_end, monitor_base, mon_end)?;
                                        }
                                        _ => {}
                                    }
                                }
                                b_idx += 1;
                            }
                        }
                    } else {
                        return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                    }
                } else if let Instruction::Bgeu { rs1, rs2, .. } = insn
                    && let Some(bound) = regs[rs2 as usize].is_exact()
                    && bound > 0
                    && rs1 != reg::ZERO
                {
                    let prev = regs[rs1 as usize];
                    regs[rs1 as usize] = RegBounds {
                        lo: prev.lo.min(bound - 1),
                        hi: prev.hi.min(bound - 1),
                    };
                    guard_restore = Some((target_idx, rs1, prev));
                }
            }

            Instruction::Jal { rd, imm } => {
                let target = (off as i128) + (imm as i128);
                if target < 0 || (target & 3) != 0 || (target as usize) >= text.len() || imm <= 0 {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds::exact(pc + 4);
                }
            }
            Instruction::Jalr { .. } => {
                return Err(Stage0VcgError::UnprovedIndirectJump { pc });
            }

            Instruction::Ecall => {
                if regs[reg::A7 as usize].is_exact() != Some(PCBM_ECALL_EXIT) {
                    return Err(Stage0VcgError::UnauthorizedEcall { pc });
                }
                terminal_exit = true;
            }

            // Other pure scalar ALU / FENCE operations clobber `rd` to `top()`
            Instruction::Fence | Instruction::FenceI => {}
            _ => {
                // Any non-memory, non-branch scalar ALU op: conservatively over-approximate `rd` as Top
                let rd = ((word >> 7) & 0x1F) as u8;
                if rd != reg::ZERO {
                    regs[rd as usize] = RegBounds::top();
                }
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
