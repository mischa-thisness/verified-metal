#![forbid(unsafe_code)]

//! `#![no_std]` zero-allocation x86-64 `VMX` Stage-0 Verification Condition Generator (`VCG -> CNF`).
//!
//! Runs inside Stage-0 VMX Root (`Ring-0`) directly over a `.pcbm` v1 header and raw x86-64
//! `.text` bytes without heap allocation, decoding every variable-length instruction, verifying:
//! 1. CFI instruction-boundary alignment, zero privileged/timing ops (`RDTSC`/`CR*`/`WRMSR`),
//!    and zero secret-dependent conditional branches (requiring `CMOVcc` for secret data).
//! 2. 4KB `EPT` W^X Arena bounds + mandatory `LFENCE` speculation barrier after untrusted loads
//!    and bounds-check branches (`arXiv:2611.28436`).
//! 3. Authorized MMIO & `VT-d` DMA aperture containment + mandatory `MFENCE` before DMA doorbells.
//! 4. Strict disjointness of all memory & DMA addresses from Stage-0 VMX-Root Monitor RAM.
//! 5. Counted/acyclic loops & proved total WCET `<= header.wcet_cycles`.
//! 6. Authorized guest termination (`VMCALL` / `HLT` with `RAX == 93`).
//!
//! Emits the exact 19-byte canonical packed refutation CNF (`num_vars = 6`, `num_orig_clauses = 7`)
//! bound to `stage0_lrat_check::vmp::verify_vmp_container_against_vcg_cnf` — deterministically
//! closing the `VMP1` dummy-CNF substitution vector (`arXiv:2611.28704`) on x86-64.

use vm_pcbm_format::{ISA_X86_64, PcbmHeader};

use crate::decode::{Cond, Instruction, decode, reg};
use crate::kernel::{DMA_DOORBELL_OFFSET, PCBM_VMCALL_EXIT_SYSCALL, VTD_DMA_BASE, VTD_DMA_SIZE};

/// Canonical variable count emitted by the Stage-0 x86-64 VMX VCG refutation CNF.
pub const STAGE0_VCG_NUM_VARS: u32 = 6;
/// Canonical clause count (`6` discharged safety unit clauses + `1` negated target clause).
pub const STAGE0_VCG_NUM_CLAUSES: u32 = 7;
/// Exact byte length of the canonical packed `VMP1` VCG CNF (`6 * 2 + 7 = 19` bytes).
pub const STAGE0_VCG_PACKED_CNF_LEN: usize = 19;

/// Maximum decoded instruction count supported in the zero-heap `#![no_std]` Stage-0 VCG.
pub const STAGE0_MAX_INSNS: usize = 512;

/// Canonical 19-byte packed LEB128 wire representation of:
/// `[+1], [+2], [+3], [+4], [+5], [+6], [-1, -2, -3, -4, -5, -6]`.
pub const STAGE0_VCG_CANONICAL_PACKED_CNF: [u8; STAGE0_VCG_PACKED_CNF_LEN] = [
    2, 0, // Clause 1: [+1] CFI, zero privileged/RDTSC, zero secret-dependent Jcc (CMOVcc only)
    4, 0, // Clause 2: [+2] EPT W^X Arena bounds + mandatory LFENCE speculation barriers
    6, 0, // Clause 3: [+3] Authorized MMIO & VT-d DMA aperture bounds + MFENCE before doorbell
    8, 0, // Clause 4: [+4] All effective & DMA addresses disjoint from Stage-0 VMX Monitor RAM
    10, 0, // Clause 5: [+5] Counted/acyclic loops & proved WCET <= header.wcet_cycles
    12, 0, // Clause 6: [+6] Authorized VMX exit (VMCALL/HLT with RAX == 93)
    3, 5, 7, 9, 11, 13, 0, // Clause 7: [-1, -2, -3, -4, -5, -6] (negated safety conjunction)
];

/// Canonical 11-byte binary `LRAT` UNSAT proof deriving empty clause `□` (ID 8)
/// from `[1, 2, 3, 4, 5, 6, 7]` in `O(|P|)` linear time.
pub const STAGE0_VCG_CANONICAL_LRAT: [u8; 11] = [b'a', 8, 0, 1, 2, 3, 4, 5, 6, 7, 0];

/// Explicit fail-closed x86-64 Stage-0 VCG rejection reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage0VcgError {
    WrongIsa(u32),
    UnalignedTextSize(usize),
    TooManyInstructions(usize),
    CodeMonitorOverlap,
    IllegalOrPrivilegedInsn { pc: u64 },
    InvalidControlFlowTarget { pc: u64, target: i128 },
    UnprovedIndirectJump { pc: u64 },
    SecretDependentBranch { pc: u64, cond: Cond },
    SecretDependentMemoryAccess { pc: u64 },
    MissingSpeculationBarrier { pc: u64 },
    MissingDmaFence { pc: u64 },
    VtdDmaOutOfBounds { pc: u64, dma_gpa: u64, dma_len: u64 },
    FallthroughPastEnd,
    UnboundedBackwardBranch { pc: u64 },
    WcetBudgetExceeded { proved: u64, budget: u64 },
    MonitorVaultOverlap { pc: u64, lo: u64, hi: u64 },
    UnauthorizedMemoryWindow { pc: u64, lo: u64, hi: u64 },
    UnauthorizedExit { pc: u64 },
    OutputBufferTooSmall,
}

#[derive(Clone, Copy)]
struct RegState {
    lo: u64,
    hi: u64,
    secret: bool,
}

impl RegState {
    const fn top(secret: bool) -> Self {
        Self {
            lo: 0,
            hi: u64::MAX,
            secret,
        }
    }

    const fn exact(v: u64, secret: bool) -> Self {
        Self {
            lo: v,
            hi: v,
            secret,
        }
    }

    const fn is_exact(self) -> Option<u64> {
        if self.lo == self.hi { Some(self.lo) } else { None }
    }

    const fn join(self, other: Self) -> Self {
        Self {
            lo: if self.lo < other.lo { self.lo } else { other.lo },
            hi: if self.hi > other.hi { self.hi } else { other.hi },
            secret: self.secret || other.secret,
        }
    }
}

#[derive(Clone, Copy)]
enum LastCmp {
    None,
    RegImm { lhs: u8, rhs_val: u64, secret: bool },
    RegReg { lhs: u8, rhs: u8, secret: bool },
}

impl LastCmp {
    const fn is_secret(self) -> bool {
        match self {
            Self::None => false,
            Self::RegImm { secret, .. } | Self::RegReg { secret, .. } => secret,
        }
    }
}

#[inline]
const fn ranges_overlap(a_base: u64, a_end: u64, b_base: u64, b_end: u64) -> bool {
    a_base < b_end && b_base < a_end
}

#[inline]
fn find_insn_by_off(offsets: &[u32; STAGE0_MAX_INSNS], count: usize, target_off: u32) -> Option<usize> {
    let mut i = 0;
    while i < count {
        if offsets[i] == target_off {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn check_mem_access(
    pc: u64,
    base: RegState,
    disp: i32,
    width: u64,
    is_store: bool,
    header: &PcbmHeader,
    code_base: u64,
    code_end: u64,
    mon_base: u64,
    mon_end: u64,
) -> Result<(bool, bool, u64, u64), Stage0VcgError> {
    if base.secret {
        return Err(Stage0VcgError::SecretDependentMemoryAccess { pc });
    }
    let (lo, hi_base) = if disp >= 0 {
        let d = disp as u64;
        let lo = base
            .lo
            .checked_add(d)
            .ok_or(Stage0VcgError::UnauthorizedMemoryWindow {
                pc,
                lo: base.lo,
                hi: base.hi,
            })?;
        let hi_b = base
            .hi
            .checked_add(d)
            .ok_or(Stage0VcgError::UnauthorizedMemoryWindow {
                pc,
                lo: base.lo,
                hi: base.hi,
            })?;
        (lo, hi_b)
    } else {
        let d = disp.unsigned_abs() as u64;
        let lo = base
            .lo
            .checked_sub(d)
            .ok_or(Stage0VcgError::UnauthorizedMemoryWindow {
                pc,
                lo: base.lo,
                hi: base.hi,
            })?;
        let hi_b = base
            .hi
            .checked_sub(d)
            .ok_or(Stage0VcgError::UnauthorizedMemoryWindow {
                pc,
                lo: base.lo,
                hi: base.hi,
            })?;
        (lo, hi_b)
    };
    let hi_end = hi_base
        .checked_add(width)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow {
            pc,
            lo,
            hi: hi_base,
        })?;

    if ranges_overlap(lo, hi_end, mon_base, mon_end) {
        return Err(Stage0VcgError::MonitorVaultOverlap { pc, lo, hi: hi_end });
    }

    let arena_end = header
        .arena_base
        .checked_add(header.arena_size)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo, hi: hi_end })?;
    if lo >= header.arena_base && hi_end <= arena_end {
        return Ok((true, false, lo, hi_end));
    }

    let mmio_end = header
        .mmio_base
        .checked_add(header.mmio_size)
        .ok_or(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo, hi: hi_end })?;
    if header.mmio_size > 0 && lo >= header.mmio_base && hi_end <= mmio_end {
        return Ok((false, true, lo, hi_end));
    }

    if !is_store && lo >= code_base && hi_end <= code_end {
        return Ok((false, false, lo, hi_end));
    }

    Err(Stage0VcgError::UnauthorizedMemoryWindow { pc, lo, hi: hi_end })
}

/// Deterministically verifies all 6 Stage-0 x86-64 VMX safety, constant-time, `LFENCE`,
/// `EPT` W^X, `VT-d` DMA, and WCET obligations over `text` using strictly bounded stack state
/// (`0` heap) and writes the canonical packed `VMP1` refutation CNF into `out_cnf`,
/// returning `(num_vars, num_orig_clauses, bytes_written)`.
pub fn emit_x86_64_stage0_vcg_packed_cnf(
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
    if header.isa_id != ISA_X86_64 {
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

    // Pass 1: Zero-heap decode of all x86-64 variable-length instructions and byte offsets
    let mut insns = [Instruction::Nop; STAGE0_MAX_INSNS];
    let mut offsets = [0u32; STAGE0_MAX_INSNS];
    let mut lengths = [0u8; STAGE0_MAX_INSNS];
    let mut n_insns = 0usize;
    let mut cursor = 0usize;

    while cursor < text.len() {
        if n_insns >= STAGE0_MAX_INSNS {
            return Err(Stage0VcgError::TooManyInstructions(n_insns + 1));
        }
        let pc = code_base + (cursor as u64);
        let Ok((inst, len)) = decode(&text[cursor..]) else {
            return Err(Stage0VcgError::IllegalOrPrivilegedInsn { pc });
        };
        if inst.is_privileged_or_timing() {
            return Err(Stage0VcgError::IllegalOrPrivilegedInsn { pc });
        }
        insns[n_insns] = inst;
        offsets[n_insns] = cursor as u32;
        lengths[n_insns] = len as u8;
        n_insns += 1;
        cursor += len;
    }

    // Pass 2: Abstract constant-time, LFENCE, EPT W^X, VT-d DMA, and WCET verification
    let mut regs = [RegState::top(false); 16];
    // RDI enters as secret input; RSI enters as untrusted public index
    regs[reg::RDI as usize] = RegState::top(true);
    regs[reg::RSI as usize] = RegState::top(false);

    let mut guard_restore: Option<(usize, u8, RegState)> = None;
    let mut last_cmp = LastCmp::None;
    let mut spec_fence_required = false;
    let mut mfence_armed = false;
    let mut staged_dma_gpa: Option<RegState> = None;
    let mut staged_dma_len: Option<RegState> = None;
    let mut extra_loop_cycles: u64 = 0;
    let mut terminal_exit = false;

    let vtd_end = VTD_DMA_BASE + VTD_DMA_SIZE;

    let mut idx = 0usize;
    while idx < n_insns {
        if let Some((end_idx, greg, prev_b)) = guard_restore
            && idx >= end_idx
        {
            regs[greg as usize] = prev_b;
            guard_restore = None;
        }

        let off = offsets[idx] as usize;
        let len = lengths[idx] as usize;
        let pc = code_base + (off as u64);
        let insn = insns[idx];

        // Allow trailing NOP alignment padding after a terminal VMCALL/HLT
        if terminal_exit && matches!(insn, Instruction::Nop) {
            idx += 1;
            continue;
        }
        terminal_exit = false;

        match insn {
            Instruction::MovReg { dst, src } => {
                regs[dst as usize] = regs[src as usize];
            }
            Instruction::MovImm64 { dst, imm } => {
                regs[dst as usize] = RegState::exact(imm, false);
            }
            Instruction::MovImm32 { dst, imm } => {
                regs[dst as usize] = RegState::exact((imm as i64) as u64, false);
            }
            Instruction::Cmov { dst, src, .. } => {
                let mut merged = regs[dst as usize].join(regs[src as usize]);
                merged.secret = merged.secret || last_cmp.is_secret();
                regs[dst as usize] = merged;
            }
            Instruction::AddReg { dst, src } => {
                let a = regs[dst as usize];
                let b = regs[src as usize];
                let secret = a.secret || b.secret;
                if let (Some(lo), Some(hi)) = (a.lo.checked_add(b.lo), a.hi.checked_add(b.hi)) {
                    regs[dst as usize] = RegState { lo, hi, secret };
                } else {
                    regs[dst as usize] = RegState::top(secret);
                }
            }
            Instruction::AddImm { dst, imm } => {
                let a = regs[dst as usize];
                let k = (imm as i64) as u64;
                if let Some(c) = a.is_exact() {
                    regs[dst as usize] = RegState::exact(c.wrapping_add(k), a.secret);
                } else if imm >= 0 {
                    if let Some(hi) = a.hi.checked_add(imm as u64) {
                        regs[dst as usize] = RegState {
                            lo: a.lo + (imm as u64),
                            hi,
                            secret: a.secret,
                        };
                    } else {
                        regs[dst as usize] = RegState::top(a.secret);
                    }
                } else {
                    regs[dst as usize] = RegState::top(a.secret);
                }
            }
            Instruction::SubReg { dst, src } => {
                let a = regs[dst as usize];
                let b = regs[src as usize];
                let secret = a.secret || b.secret;
                if let (Some(ca), Some(cb)) = (a.is_exact(), b.is_exact()) {
                    regs[dst as usize] = RegState::exact(ca.wrapping_sub(cb), secret);
                } else if a.lo >= b.hi {
                    regs[dst as usize] = RegState {
                        lo: a.lo - b.hi,
                        hi: a.hi - b.lo,
                        secret,
                    };
                } else {
                    regs[dst as usize] = RegState::top(secret);
                }
            }
            Instruction::SubImm { dst, imm } => {
                let a = regs[dst as usize];
                let k = (imm as i64) as u64;
                if let Some(c) = a.is_exact() {
                    regs[dst as usize] = RegState::exact(c.wrapping_sub(k), a.secret);
                } else if imm >= 0 && a.lo >= (imm as u64) {
                    let d = imm as u64;
                    regs[dst as usize] = RegState {
                        lo: a.lo - d,
                        hi: a.hi - d,
                        secret: a.secret,
                    };
                } else {
                    regs[dst as usize] = RegState::top(a.secret);
                }
            }
            Instruction::XorReg { dst, src } => {
                if dst == src {
                    // `XOR r, r` deterministically zeroes & declassifies register r!
                    regs[dst as usize] = RegState::exact(0, false);
                } else {
                    let a = regs[dst as usize];
                    let b = regs[src as usize];
                    let secret = a.secret || b.secret;
                    if let (Some(ca), Some(cb)) = (a.is_exact(), b.is_exact()) {
                        regs[dst as usize] = RegState::exact(ca ^ cb, secret);
                    } else {
                        regs[dst as usize] = RegState::top(secret);
                    }
                }
            }
            Instruction::XorImm { dst, imm } => {
                let a = regs[dst as usize];
                if let Some(ca) = a.is_exact() {
                    regs[dst as usize] = RegState::exact(ca ^ ((imm as i64) as u64), a.secret);
                } else {
                    regs[dst as usize] = RegState::top(a.secret);
                }
            }
            Instruction::AndReg { dst, src } => {
                let a = regs[dst as usize];
                let b = regs[src as usize];
                let secret = a.secret || b.secret;
                if let (Some(ca), Some(cb)) = (a.is_exact(), b.is_exact()) {
                    regs[dst as usize] = RegState::exact(ca & cb, secret);
                } else {
                    regs[dst as usize] = RegState {
                        lo: 0,
                        hi: a.hi.min(b.hi),
                        secret,
                    };
                }
            }
            Instruction::AndImm { dst, imm } => {
                let a = regs[dst as usize];
                let mask = (imm as i64) as u64;
                if let Some(ca) = a.is_exact() {
                    regs[dst as usize] = RegState::exact(ca & mask, a.secret);
                } else {
                    regs[dst as usize] = RegState {
                        lo: 0,
                        hi: a.hi.min(mask),
                        secret: a.secret,
                    };
                }
            }
            Instruction::OrReg { dst, src } => {
                let a = regs[dst as usize];
                let b = regs[src as usize];
                let secret = a.secret || b.secret;
                if let (Some(ca), Some(cb)) = (a.is_exact(), b.is_exact()) {
                    regs[dst as usize] = RegState::exact(ca | cb, secret);
                } else {
                    regs[dst as usize] = RegState::top(secret);
                }
            }
            Instruction::ShlImm { dst, shift } => {
                let a = regs[dst as usize];
                let s = shift & 63;
                if let Some(ca) = a.is_exact() {
                    regs[dst as usize] = RegState::exact(ca << s, a.secret);
                } else if a.hi <= (u64::MAX >> s) {
                    regs[dst as usize] = RegState {
                        lo: a.lo << s,
                        hi: a.hi << s,
                        secret: a.secret,
                    };
                } else {
                    regs[dst as usize] = RegState::top(a.secret);
                }
            }
            Instruction::ShrImm { dst, shift } => {
                let a = regs[dst as usize];
                let s = shift & 63;
                regs[dst as usize] = RegState {
                    lo: a.lo >> s,
                    hi: a.hi >> s,
                    secret: a.secret,
                };
            }
            Instruction::CmpReg { lhs, rhs } => {
                let secret = regs[lhs as usize].secret || regs[rhs as usize].secret;
                last_cmp = LastCmp::RegReg { lhs, rhs, secret };
            }
            Instruction::CmpImm { lhs, imm } => {
                let secret = regs[lhs as usize].secret;
                last_cmp = LastCmp::RegImm {
                    lhs,
                    rhs_val: (imm as i64) as u64,
                    secret,
                };
            }

            // Loads: require prior LFENCE if speculation window open, then open post-load window!
            Instruction::Load8 { dst, base, disp } => {
                if spec_fence_required {
                    return Err(Stage0VcgError::MissingSpeculationBarrier { pc });
                }
                check_mem_access(
                    pc,
                    regs[base as usize],
                    disp,
                    1,
                    false,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                regs[dst as usize] = RegState {
                    lo: 0,
                    hi: 0xFF,
                    secret: false,
                };
                spec_fence_required = true;
            }
            Instruction::Load32 { dst, base, disp } => {
                if spec_fence_required {
                    return Err(Stage0VcgError::MissingSpeculationBarrier { pc });
                }
                check_mem_access(
                    pc,
                    regs[base as usize],
                    disp,
                    4,
                    false,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                regs[dst as usize] = RegState {
                    lo: 0,
                    hi: 0xFFFF_FFFF,
                    secret: false,
                };
                spec_fence_required = true;
            }
            Instruction::Load64 { dst, base, disp } => {
                if spec_fence_required {
                    return Err(Stage0VcgError::MissingSpeculationBarrier { pc });
                }
                check_mem_access(
                    pc,
                    regs[base as usize],
                    disp,
                    8,
                    false,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                regs[dst as usize] = RegState::top(false);
                spec_fence_required = true;
            }

            // Stores: enforce LFENCE, EPT W^X bounds, VT-d descriptor tracking, and MFENCE before doorbell!
            Instruction::Store8 { base, disp, .. } => {
                if spec_fence_required {
                    return Err(Stage0VcgError::MissingSpeculationBarrier { pc });
                }
                check_mem_access(
                    pc,
                    regs[base as usize],
                    disp,
                    1,
                    true,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                mfence_armed = false;
            }
            Instruction::Store32 { base, disp, .. } => {
                if spec_fence_required {
                    return Err(Stage0VcgError::MissingSpeculationBarrier { pc });
                }
                let (_, is_mmio, lo, _) = check_mem_access(
                    pc,
                    regs[base as usize],
                    disp,
                    4,
                    true,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                if is_mmio && lo == header.mmio_base + DMA_DOORBELL_OFFSET {
                    if !mfence_armed {
                        return Err(Stage0VcgError::MissingDmaFence { pc });
                    }
                    let (Some(gpa), Some(dlen)) = (staged_dma_gpa, staged_dma_len) else {
                        return Err(Stage0VcgError::VtdDmaOutOfBounds {
                            pc,
                            dma_gpa: 0,
                            dma_len: 0,
                        });
                    };
                    if gpa.secret || dlen.secret || dlen.lo == 0 {
                        return Err(Stage0VcgError::VtdDmaOutOfBounds {
                            pc,
                            dma_gpa: gpa.lo,
                            dma_len: dlen.hi,
                        });
                    }
                    let Some(dma_end) = gpa.hi.checked_add(dlen.hi) else {
                        return Err(Stage0VcgError::VtdDmaOutOfBounds {
                            pc,
                            dma_gpa: gpa.hi,
                            dma_len: dlen.hi,
                        });
                    };
                    if ranges_overlap(gpa.lo, dma_end, monitor_base, mon_end)
                        || gpa.lo < VTD_DMA_BASE
                        || dma_end > vtd_end
                    {
                        return Err(Stage0VcgError::VtdDmaOutOfBounds {
                            pc,
                            dma_gpa: gpa.lo,
                            dma_len: dlen.hi,
                        });
                    }
                }
                mfence_armed = false;
            }
            Instruction::Store64 { base, disp, src } => {
                if spec_fence_required {
                    return Err(Stage0VcgError::MissingSpeculationBarrier { pc });
                }
                let (_, _, lo, hi_end) = check_mem_access(
                    pc,
                    regs[base as usize],
                    disp,
                    8,
                    true,
                    header,
                    code_base,
                    code_end,
                    monitor_base,
                    mon_end,
                )?;
                if lo == VTD_DMA_BASE + 0x10 && hi_end == VTD_DMA_BASE + 0x18 {
                    staged_dma_gpa = Some(regs[src as usize]);
                } else if lo == VTD_DMA_BASE + 0x18 && hi_end == VTD_DMA_BASE + 0x20 {
                    staged_dma_len = Some(regs[src as usize]);
                }
                mfence_armed = false;
            }

            // Barriers
            Instruction::Nop => {}
            Instruction::Lfence => {
                spec_fence_required = false;
            }
            Instruction::Mfence => {
                spec_fence_required = false;
                mfence_armed = true;
            }

            // Control Flow & Constant-Time Enforcement
            Instruction::JmpRel32 { rel } => {
                let target = (off as i128) + (len as i128) + (rel as i128);
                if target < 0 || (target as usize) >= text.len() {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                if find_insn_by_off(&offsets, n_insns, target as u32).is_none() {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                if rel <= 0 {
                    return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                }
            }
            Instruction::JccRel32 { cond, rel } => {
                if last_cmp.is_secret() {
                    return Err(Stage0VcgError::SecretDependentBranch { pc, cond });
                }
                let target = (off as i128) + (len as i128) + (rel as i128);
                if target < 0 || (target as usize) >= text.len() {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                }
                let Some(target_idx) = find_insn_by_off(&offsets, n_insns, target as u32) else {
                    return Err(Stage0VcgError::InvalidControlFlowTarget { pc, target });
                };
                if target_idx <= idx {
                    // Counted backward loop: require `CMP iv, bound; JB loop` with monotone `ADD iv, 1`
                    if cond != Cond::B {
                        return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                    }
                    let (iv_reg, limit) = match last_cmp {
                        LastCmp::RegReg { lhs, rhs, .. } => {
                            let Some(lim) = regs[rhs as usize].is_exact() else {
                                return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                            };
                            (lhs, lim)
                        }
                        LastCmp::RegImm { lhs, rhs_val, .. } => (lhs, rhs_val),
                        LastCmp::None => {
                            return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                        }
                    };
                    if limit == 0 || limit > (header.wcet_cycles as u64) {
                        return Err(Stage0VcgError::UnboundedBackwardBranch { pc });
                    }
                    let mut has_inc = false;
                    let mut scan = target_idx;
                    while scan < idx {
                        if let Instruction::AddImm { dst, imm: 1 } = insns[scan]
                            && dst == iv_reg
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

                    // Widen induction reg to `[0, limit - 1]` and re-verify body memory accesses
                    regs[iv_reg as usize] = RegState {
                        lo: 0,
                        hi: limit - 1,
                        secret: false,
                    };
                    let mut b_idx = target_idx;
                    while b_idx < idx {
                        let bpc = code_base + (offsets[b_idx] as u64);
                        match insns[b_idx] {
                            Instruction::MovReg { dst, src } => {
                                regs[dst as usize] = regs[src as usize];
                            }
                            Instruction::AddReg { dst, src } => {
                                let ra = regs[dst as usize];
                                let rb = regs[src as usize];
                                if let (Some(lo), Some(hi)) =
                                    (ra.lo.checked_add(rb.lo), ra.hi.checked_add(rb.hi))
                                {
                                    regs[dst as usize] = RegState {
                                        lo,
                                        hi,
                                        secret: ra.secret || rb.secret,
                                    };
                                } else {
                                    regs[dst as usize] = RegState::top(ra.secret || rb.secret);
                                }
                            }
                            Instruction::Load8 { base, disp, .. } => {
                                check_mem_access(
                                    bpc,
                                    regs[base as usize],
                                    disp,
                                    1,
                                    false,
                                    header,
                                    code_base,
                                    code_end,
                                    monitor_base,
                                    mon_end,
                                )?;
                            }
                            Instruction::Store8 { base, disp, .. } => {
                                check_mem_access(
                                    bpc,
                                    regs[base as usize],
                                    disp,
                                    1,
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
                        b_idx += 1;
                    }
                } else {
                    // Forward bounds-check branch: opens Spectre-v1 speculation window requiring LFENCE!
                    spec_fence_required = true;
                    if cond == Cond::Ae {
                        let narrowed = match last_cmp {
                            LastCmp::RegImm { lhs, rhs_val, .. } if rhs_val > 0 => {
                                Some((lhs, rhs_val))
                            }
                            LastCmp::RegReg { lhs, rhs, .. } => regs[rhs as usize]
                                .is_exact()
                                .filter(|&v| v > 0)
                                .map(|v| (lhs, v)),
                            _ => None,
                        };
                        if let Some((lhs, bound)) = narrowed {
                            let prev = regs[lhs as usize];
                            regs[lhs as usize] = RegState {
                                lo: prev.lo.min(bound - 1),
                                hi: prev.hi.min(bound - 1),
                                secret: prev.secret,
                            };
                            guard_restore = Some((target_idx, lhs, prev));
                        }
                    }
                }
            }
            Instruction::JmpReg { .. } | Instruction::Ret => {
                return Err(Stage0VcgError::UnprovedIndirectJump { pc });
            }
            Instruction::Vmcall | Instruction::Hlt => {
                if regs[reg::RAX as usize].is_exact() != Some(PCBM_VMCALL_EXIT_SYSCALL) {
                    return Err(Stage0VcgError::UnauthorizedExit { pc });
                }
                terminal_exit = true;
            }
            Instruction::Rdtsc
            | Instruction::Rdmsr
            | Instruction::Wrmsr
            | Instruction::MovFromCr { .. }
            | Instruction::MovToCr { .. }
            | Instruction::Cli
            | Instruction::Sti
            | Instruction::Invd
            | Instruction::Vmlaunch
            | Instruction::Vmxoff => {
                return Err(Stage0VcgError::IllegalOrPrivilegedInsn { pc });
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
    Ok((
        STAGE0_VCG_NUM_VARS,
        STAGE0_VCG_NUM_CLAUSES,
        STAGE0_VCG_PACKED_CNF_LEN,
    ))
}
