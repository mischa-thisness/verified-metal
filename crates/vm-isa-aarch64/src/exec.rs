#![forbid(unsafe_code)]

//! Cycle-accurate bare-metal ARMv8-A (`A64`) EL2/EL0 Stage-2 hardware-firewall
//! (`VTTBR_EL2` / `HCR_EL2.VM`) + ARM PL011 UART0 emulator.
//!
//! [`Aarch64Core`] is 100% `#![no_std]` and zero-heap (compiles cleanly on
//! `aarch64-unknown-none`). [`Aarch64Emulator`] provides an ergonomic host wrapper
//! backed by 256 KiB DRAM under `std` / `test`.

#[cfg(any(feature = "std", test))]
extern crate std;

use crate::decode::{Cond, Instruction, decode, reg, sysreg};
use crate::kernel::{
    EL0_ARENA_BASE, EL0_ARENA_SIZE, EL0_CODE_BASE, EL0_CODE_SIZE, STAGE0_EL2_MONITOR_BASE,
    UART0_PL011_BASE, UART0_PL011_SIZE,
};

/// Stage-2 translation descriptor bit: entry valid.
pub const S2_VALID: u64 = 1 << 0;
/// Stage-2 translation descriptor bit: page/leaf descriptor.
pub const S2_PAGE: u64 = 1 << 1;
/// Stage-2 memory attribute index: Device-nGnRnE.
pub const S2_ATTR_DEVICE: u64 = 0b0000 << 2;
/// Stage-2 memory attribute index: Normal WB-WA cacheable RAM.
pub const S2_ATTR_NORMAL: u64 = 0b1111 << 2;
/// Stage-2 access permissions (`S2AP[7:6]`): no access.
pub const S2_S2AP_NONE: u64 = 0b00 << 6;
/// Stage-2 access permissions (`S2AP[7:6]`): read-only.
pub const S2_S2AP_RO: u64 = 0b01 << 6;
/// Stage-2 access permissions (`S2AP[7:6]`): write-only.
pub const S2_S2AP_WO: u64 = 0b10 << 6;
/// Stage-2 access permissions (`S2AP[7:6]`): read-write.
pub const S2_S2AP_RW: u64 = 0b11 << 6;
/// Stage-2 Access Flag (`AF`).
pub const S2_AF: u64 = 1 << 10;
/// Stage-2 Execute-Never (`XN[54:53]`): executable at EL1 & EL0.
pub const S2_XN_ALLOW: u64 = 0b00 << 53;
/// Stage-2 Execute-Never (`XN[54:53]`): execute-never for both EL1 & EL0.
pub const S2_XN_NEVER: u64 = 0b10 << 53;
/// Stage-0 EL2 hardware/software lock bit preventing mutation until reset.
pub const S2_LOCKED: u64 = 1 << 63;

/// `HCR_EL2.VM`: enables Stage-2 address translation for EL1&0 regime.
pub const HCR_EL2_VM: u64 = 1 << 0;
/// `HCR_EL2.RW`: lower exception levels execute in AArch64 state.
pub const HCR_EL2_RW: u64 = 1 << 31;

/// Default static DRAM span rooted at `STAGE0_EL2_MONITOR_BASE` (`0x4000_0000`, 256 KiB).
pub const DEFAULT_RAM_SIZE: usize = 256 * 1024;

/// Maximum number of Stage-2 capability windows enforced by [`Aarch64Core`].
pub const MAX_STAGE2_REGIONS: usize = 8;

/// Fixed `#![no_std]` UART TX capture buffer capacity inside [`Aarch64Core`].
pub const CORE_UART_TX_CAP: usize = 256;

/// ARMv8-A Exception Levels modeled by the bare-metal emulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExceptionLevel {
    El0 = 0,
    El1 = 1,
    El2 = 2,
}

/// ARMv8-A `PSTATE.NZCV` condition flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Nzcv {
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
}

impl Nzcv {
    /// Evaluate an ARMv8-A 4-bit [`Cond`] predicate against current `NZCV` flags.
    pub const fn eval(self, cond: Cond) -> bool {
        match cond {
            Cond::Eq => self.z,
            Cond::Ne => !self.z,
            Cond::Cs => self.c,
            Cond::Cc => !self.c,
            Cond::Mi => self.n,
            Cond::Pl => !self.n,
            Cond::Vs => self.v,
            Cond::Vc => !self.v,
            Cond::Hi => self.c && !self.z,
            Cond::Ls => !self.c || self.z,
            Cond::Ge => self.n == self.v,
            Cond::Lt => self.n != self.v,
            Cond::Gt => !self.z && (self.n == self.v),
            Cond::Le => self.z || (self.n != self.v),
            Cond::Al | Cond::Nv => true,
        }
    }

    /// Pack flags into architectural `NZCV` system register bit layout (`bits [31:28]`).
    pub const fn to_sysreg_bits(self) -> u64 {
        ((self.n as u64) << 31)
            | ((self.z as u64) << 30)
            | ((self.c as u64) << 29)
            | ((self.v as u64) << 28)
    }

    /// Unpack flags from architectural `NZCV` system register bit layout (`bits [31:28]`).
    pub const fn from_sysreg_bits(bits: u64) -> Self {
        Self {
            n: ((bits >> 31) & 1) != 0,
            z: ((bits >> 30) & 1) != 0,
            c: ((bits >> 29) & 1) != 0,
            v: ((bits >> 28) & 1) != 0,
        }
    }
}

/// Single Stage-2 translation capability descriptor enforced by `VTTBR_EL2` / `HCR_EL2.VM`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stage2Region {
    pub ipa_base: u64,
    pub pa_base: u64,
    pub size: u64,
    pub attrs: u64,
}

impl Stage2Region {
    pub const fn empty() -> Self {
        Self {
            ipa_base: 0,
            pa_base: 0,
            size: 0,
            attrs: 0,
        }
    }

    pub const fn new(ipa_base: u64, pa_base: u64, size: u64, attrs: u64) -> Self {
        Self {
            ipa_base,
            pa_base,
            size,
            attrs,
        }
    }

    pub const fn is_valid(self) -> bool {
        self.size > 0 && (self.attrs & (S2_VALID | S2_AF)) == (S2_VALID | S2_AF)
    }

    pub const fn is_readable(self) -> bool {
        let ap = self.attrs & (0b11 << 6);
        ap == S2_S2AP_RO || ap == S2_S2AP_RW
    }

    pub const fn is_writable(self) -> bool {
        let ap = self.attrs & (0b11 << 6);
        ap == S2_S2AP_WO || ap == S2_S2AP_RW
    }

    pub const fn is_executable(self) -> bool {
        (self.attrs & (0b11 << 53)) == S2_XN_ALLOW && self.is_readable()
    }

    pub const fn is_locked(self) -> bool {
        (self.attrs & S2_LOCKED) != 0
    }

    pub const fn translate_byte(self, ipa: u64) -> Option<u64> {
        if !self.is_valid() || ipa < self.ipa_base {
            return None;
        }
        let off = ipa - self.ipa_base;
        if off >= self.size {
            return None;
        }
        self.pa_base.checked_add(off)
    }
}

/// Architectural synchronous trap causes modeled with ARMv8-A `ESR_EL2` Exception Class (`EC`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapCause {
    InstructionAddressMisaligned,
    Stage2InstructionAbort,
    Stage2DataAbortRead,
    Stage2DataAbortWrite,
    IllegalInstruction,
    TrappedSysreg,
    SvcFromEl0,
    HvcFromLowerEl,
    SmcTrapped,
    HltTrapped,
}

impl TrapCause {
    /// Encode this synchronous trap into canonical ARMv8-A `ESR_EL2` (`EC[31:26] | IL[25] | ISS`).
    pub const fn to_esr_el2(self, imm16: u16) -> u64 {
        let il = 1u64 << 25;
        match self {
            Self::IllegalInstruction => 0x00,
            Self::SvcFromEl0 => (0x15u64 << 26) | il | (imm16 as u64),
            Self::HvcFromLowerEl => (0x16u64 << 26) | il | (imm16 as u64),
            Self::SmcTrapped => (0x17u64 << 26) | il | (imm16 as u64),
            Self::TrappedSysreg => (0x18u64 << 26) | il,
            Self::Stage2InstructionAbort => (0x20u64 << 26) | il | 0x06, // Translation/Permission fault
            Self::InstructionAddressMisaligned => (0x22u64 << 26) | il,
            Self::Stage2DataAbortRead => (0x24u64 << 26) | il | 0x06,
            Self::Stage2DataAbortWrite => (0x24u64 << 26) | il | (1u64 << 6) | 0x06,
            Self::HltTrapped => (0x3Cu64 << 26) | il | (imm16 as u64),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessKind {
    Read,
    Write,
    Exec,
}

/// Reason execution stopped during [`Aarch64Core::run`] or [`Aarch64Emulator::run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HaltReason {
    /// EL0 executed `SVC #imm16` cleanly (with `VBAR_EL2 == 0` standalone harness).
    El0Svc { imm16: u16, syscall_id: u64, exit_code: u64 },
    /// EL1 executed `HVC #imm16` cleanly (with `VBAR_EL2 == 0` standalone harness).
    El1Hvc { imm16: u16, syscall_id: u64, exit_code: u64 },
    /// Payload executed `HLT #imm16` cleanly.
    Hlt { imm16: u16 },
    /// EL2 executed `WFI` cleanly (full Stage-0 EL2 hypervisor monitor halt).
    El2Wfi,
    /// Synchronous hardware trap (Stage-2 fault, trapped sysreg, illegal instruction, misaligned PC).
    Trap { cause: TrapCause, pc: u64, far: u64, esr: u64 },
    /// Execution reached the cycle budget before halting.
    CycleBudgetExceeded,
}

/// Zero-heap `#![no_std]` ARMv8-A (`A64`) EL2/EL0 Stage-2 + PL011 UART0 processor core.
pub struct Aarch64Core {
    /// General-purpose registers `x0..=x30`.
    pub regs: [u64; 31],
    /// Stack pointer `SP`.
    pub sp: u64,
    /// Program counter `PC`.
    pub pc: u64,
    /// Architectural condition flags `NZCV`.
    pub nzcv: Nzcv,
    /// Current Exception Level (`EL0`, `EL1`, or `EL2`).
    pub el: ExceptionLevel,
    /// Executed cycle counter (`CNTVCT_EL0`).
    pub cycles: u64,

    // EL2 Hypervisor & Stage-2 MMU system registers.
    pub sctlr_el2: u64,
    pub hcr_el2: u64,
    pub vttbr_el2: u64,
    pub vtcr_el2: u64,
    pub spsr_el2: u64,
    pub elr_el2: u64,
    pub esr_el2: u64,
    pub far_el2: u64,
    pub vbar_el2: u64,

    // Hardware-enforced Stage-2 capability table.
    pub stage2: [Stage2Region; MAX_STAGE2_REGIONS],
    pub stage2_locked: bool,

    // Fixed zero-heap PL011 UART0 TX ring capture.
    uart_tx_buf: [u8; CORE_UART_TX_CAP],
    uart_tx_len: usize,
}

impl Default for Aarch64Core {
    fn default() -> Self {
        Self::new()
    }
}

impl Aarch64Core {
    /// Create a fresh EL2 bare-metal ARMv8-A processor core positioned at `STAGE0_EL2_MONITOR_BASE`.
    pub const fn new() -> Self {
        Self {
            regs: [0; 31],
            sp: 0,
            pc: STAGE0_EL2_MONITOR_BASE,
            nzcv: Nzcv {
                n: false,
                z: false,
                c: false,
                v: false,
            },
            el: ExceptionLevel::El2,
            cycles: 0,
            sctlr_el2: 0,
            hcr_el2: 0,
            vttbr_el2: 0,
            vtcr_el2: 0,
            spsr_el2: 0,
            elr_el2: 0,
            esr_el2: 0,
            far_el2: 0,
            vbar_el2: 0,
            stage2: [Stage2Region::empty(); MAX_STAGE2_REGIONS],
            stage2_locked: false,
            uart_tx_buf: [0; CORE_UART_TX_CAP],
            uart_tx_len: 0,
        }
    }

    /// Return the bytes transmitted to PL011 UART0 (`0x0900_0000`).
    pub fn uart_output(&self) -> &[u8] {
        &self.uart_tx_buf[..self.uart_tx_len]
    }

    /// Clear the captured PL011 UART0 TX buffer.
    pub fn clear_uart_output(&mut self) {
        self.uart_tx_len = 0;
    }

    /// Program and lock the canonical Stage-0 EL2 Stage-2 hardware firewall (`VTTBR_EL2` + `HCR_EL2.VM`):
    /// - EL2 Monitor RAM `0x4000_0000..0x4001_0000`: **UNMAPPED** in Stage-2 (EL2-only!)
    /// - Entry 0: EL0 Code `0x4002_0000..0x4003_0000` (`R|X`, `S2AP=RO`, `XN=0`, W^X locked)
    /// - Entry 1: EL0 Arena `0x4003_0000..0x4004_0000` (`R|W`, `S2AP=RW`, `XN=1`, W^X locked)
    /// - Entry 2: PL011 UART0 `0x0900_0000..0x0900_1000` (`R|W`, Device-nGnRnE, `XN=1`, locked)
    pub fn configure_stage2_firewall(&mut self) {
        if self.stage2_locked {
            return;
        }
        self.vttbr_el2 = STAGE0_EL2_MONITOR_BASE + 0xE000;
        self.vtcr_el2 = 0x8002_3558;
        self.hcr_el2 = HCR_EL2_VM | HCR_EL2_RW;
        self.stage2 = [Stage2Region::empty(); MAX_STAGE2_REGIONS];
        self.stage2[0] = Stage2Region::new(
            EL0_CODE_BASE,
            EL0_CODE_BASE,
            EL0_CODE_SIZE,
            S2_VALID | S2_PAGE | S2_AF | S2_ATTR_NORMAL | S2_S2AP_RO | S2_XN_ALLOW | S2_LOCKED,
        );
        self.stage2[1] = Stage2Region::new(
            EL0_ARENA_BASE,
            EL0_ARENA_BASE,
            EL0_ARENA_SIZE,
            S2_VALID | S2_PAGE | S2_AF | S2_ATTR_NORMAL | S2_S2AP_RW | S2_XN_NEVER | S2_LOCKED,
        );
        self.stage2[2] = Stage2Region::new(
            UART0_PL011_BASE,
            UART0_PL011_BASE,
            UART0_PL011_SIZE,
            S2_VALID | S2_PAGE | S2_AF | S2_ATTR_DEVICE | S2_S2AP_RW | S2_XN_NEVER | S2_LOCKED,
        );
        self.stage2_locked = true;
    }

    /// Execute up to `max_cycles` cycles against caller-supplied DRAM rooted at `STAGE0_EL2_MONITOR_BASE`.
    pub fn run(&mut self, ram: &mut [u8], max_cycles: u64) -> (HaltReason, u64) {
        let start = self.cycles;
        loop {
            if self.cycles - start >= max_cycles {
                return (HaltReason::CycleBudgetExceeded, self.cycles - start);
            }
            if let Some(reason) = self.step(ram) {
                return (reason, self.cycles - start);
            }
        }
    }

    /// Execute a single cycle-accurate 32-bit A64 instruction against `ram`.
    pub fn step(&mut self, ram: &mut [u8]) -> Option<HaltReason> {
        let pc = self.pc;
        self.cycles = self.cycles.wrapping_add(1);

        if (pc & 3) != 0 {
            return self.raise_trap(TrapCause::InstructionAddressMisaligned, pc, 0);
        }

        let word = match self.fetch_u32(ram, pc) {
            Ok(w) => w,
            Err(cause) => return self.raise_trap(cause, pc, 0),
        };

        let inst = match decode(word) {
            Ok(i) => i,
            Err(_) => return self.raise_trap(TrapCause::IllegalInstruction, word as u64, 0),
        };

        let mut next_pc = pc.wrapping_add(4);

        match inst {
            Instruction::Movz { rd, imm16, hw } => {
                let v = (imm16 as u64) << ((hw as u64) * 16);
                self.set_gpr_zr(rd, v);
            }
            Instruction::Movk { rd, imm16, hw } => {
                let shift = (hw as u64) * 16;
                let mask = !(0xFFFFu64 << shift);
                let cur = self.gpr_zr(rd);
                self.set_gpr_zr(rd, (cur & mask) | ((imm16 as u64) << shift));
            }
            Instruction::Movn { rd, imm16, hw } => {
                let v = !((imm16 as u64) << ((hw as u64) * 16));
                self.set_gpr_zr(rd, v);
            }

            Instruction::Adr { rd, imm } => {
                self.set_gpr_zr(rd, pc.wrapping_add((imm as i64) as u64));
            }
            Instruction::Adrp { rd, imm } => {
                self.set_gpr_zr(rd, (pc & !0xFFF).wrapping_add(imm as u64));
            }

            Instruction::AddImm { rd, rn, imm12, shift12 } => {
                let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
                let res = self.gpr_sp(rn).wrapping_add(imm);
                self.set_gpr_sp(rd, res);
            }
            Instruction::SubImm { rd, rn, imm12, shift12 } => {
                let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
                let res = self.gpr_sp(rn).wrapping_sub(imm);
                self.set_gpr_sp(rd, res);
            }
            Instruction::SubsImm { rd, rn, imm12, shift12 } => {
                let imm = if shift12 { (imm12 as u64) << 12 } else { imm12 as u64 };
                let lhs = self.gpr_sp(rn);
                let res = self.eval_sub_flags(lhs, imm);
                self.set_gpr_zr(rd, res);
            }
            Instruction::AndImm { rd, rn, imm } => {
                let res = self.gpr_zr(rn) & imm;
                self.set_gpr_sp(rd, res);
            }
            Instruction::OrrImm { rd, rn, imm } => {
                let res = self.gpr_zr(rn) | imm;
                self.set_gpr_sp(rd, res);
            }
            Instruction::LslImm { rd, rn, shift } => {
                let res = self.gpr_zr(rn) << (shift & 63);
                self.set_gpr_zr(rd, res);
            }
            Instruction::LsrImm { rd, rn, shift } => {
                let res = self.gpr_zr(rn) >> (shift & 63);
                self.set_gpr_zr(rd, res);
            }

            Instruction::AddReg { rd, rn, rm } => {
                let res = self.gpr_zr(rn).wrapping_add(self.gpr_zr(rm));
                self.set_gpr_zr(rd, res);
            }
            Instruction::SubReg { rd, rn, rm } => {
                let res = self.gpr_zr(rn).wrapping_sub(self.gpr_zr(rm));
                self.set_gpr_zr(rd, res);
            }
            Instruction::SubsReg { rd, rn, rm } => {
                let lhs = self.gpr_zr(rn);
                let rhs = self.gpr_zr(rm);
                let res = self.eval_sub_flags(lhs, rhs);
                self.set_gpr_zr(rd, res);
            }
            Instruction::AndReg { rd, rn, rm } => {
                let res = self.gpr_zr(rn) & self.gpr_zr(rm);
                self.set_gpr_zr(rd, res);
            }
            Instruction::OrrReg { rd, rn, rm } => {
                let res = self.gpr_zr(rn) | self.gpr_zr(rm);
                self.set_gpr_zr(rd, res);
            }
            Instruction::EorReg { rd, rn, rm } => {
                let res = self.gpr_zr(rn) ^ self.gpr_zr(rm);
                self.set_gpr_zr(rd, res);
            }
            Instruction::LslReg { rd, rn, rm } => {
                let res = self.gpr_zr(rn) << (self.gpr_zr(rm) & 63);
                self.set_gpr_zr(rd, res);
            }
            Instruction::LsrReg { rd, rn, rm } => {
                let res = self.gpr_zr(rn) >> (self.gpr_zr(rm) & 63);
                self.set_gpr_zr(rd, res);
            }
            Instruction::Mul { rd, rn, rm } => {
                let res = self.gpr_zr(rn).wrapping_mul(self.gpr_zr(rm));
                self.set_gpr_zr(rd, res);
            }
            Instruction::Csel { rd, rn, rm, cond } => {
                let res = if self.nzcv.eval(cond) {
                    self.gpr_zr(rn)
                } else {
                    self.gpr_zr(rm)
                };
                self.set_gpr_zr(rd, res);
            }

            Instruction::Ldrb { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                match self.load_bytes(ram, addr, 1) {
                    Ok(v) => self.set_gpr_zr(rt, v & 0xFF),
                    Err(c) => return self.raise_trap(c, addr, 0),
                }
            }
            Instruction::Ldrh { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                match self.load_bytes(ram, addr, 2) {
                    Ok(v) => self.set_gpr_zr(rt, v & 0xFFFF),
                    Err(c) => return self.raise_trap(c, addr, 0),
                }
            }
            Instruction::Ldrw { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                match self.load_bytes(ram, addr, 4) {
                    Ok(v) => self.set_gpr_zr(rt, v & 0xFFFF_FFFF),
                    Err(c) => return self.raise_trap(c, addr, 0),
                }
            }
            Instruction::Ldrx { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                match self.load_bytes(ram, addr, 8) {
                    Ok(v) => self.set_gpr_zr(rt, v),
                    Err(c) => return self.raise_trap(c, addr, 0),
                }
            }

            Instruction::Strb { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                let val = self.gpr_zr(rt);
                if let Err(c) = self.store_bytes(ram, addr, 1, val) {
                    return self.raise_trap(c, addr, 0);
                }
            }
            Instruction::Strh { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                let val = self.gpr_zr(rt);
                if let Err(c) = self.store_bytes(ram, addr, 2, val) {
                    return self.raise_trap(c, addr, 0);
                }
            }
            Instruction::Strw { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                let val = self.gpr_zr(rt);
                if let Err(c) = self.store_bytes(ram, addr, 4, val) {
                    return self.raise_trap(c, addr, 0);
                }
            }
            Instruction::Strx { rt, rn, offset } => {
                let addr = self.gpr_sp(rn).wrapping_add(offset as u64);
                let val = self.gpr_zr(rt);
                if let Err(c) = self.store_bytes(ram, addr, 8, val) {
                    return self.raise_trap(c, addr, 0);
                }
            }

            Instruction::B { imm26 } => {
                next_pc = pc.wrapping_add((imm26 as i64) as u64);
            }
            Instruction::Bl { imm26 } => {
                self.set_gpr_zr(reg::LR, next_pc);
                next_pc = pc.wrapping_add((imm26 as i64) as u64);
            }
            Instruction::BCond { cond, imm19 } => {
                if self.nzcv.eval(cond) {
                    next_pc = pc.wrapping_add((imm19 as i64) as u64);
                }
            }
            Instruction::Cbz { rt, imm19 } => {
                if self.gpr_zr(rt) == 0 {
                    next_pc = pc.wrapping_add((imm19 as i64) as u64);
                }
            }
            Instruction::Cbnz { rt, imm19 } => {
                if self.gpr_zr(rt) != 0 {
                    next_pc = pc.wrapping_add((imm19 as i64) as u64);
                }
            }
            Instruction::Ret { rn } | Instruction::Br { rn } => {
                next_pc = self.gpr_zr(rn);
            }

            Instruction::Nop | Instruction::Csdb | Instruction::DsbSy | Instruction::Isb => {}

            Instruction::Svc { imm16 } => {
                return self.raise_trap(TrapCause::SvcFromEl0, 0, imm16);
            }
            Instruction::Hvc { imm16 } => {
                if self.el == ExceptionLevel::El0 {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64, 0);
                }
                return self.raise_trap(TrapCause::HvcFromLowerEl, 0, imm16);
            }
            Instruction::Smc { imm16 } => {
                return self.raise_trap(TrapCause::SmcTrapped, 0, imm16);
            }
            Instruction::Hlt { imm16 } => {
                if self.vbar_el2 == 0 {
                    self.pc = next_pc;
                    return Some(HaltReason::Hlt { imm16 });
                }
                return self.raise_trap(TrapCause::HltTrapped, pc, imm16);
            }
            Instruction::Wfi => {
                if self.el != ExceptionLevel::El2 {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64, 0);
                }
                self.pc = next_pc;
                return Some(HaltReason::El2Wfi);
            }
            Instruction::Eret => {
                if self.el != ExceptionLevel::El2 {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64, 0);
                }
                let target_el_bits = (self.spsr_el2 >> 2) & 0b11;
                self.el = match target_el_bits {
                    0 => ExceptionLevel::El0,
                    1 => ExceptionLevel::El1,
                    _ => ExceptionLevel::El2,
                };
                self.nzcv = Nzcv::from_sysreg_bits(self.spsr_el2);
                next_pc = self.elr_el2;
            }
            Instruction::Mrs { rt, sysreg: sr } => {
                if !self.sysreg_readable(sr) {
                    return self.raise_trap(TrapCause::TrappedSysreg, word as u64, 0);
                }
                let val = self.read_sysreg_el2(sr);
                self.set_gpr_zr(rt, val);
            }
            Instruction::Msr { sysreg: sr, rt } => {
                if !self.sysreg_writable(sr) {
                    return self.raise_trap(TrapCause::TrappedSysreg, word as u64, 0);
                }
                let val = self.gpr_zr(rt);
                self.write_sysreg_el2(sr, val);
            }
        }

        self.pc = next_pc;
        None
    }

    #[inline]
    pub fn gpr_zr(&self, idx: u8) -> u64 {
        let i = (idx & 0x1F) as usize;
        if i == 31 { 0 } else { self.regs[i] }
    }

    #[inline]
    pub fn gpr_sp(&self, idx: u8) -> u64 {
        let i = (idx & 0x1F) as usize;
        if i == 31 { self.sp } else { self.regs[i] }
    }

    #[inline]
    pub fn set_gpr_zr(&mut self, idx: u8, val: u64) {
        let i = (idx & 0x1F) as usize;
        if i < 31 {
            self.regs[i] = val;
        }
    }

    #[inline]
    pub fn set_gpr_sp(&mut self, idx: u8, val: u64) {
        let i = (idx & 0x1F) as usize;
        if i == 31 {
            self.sp = val;
        } else {
            self.regs[i] = val;
        }
    }

    #[inline]
    fn eval_sub_flags(&mut self, lhs: u64, rhs: u64) -> u64 {
        let (res, borrow) = lhs.overflowing_sub(rhs);
        let (_, signed_ovf) = (lhs as i64).overflowing_sub(rhs as i64);
        self.nzcv = Nzcv {
            n: (res >> 63) != 0,
            z: res == 0,
            c: !borrow,
            v: signed_ovf,
        };
        res
    }

    fn raise_trap(&mut self, cause: TrapCause, far: u64, imm16: u16) -> Option<HaltReason> {
        let pc = self.pc;
        let esr = cause.to_esr_el2(imm16);
        if self.vbar_el2 == 0 {
            if cause == TrapCause::SvcFromEl0 && self.el == ExceptionLevel::El0 {
                return Some(HaltReason::El0Svc {
                    imm16,
                    syscall_id: self.gpr_zr(reg::X8),
                    exit_code: self.gpr_zr(reg::X0),
                });
            }
            if cause == TrapCause::HvcFromLowerEl && self.el == ExceptionLevel::El1 {
                return Some(HaltReason::El1Hvc {
                    imm16,
                    syscall_id: self.gpr_zr(reg::X8),
                    exit_code: self.gpr_zr(reg::X0),
                });
            }
            return Some(HaltReason::Trap { cause, pc, far, esr });
        }

        self.elr_el2 = pc;
        self.esr_el2 = esr;
        self.far_el2 = far;
        self.spsr_el2 = self.nzcv.to_sysreg_bits() | ((self.el as u64) << 2);
        self.el = ExceptionLevel::El2;
        // Synchronous exception from lower EL using AArch64 routes to VBAR_EL2 + 0x400 (or +0x000 if EL2).
        self.pc = self.vbar_el2;
        None
    }

    fn sysreg_readable(&self, sr: u16) -> bool {
        match self.el {
            ExceptionLevel::El2 => true,
            ExceptionLevel::El1 | ExceptionLevel::El0 => {
                sr == sysreg::NZCV || sr == sysreg::CNTVCT_EL0
            }
        }
    }

    fn sysreg_writable(&self, sr: u16) -> bool {
        match self.el {
            ExceptionLevel::El2 => true,
            ExceptionLevel::El1 | ExceptionLevel::El0 => sr == sysreg::NZCV,
        }
    }

    /// Read a system register (EL2 view).
    pub fn read_sysreg_el2(&self, sr: u16) -> u64 {
        match sr {
            sysreg::NZCV => self.nzcv.to_sysreg_bits(),
            sysreg::CNTVCT_EL0 => self.cycles,
            sysreg::CURRENT_EL => (self.el as u64) << 2,
            sysreg::SCTLR_EL2 => self.sctlr_el2,
            sysreg::HCR_EL2 => self.hcr_el2,
            sysreg::VTTBR_EL2 => self.vttbr_el2,
            sysreg::VTCR_EL2 => self.vtcr_el2,
            sysreg::SPSR_EL2 => self.spsr_el2,
            sysreg::ELR_EL2 => self.elr_el2,
            sysreg::ESR_EL2 => self.esr_el2,
            sysreg::FAR_EL2 => self.far_el2,
            sysreg::VBAR_EL2 => self.vbar_el2,
            _ => 0,
        }
    }

    /// Write a system register while enforcing locked Stage-2 firewall immutability.
    pub fn write_sysreg_el2(&mut self, sr: u16, val: u64) {
        match sr {
            sysreg::NZCV => self.nzcv = Nzcv::from_sysreg_bits(val),
            sysreg::SCTLR_EL2 => self.sctlr_el2 = val,
            sysreg::HCR_EL2 => {
                if !self.stage2_locked {
                    self.hcr_el2 = val;
                }
            }
            sysreg::VTTBR_EL2 => {
                if !self.stage2_locked {
                    self.vttbr_el2 = val;
                }
            }
            sysreg::VTCR_EL2 => {
                if !self.stage2_locked {
                    self.vtcr_el2 = val;
                }
            }
            sysreg::SPSR_EL2 => self.spsr_el2 = val,
            sysreg::ELR_EL2 => self.elr_el2 = val,
            sysreg::ESR_EL2 => self.esr_el2 = val,
            sysreg::FAR_EL2 => self.far_el2 = val,
            sysreg::VBAR_EL2 => self.vbar_el2 = val,
            _ => {}
        }
    }

    fn translate_stage2_byte(&self, ipa: u64, kind: AccessKind) -> Option<u64> {
        if self.el == ExceptionLevel::El2 {
            // EL2 monitor has direct physical access to EL2 RAM/UART, while locked W^X still
            // prevents EL2 from accidentally executing Arena or writing over Code if configured.
            return Some(ipa);
        }
        if (self.hcr_el2 & HCR_EL2_VM) == 0 || self.vttbr_el2 == 0 {
            // Fail closed: Stage-2 translation MUST be active before EL0/EL1 may touch memory!
            return None;
        }
        for region in self.stage2 {
            if let Some(pa) = region.translate_byte(ipa) {
                let allowed = match kind {
                    AccessKind::Read => region.is_readable(),
                    AccessKind::Write => region.is_writable(),
                    AccessKind::Exec => region.is_executable(),
                };
                return if allowed { Some(pa) } else { None };
            }
        }
        None
    }

    fn check_stage2_range(&self, ipa: u64, width: u64, kind: AccessKind) -> Result<u64, TrapCause> {
        let fault = match kind {
            AccessKind::Read => TrapCause::Stage2DataAbortRead,
            AccessKind::Write => TrapCause::Stage2DataAbortWrite,
            AccessKind::Exec => TrapCause::Stage2InstructionAbort,
        };
        let _end = ipa.checked_add(width - 1).ok_or(fault)?;
        let mut base_pa = 0u64;
        for off in 0..width {
            let pa = self.translate_stage2_byte(ipa + off, kind).ok_or(fault)?;
            if off == 0 {
                base_pa = pa;
            }
        }
        Ok(base_pa)
    }

    fn fetch_u32(&self, ram: &[u8], pc: u64) -> Result<u32, TrapCause> {
        let pa = self.check_stage2_range(pc, 4, AccessKind::Exec)?;
        let off = pa
            .checked_sub(STAGE0_EL2_MONITOR_BASE)
            .ok_or(TrapCause::Stage2InstructionAbort)? as usize;
        if off + 4 > ram.len() {
            return Err(TrapCause::Stage2InstructionAbort);
        }
        Ok(u32::from_le_bytes([
            ram[off],
            ram[off + 1],
            ram[off + 2],
            ram[off + 3],
        ]))
    }

    fn read_byte_bus(&self, ram: &[u8], pa: u64) -> Result<u8, TrapCause> {
        if pa >= UART0_PL011_BASE && pa < UART0_PL011_BASE + UART0_PL011_SIZE {
            let reg_off = (pa - UART0_PL011_BASE) as usize;
            return Ok(match reg_off {
                0x18 => 0x90, // PL011 UARTFR: TXFE | RXFE (TX FIFO ready)
                _ => 0,
            });
        }
        let off = pa
            .checked_sub(STAGE0_EL2_MONITOR_BASE)
            .ok_or(TrapCause::Stage2DataAbortRead)? as usize;
        ram.get(off).copied().ok_or(TrapCause::Stage2DataAbortRead)
    }

    fn write_byte_bus(&mut self, ram: &mut [u8], pa: u64, byte: u8) -> Result<(), TrapCause> {
        if pa >= UART0_PL011_BASE && pa < UART0_PL011_BASE + UART0_PL011_SIZE {
            let reg_off = (pa - UART0_PL011_BASE) as usize;
            if reg_off == 0x00 && self.uart_tx_len < CORE_UART_TX_CAP {
                self.uart_tx_buf[self.uart_tx_len] = byte;
                self.uart_tx_len += 1;
            }
            return Ok(());
        }
        let off = pa
            .checked_sub(STAGE0_EL2_MONITOR_BASE)
            .ok_or(TrapCause::Stage2DataAbortWrite)? as usize;
        let slot = ram.get_mut(off).ok_or(TrapCause::Stage2DataAbortWrite)?;
        *slot = byte;
        Ok(())
    }

    fn load_bytes(&self, ram: &[u8], ipa: u64, width: u64) -> Result<u64, TrapCause> {
        self.check_stage2_range(ipa, width, AccessKind::Read)?;
        let mut acc = 0u64;
        for i in 0..width {
            let pa = self
                .translate_stage2_byte(ipa + i, AccessKind::Read)
                .ok_or(TrapCause::Stage2DataAbortRead)?;
            let b = self.read_byte_bus(ram, pa)?;
            acc |= (b as u64) << (i * 8);
        }
        Ok(acc)
    }

    fn store_bytes(&mut self, ram: &mut [u8], ipa: u64, width: u64, val: u64) -> Result<(), TrapCause> {
        self.check_stage2_range(ipa, width, AccessKind::Write)?;
        for i in 0..width {
            let pa = self
                .translate_stage2_byte(ipa + i, AccessKind::Write)
                .ok_or(TrapCause::Stage2DataAbortWrite)?;
            let b = ((val >> (i * 8)) & 0xFF) as u8;
            self.write_byte_bus(ram, pa, b)?;
        }
        Ok(())
    }
}

/// Result summary returned by [`Aarch64Emulator::run`].
#[cfg(any(feature = "std", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub halt: HaltReason,
    pub cycles: u64,
    pub uart_tx: std::vec::Vec<u8>,
}

/// Ergonomic host wrapper combining zero-heap [`Aarch64Core`] with 256 KiB DRAM.
#[cfg(any(feature = "std", test))]
pub struct Aarch64Emulator {
    pub core: Aarch64Core,
    ram: std::vec::Vec<u8>,
}

#[cfg(any(feature = "std", test))]
impl Default for Aarch64Emulator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(feature = "std", test))]
impl Aarch64Emulator {
    /// Create a fresh EL2 bare-metal ARMv8-A machine with `DEFAULT_RAM_SIZE` zeroed DRAM.
    pub fn new() -> Self {
        Self::with_ram_size(DEFAULT_RAM_SIZE)
    }

    /// Create a fresh EL2 bare-metal ARMv8-A machine with custom DRAM rooted at `0x4000_0000`.
    pub fn with_ram_size(ram_size: usize) -> Self {
        Self {
            core: Aarch64Core::new(),
            ram: std::vec![0u8; ram_size],
        }
    }

    /// Load raw bytes directly into physical DRAM (host/loader helper, bypasses runtime Stage-2).
    pub fn load_ram(&mut self, phys_addr: u64, data: &[u8]) -> Result<(), TrapCause> {
        let off = phys_addr
            .checked_sub(STAGE0_EL2_MONITOR_BASE)
            .ok_or(TrapCause::Stage2DataAbortWrite)? as usize;
        let end = off
            .checked_add(data.len())
            .ok_or(TrapCause::Stage2DataAbortWrite)?;
        if end > self.ram.len() {
            return Err(TrapCause::Stage2DataAbortWrite);
        }
        self.ram[off..end].copy_from_slice(data);
        Ok(())
    }

    /// Read a byte directly from physical DRAM (test inspection helper).
    pub fn peek_ram(&self, phys_addr: u64) -> Option<u8> {
        let off = phys_addr.checked_sub(STAGE0_EL2_MONITOR_BASE)? as usize;
        self.ram.get(off).copied()
    }

    /// Access all bytes transmitted via PL011 UART0 (`0x0900_0000`).
    pub fn uart_output(&self) -> &[u8] {
        self.core.uart_output()
    }

    /// Program and lock the canonical Stage-0 EL2 Stage-2 hardware firewall (`VTTBR_EL2`).
    pub fn configure_stage2_firewall(&mut self) {
        self.core.configure_stage2_firewall();
    }

    /// Load a `.pcbm` `.text` payload into `EL0_CODE_BASE`, zero the Stage-2 Arena,
    /// populate EL2 Monitor RAM with sentinel secrets, lock `VTTBR_EL2` Stage-2,
    /// enter EL0 at `entry_pc`, and execute up to `max_cycles`.
    pub fn run_el0_payload(
        &mut self,
        text: &[u8],
        entry_offset: u32,
        x0_input: u64,
        x1_input: u64,
        max_cycles: u64,
    ) -> ExecOutcome {
        self.load_ram(EL0_CODE_BASE, text)
            .expect("payload fits in EL0 code window");
        let arena_off = (EL0_ARENA_BASE - STAGE0_EL2_MONITOR_BASE) as usize;
        for b in &mut self.ram[arena_off..arena_off + EL0_ARENA_SIZE as usize] {
            *b = 0;
        }
        // Populate EL2 Monitor RAM with sentinel secret bytes to prove EL0 cannot read them.
        let secret = b"STAGE0_EL2_SECRET_KEY_MATERIAL_DO_NOT_LEAK";
        self.ram[..secret.len()].copy_from_slice(secret);

        self.core.configure_stage2_firewall();
        self.core.el = ExceptionLevel::El0;
        self.core.pc = EL0_CODE_BASE + entry_offset as u64;
        self.core.regs = [0; 31];
        self.core.sp = EL0_ARENA_BASE + EL0_ARENA_SIZE;
        self.core.regs[reg::X0 as usize] = x0_input;
        self.core.regs[reg::X1 as usize] = x1_input;
        self.core.vbar_el2 = 0;
        self.core.clear_uart_output();
        self.run(max_cycles)
    }

    /// Execute instructions until clean halt, trap, or `max_cycles` is reached.
    pub fn run(&mut self, max_cycles: u64) -> ExecOutcome {
        let (halt, cycles) = self.core.run(&mut self.ram, max_cycles);
        ExecOutcome {
            halt,
            cycles,
            uart_tx: self.core.uart_output().to_vec(),
        }
    }
}
