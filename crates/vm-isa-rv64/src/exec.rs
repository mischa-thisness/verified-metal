//! Cycle-accurate bare-metal RV64IM + hardware-locked NAPOT PMP + NS16550A UART0 emulator.
//!
//! Enforces exact RISC-V Privileged Architecture PMP matching (`OFF`/`TOR`/`NA4`/`NAPOT`),
//! `L=1` lock immutability, W^X (`R`/`W`/`X`) permissions, and privilege separation (`M`/`U`).

#[cfg(any(feature = "std", test))]
extern crate std;

#[cfg(any(feature = "std", test))]
use crate::decode::{Instruction, csr, decode};
#[cfg(any(feature = "std", test))]
use crate::kernel::{
    STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE, UART0_MMIO_BASE, UART0_MMIO_SIZE, UMODE_ARENA_BASE,
    UMODE_ARENA_SIZE, UMODE_CODE_BASE, UMODE_CODE_SIZE,
};

/// PMP configuration bit: Read permission.
pub const PMP_R: u8 = 1 << 0;
/// PMP configuration bit: Write permission.
pub const PMP_W: u8 = 1 << 1;
/// PMP configuration bit: Execute permission.
pub const PMP_X: u8 = 1 << 2;
/// PMP address-matching mode: disabled (`OFF`).
pub const PMP_A_OFF: u8 = 0b00 << 3;
/// PMP address-matching mode: Top-of-Range (`TOR`).
pub const PMP_A_TOR: u8 = 0b01 << 3;
/// PMP address-matching mode: Naturally aligned 4-byte (`NA4`).
pub const PMP_A_NA4: u8 = 0b10 << 3;
/// PMP address-matching mode: Naturally aligned power-of-two (`NAPOT`, >= 8 bytes).
pub const PMP_A_NAPOT: u8 = 0b11 << 3;
/// PMP lock bit: locks entry immutable until reset and enforces `R`/`W`/`X` in M-mode.
pub const PMP_L: u8 = 1 << 7;

/// Catch-all 56-bit physical address space NAPOT mask (`pmpaddr` covering all physical RAM/MMIO).
pub const PMP_NAPOT_ALL: u64 = 0x003F_FFFF_FFFF_FFFF;

/// Default static RAM span starting at `0x8000_0000` (256 KiB covering Monitor + Code + Arena).
pub const DEFAULT_RAM_SIZE: usize = 256 * 1024;

/// Encode a naturally aligned power-of-two region `[base, base + size)` into a RISC-V NAPOT `pmpaddr`.
pub const fn pmp_napot_addr(base: u64, size: u64) -> u64 {
    assert!(size >= 8, "NAPOT PMP region size must be >= 8 bytes");
    assert!(size.is_power_of_two(), "NAPOT PMP region size must be a power of two");
    assert!((base & (size - 1)) == 0, "NAPOT PMP base must be aligned to size");
    (base >> 2) | ((size >> 3) - 1)
}

/// RISC-V privilege modes modeled by the bare-metal emulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivMode {
    User = 0,
    Machine = 3,
}

/// Architectural trap causes (`mcause` values, synchronous exceptions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum TrapCause {
    InstructionAddressMisaligned = 0,
    InstructionAccessFault = 1,
    IllegalInstruction = 2,
    Breakpoint = 3,
    LoadAccessFault = 5,
    StoreAccessFault = 7,
    EnvCallFromUmode = 8,
    EnvCallFromMmode = 11,
}

#[cfg(any(feature = "std", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessKind {
    Read,
    Write,
    Exec,
}

/// Reason execution stopped during [`Rv64Emulator::run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HaltReason {
    /// U-mode executed `ECALL` cleanly (with `mtvec == 0` standalone harness).
    UmodeEcall { syscall_id: u64, exit_code: u64 },
    /// M-mode executed `WFI` cleanly (full Stage-0 monitor halt).
    MmodeWfi,
    /// Synchronous hardware trap (PMP fault, illegal CSR/instruction, misaligned fetch).
    Trap { cause: TrapCause, pc: u64, tval: u64 },
    /// Execution reached the cycle budget before halting.
    CycleBudgetExceeded,
}

/// Result summary returned by [`Rv64Emulator::run`].
#[cfg(any(feature = "std", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub halt: HaltReason,
    pub cycles: u64,
    pub uart_tx: std::vec::Vec<u8>,
}

/// Cycle-accurate RV64IM + Locked-PMP + NS16550A UART0 bare-metal machine.
#[cfg(any(feature = "std", test))]
pub struct Rv64Emulator {
    pub regs: [u64; 32],
    pub pc: u64,
    pub priv_mode: PrivMode,
    pub cycles: u64,

    // Machine-mode CSRs.
    pub mstatus: u64,
    pub mie: u64,
    pub mtvec: u64,
    pub mscratch: u64,
    pub mepc: u64,
    pub mcause: u64,
    pub mtval: u64,
    pub mip: u64,
    pub satp: u64,

    // 8-entry RV64 PMP unit.
    pub pmpcfg0: u64,
    pub pmpaddr: [u64; 8],

    // Static DRAM starting at STAGE0_MONITOR_BASE (0x8000_0000).
    ram: std::vec::Vec<u8>,

    // NS16550A UART0 at 0x1000_0000.
    uart_regs: [u8; 8],
    uart_tx: std::vec::Vec<u8>,
}

#[cfg(any(feature = "std", test))]
impl Rv64Emulator {
    /// Create a fresh M-mode bare-metal RV64IM machine with `DEFAULT_RAM_SIZE` zeroed DRAM.
    pub fn new() -> Self {
        Self::with_ram_size(DEFAULT_RAM_SIZE)
    }

    /// Create a fresh M-mode bare-metal RV64IM machine with custom DRAM size rooted at `0x8000_0000`.
    pub fn with_ram_size(ram_size: usize) -> Self {
        Self {
            regs: [0; 32],
            pc: STAGE0_MONITOR_BASE,
            priv_mode: PrivMode::Machine,
            cycles: 0,
            mstatus: 0,
            mie: 0,
            mtvec: 0,
            mscratch: 0,
            mepc: 0,
            mcause: 0,
            mtval: 0,
            mip: 0,
            satp: 0,
            pmpcfg0: 0,
            pmpaddr: [0; 8],
            ram: std::vec![0u8; ram_size],
            uart_regs: [0; 8],
            uart_tx: std::vec::Vec::new(),
        }
    }

    /// Load raw bytes directly into physical DRAM (host/loader helper, bypasses runtime PMP).
    pub fn load_ram(&mut self, phys_addr: u64, data: &[u8]) -> Result<(), TrapCause> {
        let off = phys_addr
            .checked_sub(STAGE0_MONITOR_BASE)
            .ok_or(TrapCause::StoreAccessFault)? as usize;
        let end = off.checked_add(data.len()).ok_or(TrapCause::StoreAccessFault)?;
        if end > self.ram.len() {
            return Err(TrapCause::StoreAccessFault);
        }
        self.ram[off..end].copy_from_slice(data);
        Ok(())
    }

    /// Read a byte directly from physical DRAM (test inspection helper).
    pub fn peek_ram(&self, phys_addr: u64) -> Option<u8> {
        let off = phys_addr.checked_sub(STAGE0_MONITOR_BASE)? as usize;
        self.ram.get(off).copied()
    }

    /// Access all bytes transmitted via NS16550A UART0 (`0x1000_0000`).
    pub fn uart_output(&self) -> &[u8] {
        &self.uart_tx
    }

    /// Program the canonical Stage-0 hardware-locked NAPOT PMP firewall while in M-mode:
    /// - `pmp0`: Monitor `0x8000_0000..0x8001_0000` (`R=0, W=0, X=0, L=0` -> M-only, U-mode denied)
    /// - `pmp1`: U-mode Code `0x8002_0000..0x8003_0000` (`L=1, R|X`, W^X locked)
    /// - `pmp2`: U-mode Arena `0x8003_0000..0x8004_0000` (`L=1, R|W`, W^X locked)
    /// - `pmp3`: Authorized UART0 `0x1000_0000..0x1000_1000` (`L=1, R|W`, locked)
    /// - `pmp4`: Catch-all deny-all (`R=0, W=0, X=0, L=0` -> U-mode denied everywhere else)
    pub fn configure_stage0_pmp(&mut self) {
        self.write_csr_mmode(
            csr::PMPADDR0,
            pmp_napot_addr(STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE),
        );
        self.write_csr_mmode(
            csr::PMPADDR1,
            pmp_napot_addr(UMODE_CODE_BASE, UMODE_CODE_SIZE),
        );
        self.write_csr_mmode(
            csr::PMPADDR2,
            pmp_napot_addr(UMODE_ARENA_BASE, UMODE_ARENA_SIZE),
        );
        self.write_csr_mmode(
            csr::PMPADDR3,
            pmp_napot_addr(UART0_MMIO_BASE, UART0_MMIO_SIZE),
        );
        self.write_csr_mmode(csr::PMPADDR4, PMP_NAPOT_ALL);

        let cfg0: u64 = (PMP_A_NAPOT as u64)
            | (((PMP_L | PMP_A_NAPOT | PMP_R | PMP_X) as u64) << 8)
            | (((PMP_L | PMP_A_NAPOT | PMP_R | PMP_W) as u64) << 16)
            | (((PMP_L | PMP_A_NAPOT | PMP_R | PMP_W) as u64) << 24)
            | ((PMP_A_NAPOT as u64) << 32);
        self.write_csr_mmode(csr::PMPCFG0, cfg0);
    }

    /// Load a `.pcbm` `.text` payload into `UMODE_CODE_BASE`, zero the Arena, lock PMP,
    /// enter U-mode at `entry_pc`, and run up to `max_cycles`.
    pub fn run_umode_payload(
        &mut self,
        text: &[u8],
        entry_offset: u32,
        a0_input: u64,
        a1_input: u64,
        max_cycles: u64,
    ) -> ExecOutcome {
        self.load_ram(UMODE_CODE_BASE, text)
            .expect("payload fits in U-mode code window");
        // Zero U-mode Arena
        let arena_off = (UMODE_ARENA_BASE - STAGE0_MONITOR_BASE) as usize;
        for b in &mut self.ram[arena_off..arena_off + UMODE_ARENA_SIZE as usize] {
            *b = 0;
        }
        // Populate Monitor RAM with sentinel secret bytes to prove U-mode cannot read them.
        let secret = b"STAGE0_SECRET_KEY_MATERIAL_DO_NOT_LEAK";
        self.ram[..secret.len()].copy_from_slice(secret);

        self.configure_stage0_pmp();
        self.priv_mode = PrivMode::User;
        self.pc = UMODE_CODE_BASE + entry_offset as u64;
        self.regs = [0; 32];
        self.regs[crate::decode::reg::A0 as usize] = a0_input;
        self.regs[crate::decode::reg::A1 as usize] = a1_input;
        self.mtvec = 0;
        self.run(max_cycles)
    }

    /// Execute instructions until clean halt, trap (when `mtvec == 0`), or `max_cycles` is reached.
    pub fn run(&mut self, max_cycles: u64) -> ExecOutcome {
        let start_cycles = self.cycles;
        loop {
            if self.cycles - start_cycles >= max_cycles {
                return ExecOutcome {
                    halt: HaltReason::CycleBudgetExceeded,
                    cycles: self.cycles - start_cycles,
                    uart_tx: self.uart_tx.clone(),
                };
            }
            if let Some(reason) = self.step() {
                return ExecOutcome {
                    halt: reason,
                    cycles: self.cycles - start_cycles,
                    uart_tx: self.uart_tx.clone(),
                };
            }
        }
    }

    /// Execute a single cycle-accurate RV64IM instruction.
    /// Returns `Some(HaltReason)` if execution should terminate.
    pub fn step(&mut self) -> Option<HaltReason> {
        let pc = self.pc;
        self.cycles = self.cycles.wrapping_add(1);

        if (pc & 3) != 0 {
            return self.raise_trap(TrapCause::InstructionAddressMisaligned, pc);
        }

        let word = match self.fetch_u32(pc) {
            Ok(w) => w,
            Err(cause) => return self.raise_trap(cause, pc),
        };

        let inst = match decode(word) {
            Ok(i) => i,
            Err(_) => return self.raise_trap(TrapCause::IllegalInstruction, word as u64),
        };

        let mut next_pc = pc.wrapping_add(4);

        match inst {
            Instruction::Lui { rd, imm } => self.set_reg(rd, (imm as i64) as u64),
            Instruction::Auipc { rd, imm } => {
                self.set_reg(rd, pc.wrapping_add((imm as i64) as u64));
            }
            Instruction::Jal { rd, imm } => {
                self.set_reg(rd, next_pc);
                next_pc = pc.wrapping_add((imm as i64) as u64);
            }
            Instruction::Jalr { rd, rs1, imm } => {
                let target = self.reg(rs1).wrapping_add((imm as i64) as u64) & !1;
                self.set_reg(rd, next_pc);
                next_pc = target;
            }
            Instruction::Beq { rs1, rs2, imm } => {
                if self.reg(rs1) == self.reg(rs2) {
                    next_pc = pc.wrapping_add((imm as i64) as u64);
                }
            }
            Instruction::Bne { rs1, rs2, imm } => {
                if self.reg(rs1) != self.reg(rs2) {
                    next_pc = pc.wrapping_add((imm as i64) as u64);
                }
            }
            Instruction::Blt { rs1, rs2, imm } => {
                if (self.reg(rs1) as i64) < (self.reg(rs2) as i64) {
                    next_pc = pc.wrapping_add((imm as i64) as u64);
                }
            }
            Instruction::Bge { rs1, rs2, imm } => {
                if (self.reg(rs1) as i64) >= (self.reg(rs2) as i64) {
                    next_pc = pc.wrapping_add((imm as i64) as u64);
                }
            }
            Instruction::Bltu { rs1, rs2, imm } => {
                if self.reg(rs1) < self.reg(rs2) {
                    next_pc = pc.wrapping_add((imm as i64) as u64);
                }
            }
            Instruction::Bgeu { rs1, rs2, imm } => {
                if self.reg(rs1) >= self.reg(rs2) {
                    next_pc = pc.wrapping_add((imm as i64) as u64);
                }
            }

            Instruction::Lb { rd, rs1, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                match self.load_bytes(addr, 1) {
                    Ok(v) => self.set_reg(rd, (v as u8 as i8 as i64) as u64),
                    Err(c) => return self.raise_trap(c, addr),
                }
            }
            Instruction::Lh { rd, rs1, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                match self.load_bytes(addr, 2) {
                    Ok(v) => self.set_reg(rd, (v as u16 as i16 as i64) as u64),
                    Err(c) => return self.raise_trap(c, addr),
                }
            }
            Instruction::Lw { rd, rs1, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                match self.load_bytes(addr, 4) {
                    Ok(v) => self.set_reg(rd, (v as u32 as i32 as i64) as u64),
                    Err(c) => return self.raise_trap(c, addr),
                }
            }
            Instruction::Ld { rd, rs1, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                match self.load_bytes(addr, 8) {
                    Ok(v) => self.set_reg(rd, v),
                    Err(c) => return self.raise_trap(c, addr),
                }
            }
            Instruction::Lbu { rd, rs1, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                match self.load_bytes(addr, 1) {
                    Ok(v) => self.set_reg(rd, v & 0xFF),
                    Err(c) => return self.raise_trap(c, addr),
                }
            }
            Instruction::Lhu { rd, rs1, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                match self.load_bytes(addr, 2) {
                    Ok(v) => self.set_reg(rd, v & 0xFFFF),
                    Err(c) => return self.raise_trap(c, addr),
                }
            }
            Instruction::Lwu { rd, rs1, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                match self.load_bytes(addr, 4) {
                    Ok(v) => self.set_reg(rd, v & 0xFFFF_FFFF),
                    Err(c) => return self.raise_trap(c, addr),
                }
            }

            Instruction::Sb { rs1, rs2, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                let val = self.reg(rs2);
                if let Err(c) = self.store_bytes(addr, 1, val) {
                    return self.raise_trap(c, addr);
                }
            }
            Instruction::Sh { rs1, rs2, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                let val = self.reg(rs2);
                if let Err(c) = self.store_bytes(addr, 2, val) {
                    return self.raise_trap(c, addr);
                }
            }
            Instruction::Sw { rs1, rs2, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                let val = self.reg(rs2);
                if let Err(c) = self.store_bytes(addr, 4, val) {
                    return self.raise_trap(c, addr);
                }
            }
            Instruction::Sd { rs1, rs2, imm } => {
                let addr = self.reg(rs1).wrapping_add((imm as i64) as u64);
                let val = self.reg(rs2);
                if let Err(c) = self.store_bytes(addr, 8, val) {
                    return self.raise_trap(c, addr);
                }
            }

            Instruction::Addi { rd, rs1, imm } => {
                self.set_reg(rd, self.reg(rs1).wrapping_add((imm as i64) as u64));
            }
            Instruction::Slti { rd, rs1, imm } => {
                self.set_reg(rd, u64::from((self.reg(rs1) as i64) < (imm as i64)));
            }
            Instruction::Sltiu { rd, rs1, imm } => {
                self.set_reg(rd, u64::from(self.reg(rs1) < ((imm as i64) as u64)));
            }
            Instruction::Xori { rd, rs1, imm } => {
                self.set_reg(rd, self.reg(rs1) ^ ((imm as i64) as u64));
            }
            Instruction::Ori { rd, rs1, imm } => {
                self.set_reg(rd, self.reg(rs1) | ((imm as i64) as u64));
            }
            Instruction::Andi { rd, rs1, imm } => {
                self.set_reg(rd, self.reg(rs1) & ((imm as i64) as u64));
            }
            Instruction::Slli { rd, rs1, shamt } => {
                self.set_reg(rd, self.reg(rs1) << (shamt & 63));
            }
            Instruction::Srli { rd, rs1, shamt } => {
                self.set_reg(rd, self.reg(rs1) >> (shamt & 63));
            }
            Instruction::Srai { rd, rs1, shamt } => {
                self.set_reg(rd, ((self.reg(rs1) as i64) >> (shamt & 63)) as u64);
            }

            Instruction::Add { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1).wrapping_add(self.reg(rs2)));
            }
            Instruction::Sub { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1).wrapping_sub(self.reg(rs2)));
            }
            Instruction::Sll { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1) << (self.reg(rs2) & 63));
            }
            Instruction::Slt { rd, rs1, rs2 } => {
                self.set_reg(rd, u64::from((self.reg(rs1) as i64) < (self.reg(rs2) as i64)));
            }
            Instruction::Sltu { rd, rs1, rs2 } => {
                self.set_reg(rd, u64::from(self.reg(rs1) < self.reg(rs2)));
            }
            Instruction::Xor { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1) ^ self.reg(rs2));
            }
            Instruction::Srl { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1) >> (self.reg(rs2) & 63));
            }
            Instruction::Sra { rd, rs1, rs2 } => {
                self.set_reg(rd, ((self.reg(rs1) as i64) >> (self.reg(rs2) & 63)) as u64);
            }
            Instruction::Or { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1) | self.reg(rs2));
            }
            Instruction::And { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1) & self.reg(rs2));
            }
            Instruction::Mul { rd, rs1, rs2 } => {
                self.set_reg(rd, self.reg(rs1).wrapping_mul(self.reg(rs2)));
            }
            Instruction::Mulhu { rd, rs1, rs2 } => {
                let prod = (self.reg(rs1) as u128) * (self.reg(rs2) as u128);
                self.set_reg(rd, (prod >> 64) as u64);
            }

            Instruction::Addiw { rd, rs1, imm } => {
                let res = self.reg(rs1).wrapping_add((imm as i64) as u64) as i32;
                self.set_reg(rd, (res as i64) as u64);
            }
            Instruction::Addw { rd, rs1, rs2 } => {
                let res = self.reg(rs1).wrapping_add(self.reg(rs2)) as i32;
                self.set_reg(rd, (res as i64) as u64);
            }

            Instruction::Fence | Instruction::FenceI => {}

            Instruction::Csrrw { rd, rs1, csr: addr } => {
                if !self.csr_accessible(addr) {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64);
                }
                let src = self.reg(rs1);
                let old = self.read_csr_mmode(addr);
                self.write_csr_mmode(addr, src);
                self.set_reg(rd, old);
            }
            Instruction::Csrrs { rd, rs1, csr: addr } => {
                if !self.csr_accessible(addr) {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64);
                }
                let mask = self.reg(rs1);
                let old = self.read_csr_mmode(addr);
                if rs1 != 0 {
                    self.write_csr_mmode(addr, old | mask);
                }
                self.set_reg(rd, old);
            }
            Instruction::Csrrc { rd, rs1, csr: addr } => {
                if !self.csr_accessible(addr) {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64);
                }
                let mask = self.reg(rs1);
                let old = self.read_csr_mmode(addr);
                if rs1 != 0 {
                    self.write_csr_mmode(addr, old & !mask);
                }
                self.set_reg(rd, old);
            }
            Instruction::Csrrwi { rd, zimm, csr: addr } => {
                if !self.csr_accessible(addr) {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64);
                }
                let old = self.read_csr_mmode(addr);
                self.write_csr_mmode(addr, zimm as u64);
                self.set_reg(rd, old);
            }

            Instruction::Ecall => {
                let cause = match self.priv_mode {
                    PrivMode::User => TrapCause::EnvCallFromUmode,
                    PrivMode::Machine => TrapCause::EnvCallFromMmode,
                };
                return self.raise_trap(cause, 0);
            }
            Instruction::Ebreak => {
                return self.raise_trap(TrapCause::Breakpoint, pc);
            }
            Instruction::Mret => {
                if self.priv_mode != PrivMode::Machine {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64);
                }
                let mpp = (self.mstatus >> 11) & 0b11;
                self.priv_mode = if mpp == 3 {
                    PrivMode::Machine
                } else {
                    PrivMode::User
                };
                let mpie = (self.mstatus >> 7) & 1;
                // Set MIE = MPIE, MPIE = 1, MPP = U(0)
                self.mstatus &= !((1 << 3) | (1 << 7) | (0b11 << 11));
                self.mstatus |= (mpie << 3) | (1 << 7);
                next_pc = self.mepc;
            }
            Instruction::Wfi => {
                if self.priv_mode != PrivMode::Machine {
                    return self.raise_trap(TrapCause::IllegalInstruction, word as u64);
                }
                self.pc = next_pc;
                self.regs[0] = 0;
                return Some(HaltReason::MmodeWfi);
            }
        }

        self.pc = next_pc;
        self.regs[0] = 0;
        None
    }

    #[inline]
    fn reg(&self, idx: u8) -> u64 {
        self.regs[(idx & 0x1F) as usize]
    }

    #[inline]
    fn set_reg(&mut self, idx: u8, val: u64) {
        let i = (idx & 0x1F) as usize;
        if i != 0 {
            self.regs[i] = val;
        }
    }

    fn raise_trap(&mut self, cause: TrapCause, tval: u64) -> Option<HaltReason> {
        let pc = self.pc;
        if self.mtvec == 0 {
            if cause == TrapCause::EnvCallFromUmode {
                return Some(HaltReason::UmodeEcall {
                    syscall_id: self.reg(crate::decode::reg::A7),
                    exit_code: self.reg(crate::decode::reg::A0),
                });
            }
            return Some(HaltReason::Trap { cause, pc, tval });
        }

        self.mepc = pc;
        self.mcause = cause as u64;
        self.mtval = tval;
        let old_mie = (self.mstatus >> 3) & 1;
        let prev_priv = self.priv_mode as u64;
        self.mstatus &= !((1 << 3) | (1 << 7) | (0b11 << 11));
        self.mstatus |= (old_mie << 7) | ((prev_priv & 0b11) << 11);
        self.priv_mode = PrivMode::Machine;
        self.pc = self.mtvec & !0b11;
        None
    }

    fn csr_accessible(&self, addr: u16) -> bool {
        let min_priv = (addr >> 8) & 0b11;
        match self.priv_mode {
            PrivMode::Machine => true,
            PrivMode::User => min_priv == 0,
        }
    }

    /// Read a CSR (M-mode view).
    pub fn read_csr_mmode(&self, addr: u16) -> u64 {
        match addr {
            csr::MSTATUS => self.mstatus,
            csr::MIE => self.mie,
            csr::MTVEC => self.mtvec,
            csr::MSCRATCH => self.mscratch,
            csr::MEPC => self.mepc,
            csr::MCAUSE => self.mcause,
            csr::MTVAL => self.mtval,
            csr::MIP => self.mip,
            csr::SATP => self.satp,
            csr::MCYCLE => self.cycles,
            csr::PMPCFG0 => self.pmpcfg0,
            csr::PMPADDR0..=csr::PMPADDR7 => self.pmpaddr[(addr - csr::PMPADDR0) as usize],
            _ => 0,
        }
    }

    /// Write a CSR while enforcing hardware `L=1` PMP lock immutability.
    pub fn write_csr_mmode(&mut self, addr: u16, val: u64) {
        match addr {
            csr::MSTATUS => self.mstatus = val,
            csr::MIE => self.mie = val,
            csr::MTVEC => self.mtvec = val,
            csr::MSCRATCH => self.mscratch = val,
            csr::MEPC => self.mepc = val,
            csr::MCAUSE => self.mcause = val,
            csr::MTVAL => self.mtval = val,
            csr::MIP => self.mip = val,
            csr::SATP => self.satp = val,
            csr::PMPCFG0 => {
                let mut next = self.pmpcfg0;
                for i in 0..8 {
                    let shift = i * 8;
                    let old_cfg = ((self.pmpcfg0 >> shift) & 0xFF) as u8;
                    // Hardware L=1 lock: entry is permanently immutable until reset!
                    if (old_cfg & PMP_L) != 0 {
                        continue;
                    }
                    let mut new_cfg = ((val >> shift) & 0xFF) as u8;
                    // Reserved R=0, W=1 combination is cleared per RISC-V spec.
                    if (new_cfg & (PMP_R | PMP_W)) == PMP_W {
                        new_cfg &= !PMP_W;
                    }
                    // Clear reserved bits 6:5.
                    new_cfg &= !(0b11 << 5);
                    next = (next & !(0xFFu64 << shift)) | ((new_cfg as u64) << shift);
                }
                self.pmpcfg0 = next;
            }
            csr::PMPADDR0..=csr::PMPADDR7 => {
                let idx = (addr - csr::PMPADDR0) as usize;
                let cfg = ((self.pmpcfg0 >> (idx * 8)) & 0xFF) as u8;
                if (cfg & PMP_L) != 0 {
                    return;
                }
                if idx + 1 < 8 {
                    let next_cfg = ((self.pmpcfg0 >> ((idx + 1) * 8)) & 0xFF) as u8;
                    if (next_cfg & PMP_L) != 0 && (next_cfg & (0b11 << 3)) == PMP_A_TOR {
                        return;
                    }
                }
                self.pmpaddr[idx] = val;
            }
            _ => {}
        }
    }

    fn pmp_entry_matches(&self, idx: usize, cfg: u8, byte_addr: u64) -> bool {
        let mode = cfg & (0b11 << 3);
        let addr_reg = self.pmpaddr[idx];
        match mode {
            PMP_A_OFF => false,
            PMP_A_TOR => {
                let lo = if idx == 0 {
                    0
                } else {
                    self.pmpaddr[idx - 1].saturating_mul(4)
                };
                let hi = addr_reg.saturating_mul(4);
                byte_addr >= lo && byte_addr < hi
            }
            PMP_A_NA4 => {
                let base = addr_reg.wrapping_shl(2);
                byte_addr >= base && byte_addr < base.saturating_add(4)
            }
            PMP_A_NAPOT => {
                let trailing = addr_reg.trailing_ones();
                if trailing >= 61 {
                    return true;
                }
                let size = 1u64 << (trailing + 3);
                let mask = if trailing == 0 {
                    !0u64
                } else {
                    !((1u64 << trailing) - 1)
                };
                let base = (addr_reg & mask).wrapping_shl(2);
                byte_addr >= base && byte_addr < base.saturating_add(size)
            }
            _ => false,
        }
    }

    fn check_pmp_byte(&self, byte_addr: u64, kind: AccessKind) -> bool {
        for idx in 0..8 {
            let cfg = ((self.pmpcfg0 >> (idx * 8)) & 0xFF) as u8;
            if self.pmp_entry_matches(idx, cfg, byte_addr) {
                if self.priv_mode == PrivMode::Machine && (cfg & PMP_L) == 0 {
                    return true;
                }
                let need = match kind {
                    AccessKind::Read => PMP_R,
                    AccessKind::Write => PMP_W,
                    AccessKind::Exec => PMP_X,
                };
                return (cfg & need) != 0;
            }
        }
        // Default policy when no PMP entry matches: M-mode allowed, U-mode denied.
        self.priv_mode == PrivMode::Machine
    }

    fn check_pmp_range(&self, addr: u64, width: u64, kind: AccessKind) -> Result<(), TrapCause> {
        let fault = match kind {
            AccessKind::Read => TrapCause::LoadAccessFault,
            AccessKind::Write => TrapCause::StoreAccessFault,
            AccessKind::Exec => TrapCause::InstructionAccessFault,
        };
        let _end = addr.checked_add(width - 1).ok_or(fault)?;
        for off in 0..width {
            if !self.check_pmp_byte(addr + off, kind) {
                return Err(fault);
            }
        }
        Ok(())
    }

    fn fetch_u32(&self, pc: u64) -> Result<u32, TrapCause> {
        self.check_pmp_range(pc, 4, AccessKind::Exec)?;
        let off = pc
            .checked_sub(STAGE0_MONITOR_BASE)
            .ok_or(TrapCause::InstructionAccessFault)? as usize;
        if off + 4 > self.ram.len() {
            return Err(TrapCause::InstructionAccessFault);
        }
        Ok(u32::from_le_bytes([
            self.ram[off],
            self.ram[off + 1],
            self.ram[off + 2],
            self.ram[off + 3],
        ]))
    }

    fn read_byte_bus(&self, addr: u64) -> Result<u8, TrapCause> {
        if addr >= UART0_MMIO_BASE && addr < UART0_MMIO_BASE + UART0_MMIO_SIZE {
            let reg_off = (addr - UART0_MMIO_BASE) as usize;
            return Ok(match reg_off {
                5 => 0x60, // LSR: THRE | TEMT (TX FIFO always ready)
                0..=7 => self.uart_regs[reg_off],
                _ => 0,
            });
        }
        let off = addr
            .checked_sub(STAGE0_MONITOR_BASE)
            .ok_or(TrapCause::LoadAccessFault)? as usize;
        self.ram.get(off).copied().ok_or(TrapCause::LoadAccessFault)
    }

    fn write_byte_bus(&mut self, addr: u64, byte: u8) -> Result<(), TrapCause> {
        if addr >= UART0_MMIO_BASE && addr < UART0_MMIO_BASE + UART0_MMIO_SIZE {
            let reg_off = (addr - UART0_MMIO_BASE) as usize;
            if reg_off == 0 {
                self.uart_tx.push(byte);
            } else if reg_off < 8 {
                self.uart_regs[reg_off] = byte;
            }
            return Ok(());
        }
        let off = addr
            .checked_sub(STAGE0_MONITOR_BASE)
            .ok_or(TrapCause::StoreAccessFault)? as usize;
        let slot = self.ram.get_mut(off).ok_or(TrapCause::StoreAccessFault)?;
        *slot = byte;
        Ok(())
    }

    fn load_bytes(&self, addr: u64, width: u64) -> Result<u64, TrapCause> {
        self.check_pmp_range(addr, width, AccessKind::Read)?;
        let mut out = 0u64;
        for i in 0..width {
            let b = self.read_byte_bus(addr + i)?;
            out |= (b as u64) << (i * 8);
        }
        Ok(out)
    }

    fn store_bytes(&mut self, addr: u64, width: u64, val: u64) -> Result<(), TrapCause> {
        self.check_pmp_range(addr, width, AccessKind::Write)?;
        for i in 0..width {
            let b = ((val >> (i * 8)) & 0xFF) as u8;
            self.write_byte_bus(addr + i, b)?;
        }
        Ok(())
    }
}

#[cfg(any(feature = "std", test))]
impl Default for Rv64Emulator {
    fn default() -> Self {
        Self::new()
    }
}
