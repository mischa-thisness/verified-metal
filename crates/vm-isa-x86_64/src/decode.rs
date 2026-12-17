#![forbid(unsafe_code)]

//! Clean-room x86-64 fixed-subset instruction decoder & encoder (`#![no_std]`, `const fn`).
//!
//! Uses authentic Intel 64 SDM variable-length byte encodings (`REX`, `ModR/M`, `SIB`,
//! `0F` two-byte opcodes, `disp32`, `imm8`/`imm32`/`imm64`) with deterministic zero-heap
//! decoding and roundtrip-exact `const fn` encoding into [`EncodedInsn`].

/// Maximum architectural x86-64 instruction byte length (Intel SDM Vol. 2A).
pub const MAX_INSN_LEN: usize = 15;

/// Canonical x86-64 64-bit general-purpose register indices (`0..=15`).
pub mod reg {
    pub const RAX: u8 = 0;
    pub const RCX: u8 = 1;
    pub const RDX: u8 = 2;
    pub const RBX: u8 = 3;
    pub const RSP: u8 = 4;
    pub const RBP: u8 = 5;
    pub const RSI: u8 = 6;
    pub const RDI: u8 = 7;
    pub const R8: u8 = 8;
    pub const R9: u8 = 9;
    pub const R10: u8 = 10;
    pub const R11: u8 = 11;
    pub const R12: u8 = 12;
    pub const R13: u8 = 13;
    pub const R14: u8 = 14;
    pub const R15: u8 = 15;
}

/// Architectural x86-64 4-bit condition codes (`cc` in `0F 40+cc` `CMOVcc` and `0F 80+cc` `Jcc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cond {
    O = 0x0,
    No = 0x1,
    /// Unsigned `<` (`CF == 1`, `B`/`NAE`/`C`).
    B = 0x2,
    /// Unsigned `>=` (`CF == 0`, `AE`/`NB`/`NC`).
    Ae = 0x3,
    /// Equal (`ZF == 1`, `E`/`Z`).
    E = 0x4,
    /// Not equal (`ZF == 0`, `NE`/`NZ`).
    Ne = 0x5,
    /// Unsigned `<=` (`CF == 1 || ZF == 1`, `BE`/`NA`).
    Be = 0x6,
    /// Unsigned `>` (`CF == 0 && ZF == 0`, `A`/`NBE`).
    A = 0x7,
    S = 0x8,
    Ns = 0x9,
    P = 0xA,
    Np = 0xB,
    /// Signed `<` (`SF != OF`).
    L = 0xC,
    /// Signed `>=` (`SF == OF`).
    Ge = 0xD,
    /// Signed `<=` (`ZF == 1 || SF != OF`).
    Le = 0xE,
    /// Signed `>` (`ZF == 0 && SF == OF`).
    G = 0xF,
}

impl Cond {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw & 0x0F {
            0x0 => Some(Self::O),
            0x1 => Some(Self::No),
            0x2 => Some(Self::B),
            0x3 => Some(Self::Ae),
            0x4 => Some(Self::E),
            0x5 => Some(Self::Ne),
            0x6 => Some(Self::Be),
            0x7 => Some(Self::A),
            0x8 => Some(Self::S),
            0x9 => Some(Self::Ns),
            0xA => Some(Self::P),
            0xB => Some(Self::Np),
            0xC => Some(Self::L),
            0xD => Some(Self::Ge),
            0xE => Some(Self::Le),
            0xF => Some(Self::G),
            _ => None,
        }
    }

    #[inline]
    pub const fn invert(self) -> Self {
        match (self as u8) ^ 1 {
            0x0 => Self::O,
            0x1 => Self::No,
            0x2 => Self::B,
            0x3 => Self::Ae,
            0x4 => Self::E,
            0x5 => Self::Ne,
            0x6 => Self::Be,
            0x7 => Self::A,
            0x8 => Self::S,
            0x9 => Self::Ns,
            0xA => Self::P,
            0xB => Self::Np,
            0xC => Self::L,
            0xD => Self::Ge,
            0xE => Self::Le,
            _ => Self::G,
        }
    }
}

/// Clean-room x86-64 fixed-subset instruction IR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    // Data movement & constant-time conditional select
    MovReg { dst: u8, src: u8 },
    MovImm64 { dst: u8, imm: u64 },
    MovImm32 { dst: u8, imm: i32 },
    Cmov { cond: Cond, dst: u8, src: u8 },

    // 64-bit ALU & comparison
    AddReg { dst: u8, src: u8 },
    AddImm { dst: u8, imm: i32 },
    SubReg { dst: u8, src: u8 },
    SubImm { dst: u8, imm: i32 },
    XorReg { dst: u8, src: u8 },
    XorImm { dst: u8, imm: i32 },
    AndReg { dst: u8, src: u8 },
    AndImm { dst: u8, imm: i32 },
    OrReg { dst: u8, src: u8 },
    ShlImm { dst: u8, shift: u8 },
    ShrImm { dst: u8, shift: u8 },
    CmpReg { lhs: u8, rhs: u8 },
    CmpImm { lhs: u8, imm: i32 },

    // Memory / MMIO / VT-d DMA descriptor loads & stores (`[base + disp32]`)
    Load8 { dst: u8, base: u8, disp: i32 },
    Load32 { dst: u8, base: u8, disp: i32 },
    Load64 { dst: u8, base: u8, disp: i32 },
    Store8 { base: u8, disp: i32, src: u8 },
    Store32 { base: u8, disp: i32, src: u8 },
    Store64 { base: u8, disp: i32, src: u8 },

    // Speculation & memory ordering fences
    Nop,
    Lfence,
    Mfence,

    // Control flow & hypervisor exit
    JmpRel32 { rel: i32 },
    JccRel32 { cond: Cond, rel: i32 },
    JmpReg { target: u8 },
    Ret,
    Hlt,
    Vmcall,

    // Denied privileged / timing-channel instructions (decoded explicitly for fail-closed traps)
    Rdtsc,
    Rdmsr,
    Wrmsr,
    MovFromCr { dst: u8, cr: u8 },
    MovToCr { cr: u8, src: u8 },
    Cli,
    Sti,
    Invd,
    Vmlaunch,
    Vmxoff,
}

impl Instruction {
    /// Returns `true` if this instruction is privileged, modifies VMX/control state,
    /// or exposes a non-constant-time timing side channel (`RDTSC`).
    #[inline]
    pub const fn is_privileged_or_timing(self) -> bool {
        matches!(
            self,
            Self::Rdtsc
                | Self::Rdmsr
                | Self::Wrmsr
                | Self::MovFromCr { .. }
                | Self::MovToCr { .. }
                | Self::Cli
                | Self::Sti
                | Self::Invd
                | Self::Vmlaunch
                | Self::Vmxoff
        )
    }
}

/// Fixed-capacity encoded x86-64 instruction buffer (`#![no_std]`, `const fn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodedInsn {
    pub bytes: [u8; MAX_INSN_LEN],
    pub len: u8,
}

impl EncodedInsn {
    #[inline]
    pub const fn as_slice(&self) -> &[u8] {
        // Safe slice view via split_at in const/non-const
        self.bytes.split_at(self.len as usize).0
    }
}

/// Errors produced when decoding or encoding an x86-64 instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    UnsupportedOpcode(u8),
    UnsupportedTwoByteOpcode(u8),
    UnsupportedModRm(u8),
    InvalidRegister(u8),
    InvalidControlRegister(u8),
}

#[inline]
const fn rex(w: bool, r: u8, x: bool, b: u8) -> u8 {
    0x40
        | ((w as u8) << 3)
        | (((r >> 3) & 1) << 2)
        | ((x as u8) << 1)
        | ((b >> 3) & 1)
}

#[inline]
const fn modrm(m: u8, reg_field: u8, rm_field: u8) -> u8 {
    ((m & 0b11) << 6) | ((reg_field & 0b111) << 3) | (rm_field & 0b111)
}

#[inline]
const fn push_byte(buf: &mut [u8; MAX_INSN_LEN], len: &mut u8, b: u8) {
    buf[*len as usize] = b;
    *len += 1;
}

#[inline]
const fn push_i32(buf: &mut [u8; MAX_INSN_LEN], len: &mut u8, v: i32) {
    let le = v.to_le_bytes();
    push_byte(buf, len, le[0]);
    push_byte(buf, len, le[1]);
    push_byte(buf, len, le[2]);
    push_byte(buf, len, le[3]);
}

#[inline]
const fn push_u64(buf: &mut [u8; MAX_INSN_LEN], len: &mut u8, v: u64) {
    let le = v.to_le_bytes();
    let mut i = 0;
    while i < 8 {
        push_byte(buf, len, le[i]);
        i += 1;
    }
}

/// Emit canonical ModR/M (+ mandatory SIB for RSP/R12) + `disp32` for `[base + disp32]`.
#[inline]
const fn push_mem_disp32(buf: &mut [u8; MAX_INSN_LEN], len: &mut u8, reg_field: u8, base: u8, disp: i32) {
    // Always use mod=10 (`[base + disp32]`) for uniform, unambiguous encoding even for RBP/R13.
    push_byte(buf, len, modrm(0b10, reg_field, base));
    if (base & 0b111) == 4 {
        // SIB: scale=00, index=100 (none), base=100 (RSP/R12)
        push_byte(buf, len, 0x24);
    }
    push_i32(buf, len, disp);
}

/// Encode an [`Instruction`] into authentic x86-64 bytes in a `const fn` context.
///
/// Panics at compile time if a register index exceeds `15` or a control register exceeds `8`.
pub const fn encode_const(inst: Instruction) -> EncodedInsn {
    match encode(inst) {
        Ok(enc) => enc,
        Err(_) => panic!("invalid x86_64 instruction operand"),
    }
}

/// Encode an [`Instruction`] into authentic Intel 64 SDM x86-64 machine bytes.
pub const fn encode(inst: Instruction) -> Result<EncodedInsn, DecodeError> {
    let mut bytes = [0u8; MAX_INSN_LEN];
    let mut len = 0u8;

    match inst {
        Instruction::MovReg { dst, src } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            push_byte(&mut bytes, &mut len, rex(true, src, false, dst));
            push_byte(&mut bytes, &mut len, 0x89);
            push_byte(&mut bytes, &mut len, modrm(0b11, src, dst));
        }
        Instruction::MovImm64 { dst, imm } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0xB8 | (dst & 0b111));
            push_u64(&mut bytes, &mut len, imm);
        }
        Instruction::MovImm32 { dst, imm } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0xC7);
            push_byte(&mut bytes, &mut len, modrm(0b11, 0, dst));
            push_i32(&mut bytes, &mut len, imm);
        }
        Instruction::Cmov { cond, dst, src } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            push_byte(&mut bytes, &mut len, rex(true, dst, false, src));
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x40 | (cond as u8));
            push_byte(&mut bytes, &mut len, modrm(0b11, dst, src));
        }
        Instruction::AddReg { dst, src } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            push_byte(&mut bytes, &mut len, rex(true, src, false, dst));
            push_byte(&mut bytes, &mut len, 0x01);
            push_byte(&mut bytes, &mut len, modrm(0b11, src, dst));
        }
        Instruction::AddImm { dst, imm } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0x81);
            push_byte(&mut bytes, &mut len, modrm(0b11, 0, dst));
            push_i32(&mut bytes, &mut len, imm);
        }
        Instruction::SubReg { dst, src } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            push_byte(&mut bytes, &mut len, rex(true, src, false, dst));
            push_byte(&mut bytes, &mut len, 0x29);
            push_byte(&mut bytes, &mut len, modrm(0b11, src, dst));
        }
        Instruction::SubImm { dst, imm } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0x81);
            push_byte(&mut bytes, &mut len, modrm(0b11, 5, dst));
            push_i32(&mut bytes, &mut len, imm);
        }
        Instruction::XorReg { dst, src } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            push_byte(&mut bytes, &mut len, rex(true, src, false, dst));
            push_byte(&mut bytes, &mut len, 0x31);
            push_byte(&mut bytes, &mut len, modrm(0b11, src, dst));
        }
        Instruction::XorImm { dst, imm } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0x81);
            push_byte(&mut bytes, &mut len, modrm(0b11, 6, dst));
            push_i32(&mut bytes, &mut len, imm);
        }
        Instruction::AndReg { dst, src } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            push_byte(&mut bytes, &mut len, rex(true, src, false, dst));
            push_byte(&mut bytes, &mut len, 0x21);
            push_byte(&mut bytes, &mut len, modrm(0b11, src, dst));
        }
        Instruction::AndImm { dst, imm } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0x81);
            push_byte(&mut bytes, &mut len, modrm(0b11, 4, dst));
            push_i32(&mut bytes, &mut len, imm);
        }
        Instruction::OrReg { dst, src } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            push_byte(&mut bytes, &mut len, rex(true, src, false, dst));
            push_byte(&mut bytes, &mut len, 0x09);
            push_byte(&mut bytes, &mut len, modrm(0b11, src, dst));
        }
        Instruction::ShlImm { dst, shift } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0xC1);
            push_byte(&mut bytes, &mut len, modrm(0b11, 4, dst));
            push_byte(&mut bytes, &mut len, shift & 63);
        }
        Instruction::ShrImm { dst, shift } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, dst));
            push_byte(&mut bytes, &mut len, 0xC1);
            push_byte(&mut bytes, &mut len, modrm(0b11, 5, dst));
            push_byte(&mut bytes, &mut len, shift & 63);
        }
        Instruction::CmpReg { lhs, rhs } => {
            if lhs > 15 {
                return Err(DecodeError::InvalidRegister(lhs));
            }
            if rhs > 15 {
                return Err(DecodeError::InvalidRegister(rhs));
            }
            push_byte(&mut bytes, &mut len, rex(true, rhs, false, lhs));
            push_byte(&mut bytes, &mut len, 0x39);
            push_byte(&mut bytes, &mut len, modrm(0b11, rhs, lhs));
        }
        Instruction::CmpImm { lhs, imm } => {
            if lhs > 15 {
                return Err(DecodeError::InvalidRegister(lhs));
            }
            push_byte(&mut bytes, &mut len, rex(true, 0, false, lhs));
            push_byte(&mut bytes, &mut len, 0x81);
            push_byte(&mut bytes, &mut len, modrm(0b11, 7, lhs));
            push_i32(&mut bytes, &mut len, imm);
        }
        Instruction::Load8 { dst, base, disp } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if base > 15 {
                return Err(DecodeError::InvalidRegister(base));
            }
            push_byte(&mut bytes, &mut len, rex(true, dst, false, base));
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0xB6);
            push_mem_disp32(&mut bytes, &mut len, dst, base, disp);
        }
        Instruction::Load32 { dst, base, disp } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if base > 15 {
                return Err(DecodeError::InvalidRegister(base));
            }
            // Explicit REX (W=0) makes 32-bit zero-extending load uniform across R0..R15.
            push_byte(&mut bytes, &mut len, rex(false, dst, false, base));
            push_byte(&mut bytes, &mut len, 0x8B);
            push_mem_disp32(&mut bytes, &mut len, dst, base, disp);
        }
        Instruction::Load64 { dst, base, disp } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if base > 15 {
                return Err(DecodeError::InvalidRegister(base));
            }
            push_byte(&mut bytes, &mut len, rex(true, dst, false, base));
            push_byte(&mut bytes, &mut len, 0x8B);
            push_mem_disp32(&mut bytes, &mut len, dst, base, disp);
        }
        Instruction::Store8 { base, disp, src } => {
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            if base > 15 {
                return Err(DecodeError::InvalidRegister(base));
            }
            // Explicit REX (W=0) enables uniform low-byte addressing (SIL/DIL/SPL/BPL/R8B..R15B).
            push_byte(&mut bytes, &mut len, rex(false, src, false, base));
            push_byte(&mut bytes, &mut len, 0x88);
            push_mem_disp32(&mut bytes, &mut len, src, base, disp);
        }
        Instruction::Store32 { base, disp, src } => {
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            if base > 15 {
                return Err(DecodeError::InvalidRegister(base));
            }
            push_byte(&mut bytes, &mut len, rex(false, src, false, base));
            push_byte(&mut bytes, &mut len, 0x89);
            push_mem_disp32(&mut bytes, &mut len, src, base, disp);
        }
        Instruction::Store64 { base, disp, src } => {
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            if base > 15 {
                return Err(DecodeError::InvalidRegister(base));
            }
            push_byte(&mut bytes, &mut len, rex(true, src, false, base));
            push_byte(&mut bytes, &mut len, 0x89);
            push_mem_disp32(&mut bytes, &mut len, src, base, disp);
        }
        Instruction::Nop => {
            push_byte(&mut bytes, &mut len, 0x90);
        }
        Instruction::Lfence => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0xAE);
            push_byte(&mut bytes, &mut len, 0xE8);
        }
        Instruction::Mfence => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0xAE);
            push_byte(&mut bytes, &mut len, 0xF0);
        }
        Instruction::JmpRel32 { rel } => {
            push_byte(&mut bytes, &mut len, 0xE9);
            push_i32(&mut bytes, &mut len, rel);
        }
        Instruction::JccRel32 { cond, rel } => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x80 | (cond as u8));
            push_i32(&mut bytes, &mut len, rel);
        }
        Instruction::JmpReg { target } => {
            if target > 15 {
                return Err(DecodeError::InvalidRegister(target));
            }
            push_byte(&mut bytes, &mut len, rex(false, 0, false, target));
            push_byte(&mut bytes, &mut len, 0xFF);
            push_byte(&mut bytes, &mut len, modrm(0b11, 4, target));
        }
        Instruction::Ret => {
            push_byte(&mut bytes, &mut len, 0xC3);
        }
        Instruction::Hlt => {
            push_byte(&mut bytes, &mut len, 0xF4);
        }
        Instruction::Vmcall => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x01);
            push_byte(&mut bytes, &mut len, 0xC1);
        }
        Instruction::Rdtsc => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x31);
        }
        Instruction::Rdmsr => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x32);
        }
        Instruction::Wrmsr => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x30);
        }
        Instruction::MovFromCr { dst, cr } => {
            if dst > 15 {
                return Err(DecodeError::InvalidRegister(dst));
            }
            if cr > 8 {
                return Err(DecodeError::InvalidControlRegister(cr));
            }
            push_byte(&mut bytes, &mut len, rex(false, cr, false, dst));
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x20);
            push_byte(&mut bytes, &mut len, modrm(0b11, cr, dst));
        }
        Instruction::MovToCr { cr, src } => {
            if src > 15 {
                return Err(DecodeError::InvalidRegister(src));
            }
            if cr > 8 {
                return Err(DecodeError::InvalidControlRegister(cr));
            }
            push_byte(&mut bytes, &mut len, rex(false, cr, false, src));
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x22);
            push_byte(&mut bytes, &mut len, modrm(0b11, cr, src));
        }
        Instruction::Cli => {
            push_byte(&mut bytes, &mut len, 0xFA);
        }
        Instruction::Sti => {
            push_byte(&mut bytes, &mut len, 0xFB);
        }
        Instruction::Invd => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x08);
        }
        Instruction::Vmlaunch => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x01);
            push_byte(&mut bytes, &mut len, 0xC2);
        }
        Instruction::Vmxoff => {
            push_byte(&mut bytes, &mut len, 0x0F);
            push_byte(&mut bytes, &mut len, 0x01);
            push_byte(&mut bytes, &mut len, 0xC4);
        }
    }

    Ok(EncodedInsn { bytes, len })
}

#[inline]
const fn read_i32(slice: &[u8], off: usize) -> Result<i32, DecodeError> {
    if off + 4 > slice.len() {
        return Err(DecodeError::Truncated);
    }
    Ok(i32::from_le_bytes([
        slice[off],
        slice[off + 1],
        slice[off + 2],
        slice[off + 3],
    ]))
}

#[inline]
const fn read_u64(slice: &[u8], off: usize) -> Result<u64, DecodeError> {
    if off + 8 > slice.len() {
        return Err(DecodeError::Truncated);
    }
    Ok(u64::from_le_bytes([
        slice[off],
        slice[off + 1],
        slice[off + 2],
        slice[off + 3],
        slice[off + 4],
        slice[off + 5],
        slice[off + 6],
        slice[off + 7],
    ]))
}

/// Decode ModR/M memory operand `[base + disp]` (supporting mod 00/01/10 and SIB for RSP/R12).
/// Returns `(reg_field, base_reg, disp32, next_pos)`.
const fn decode_mem_modrm(
    bytes: &[u8],
    pos: usize,
    rex_r: u8,
    rex_b: u8,
) -> Result<(u8, u8, i32, usize), DecodeError> {
    if pos >= bytes.len() {
        return Err(DecodeError::Truncated);
    }
    let mrm = bytes[pos];
    let m = (mrm >> 6) & 0b11;
    let reg_field = ((mrm >> 3) & 0b111) | (rex_r << 3);
    let rm_low = mrm & 0b111;
    let mut cur = pos + 1;

    if m == 0b11 {
        return Err(DecodeError::UnsupportedModRm(mrm));
    }

    let base_low = if rm_low == 4 {
        // SIB byte required
        if cur >= bytes.len() {
            return Err(DecodeError::Truncated);
        }
        let sib = bytes[cur];
        cur += 1;
        // Clean-room fixed subset accepts scale=0, index=4 (none), base=4 (RSP/R12)
        if (sib >> 3) != 0b00_100 {
            return Err(DecodeError::UnsupportedModRm(sib));
        }
        sib & 0b111
    } else {
        rm_low
    };
    let base = base_low | (rex_b << 3);

    match m {
        0b00 => {
            if rm_low == 5 {
                // RIP-relative addressing excluded from fixed clean-room subset
                return Err(DecodeError::UnsupportedModRm(mrm));
            }
            Ok((reg_field, base, 0, cur))
        }
        0b01 => {
            if cur >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let d8 = bytes[cur] as i8 as i32;
            Ok((reg_field, base, d8, cur + 1))
        }
        0b10 => {
            let d32 = match read_i32(bytes, cur) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok((reg_field, base, d32, cur + 4))
        }
        _ => Err(DecodeError::UnsupportedModRm(mrm)),
    }
}

/// Decode a single x86-64 instruction from the front of `bytes`.
///
/// Returns `Ok((instruction, byte_length))` on success, or an explicit [`DecodeError`].
pub const fn decode(bytes: &[u8]) -> Result<(Instruction, usize), DecodeError> {
    if bytes.is_empty() {
        return Err(DecodeError::Truncated);
    }

    let mut pos = 0usize;
    let mut rex_w = false;
    let mut rex_r = 0u8;
    let mut rex_b = 0u8;
    let mut has_rex = false;

    let first = bytes[0];
    if (first & 0xF0) == 0x40 {
        has_rex = true;
        rex_w = ((first >> 3) & 1) != 0;
        rex_r = (first >> 2) & 1;
        let rex_x = (first >> 1) & 1;
        if rex_x != 0 {
            return Err(DecodeError::UnsupportedOpcode(first));
        }
        rex_b = first & 1;
        pos = 1;
        if pos >= bytes.len() {
            return Err(DecodeError::Truncated);
        }
    }

    let op = bytes[pos];
    pos += 1;

    match op {
        // Single-byte control / barrier / privileged instructions (must not carry REX)
        0x90 if !has_rex => Ok((Instruction::Nop, pos)),
        0xC3 if !has_rex => Ok((Instruction::Ret, pos)),
        0xF4 if !has_rex => Ok((Instruction::Hlt, pos)),
        0xFA if !has_rex => Ok((Instruction::Cli, pos)),
        0xFB if !has_rex => Ok((Instruction::Sti, pos)),

        // Unconditional JMP rel32
        0xE9 if !has_rex => {
            let rel = match read_i32(bytes, pos) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok((Instruction::JmpRel32 { rel }, pos + 4))
        }

        // MOV r64, imm64 (`REX.W B8+rd imm64`)
        0xB8..=0xBF if rex_w => {
            let dst = (op & 0b111) | (rex_b << 3);
            let imm = match read_u64(bytes, pos) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok((Instruction::MovImm64 { dst, imm }, pos + 8))
        }

        // MOV r/m64, imm32 (`REX.W C7 /0 imm32`)
        0xC7 if rex_w => {
            if pos >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let mrm = bytes[pos];
            pos += 1;
            if (mrm >> 6) != 0b11 || ((mrm >> 3) & 0b111) != 0 {
                return Err(DecodeError::UnsupportedModRm(mrm));
            }
            let dst = (mrm & 0b111) | (rex_b << 3);
            let imm = match read_i32(bytes, pos) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok((Instruction::MovImm32 { dst, imm }, pos + 4))
        }

        // 64-bit register-to-register ALU & MOV / 32-bit or 64-bit stores
        0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39 if rex_w => {
            if pos >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let mrm = bytes[pos];
            pos += 1;
            if (mrm >> 6) != 0b11 {
                return Err(DecodeError::UnsupportedModRm(mrm));
            }
            let src = ((mrm >> 3) & 0b111) | (rex_r << 3);
            let dst = (mrm & 0b111) | (rex_b << 3);
            let inst = match op {
                0x01 => Instruction::AddReg { dst, src },
                0x09 => Instruction::OrReg { dst, src },
                0x21 => Instruction::AndReg { dst, src },
                0x29 => Instruction::SubReg { dst, src },
                0x31 => Instruction::XorReg { dst, src },
                0x39 => Instruction::CmpReg { lhs: dst, rhs: src },
                _ => return Err(DecodeError::UnsupportedOpcode(op)),
            };
            Ok((inst, pos))
        }

        // 0x89: MOV r/m64, r64 (reg-reg or Store64) OR MOV r/m32, r32 (Store32)
        0x89 => {
            if pos >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let mrm = bytes[pos];
            if (mrm >> 6) == 0b11 {
                if !rex_w {
                    return Err(DecodeError::UnsupportedOpcode(op));
                }
                let src = ((mrm >> 3) & 0b111) | (rex_r << 3);
                let dst = (mrm & 0b111) | (rex_b << 3);
                Ok((Instruction::MovReg { dst, src }, pos + 1))
            } else {
                let (src, base, disp, next) = match decode_mem_modrm(bytes, pos, rex_r, rex_b) {
                    Ok(v) => v,
                    Err(e) => return Err(e),
                };
                if rex_w {
                    Ok((Instruction::Store64 { base, disp, src }, next))
                } else {
                    Ok((Instruction::Store32 { base, disp, src }, next))
                }
            }
        }

        // 0x88: Store8 (`mov byte ptr [base + disp], r8`)
        0x88 if !rex_w => {
            let (src, base, disp, next) = match decode_mem_modrm(bytes, pos, rex_r, rex_b) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok((Instruction::Store8 { base, disp, src }, next))
        }

        // 0x8B: Load64 (`REX.W 8B /r`) or Load32 (`[REX] 8B /r`)
        0x8B => {
            let (dst, base, disp, next) = match decode_mem_modrm(bytes, pos, rex_r, rex_b) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if rex_w {
                Ok((Instruction::Load64 { dst, base, disp }, next))
            } else {
                Ok((Instruction::Load32 { dst, base, disp }, next))
            }
        }

        // 0x81: 64-bit ALU immediate (`ADD /0`, `AND /4`, `SUB /5`, `XOR /6`, `CMP /7`)
        0x81 if rex_w => {
            if pos >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let mrm = bytes[pos];
            pos += 1;
            if (mrm >> 6) != 0b11 {
                return Err(DecodeError::UnsupportedModRm(mrm));
            }
            let ext = (mrm >> 3) & 0b111;
            let dst = (mrm & 0b111) | (rex_b << 3);
            let imm = match read_i32(bytes, pos) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let inst = match ext {
                0 => Instruction::AddImm { dst, imm },
                4 => Instruction::AndImm { dst, imm },
                5 => Instruction::SubImm { dst, imm },
                6 => Instruction::XorImm { dst, imm },
                7 => Instruction::CmpImm { lhs: dst, imm },
                _ => return Err(DecodeError::UnsupportedModRm(mrm)),
            };
            Ok((inst, pos + 4))
        }

        // 0xC1: 64-bit shifts (`SHL /4`, `SHR /5`)
        0xC1 if rex_w => {
            if pos + 1 >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let mrm = bytes[pos];
            let shift = bytes[pos + 1] & 63;
            if (mrm >> 6) != 0b11 {
                return Err(DecodeError::UnsupportedModRm(mrm));
            }
            let ext = (mrm >> 3) & 0b111;
            let dst = (mrm & 0b111) | (rex_b << 3);
            match ext {
                4 => Ok((Instruction::ShlImm { dst, shift }, pos + 2)),
                5 => Ok((Instruction::ShrImm { dst, shift }, pos + 2)),
                _ => Err(DecodeError::UnsupportedModRm(mrm)),
            }
        }

        // 0xFF /4: indirect JMP r64
        0xFF if !rex_w => {
            if pos >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let mrm = bytes[pos];
            if (mrm >> 6) != 0b11 || ((mrm >> 3) & 0b111) != 4 {
                return Err(DecodeError::UnsupportedModRm(mrm));
            }
            let target = (mrm & 0b111) | (rex_b << 3);
            Ok((Instruction::JmpReg { target }, pos + 1))
        }

        // 0x0F two-byte opcode escape
        0x0F => {
            if pos >= bytes.len() {
                return Err(DecodeError::Truncated);
            }
            let op2 = bytes[pos];
            pos += 1;

            match op2 {
                // VMX instructions: VMCALL (0F 01 C1), VMLAUNCH (0F 01 C2), VMXOFF (0F 01 C4)
                0x01 if !has_rex => {
                    if pos >= bytes.len() {
                        return Err(DecodeError::Truncated);
                    }
                    match bytes[pos] {
                        0xC1 => Ok((Instruction::Vmcall, pos + 1)),
                        0xC2 => Ok((Instruction::Vmlaunch, pos + 1)),
                        0xC4 => Ok((Instruction::Vmxoff, pos + 1)),
                        other => Err(DecodeError::UnsupportedModRm(other)),
                    }
                }

                // Denied privileged & timing instructions
                0x08 if !has_rex => Ok((Instruction::Invd, pos)),
                0x30 if !has_rex => Ok((Instruction::Wrmsr, pos)),
                0x31 if !has_rex => Ok((Instruction::Rdtsc, pos)),
                0x32 if !has_rex => Ok((Instruction::Rdmsr, pos)),

                // MOV r64, CRn (0F 20 /r) and MOV CRn, r64 (0F 22 /r)
                0x20 | 0x22 if !rex_w => {
                    if pos >= bytes.len() {
                        return Err(DecodeError::Truncated);
                    }
                    let mrm = bytes[pos];
                    if (mrm >> 6) != 0b11 {
                        return Err(DecodeError::UnsupportedModRm(mrm));
                    }
                    let cr = ((mrm >> 3) & 0b111) | (rex_r << 3);
                    let gpr = (mrm & 0b111) | (rex_b << 3);
                    if cr > 8 {
                        return Err(DecodeError::InvalidControlRegister(cr));
                    }
                    if op2 == 0x20 {
                        Ok((Instruction::MovFromCr { dst: gpr, cr }, pos + 1))
                    } else {
                        Ok((Instruction::MovToCr { cr, src: gpr }, pos + 1))
                    }
                }

                // CMOVcc r64, r64 (`REX.W 0F 40..4F /r`)
                0x40..=0x4F if rex_w => {
                    if pos >= bytes.len() {
                        return Err(DecodeError::Truncated);
                    }
                    let mrm = bytes[pos];
                    if (mrm >> 6) != 0b11 {
                        return Err(DecodeError::UnsupportedModRm(mrm));
                    }
                    let dst = ((mrm >> 3) & 0b111) | (rex_r << 3);
                    let src = (mrm & 0b111) | (rex_b << 3);
                    let Some(cond) = Cond::from_u8(op2 & 0x0F) else {
                        return Err(DecodeError::UnsupportedTwoByteOpcode(op2));
                    };
                    Ok((Instruction::Cmov { cond, dst, src }, pos + 1))
                }

                // Jcc rel32 (`0F 80..8F rel32`)
                0x80..=0x8F if !has_rex => {
                    let Some(cond) = Cond::from_u8(op2 & 0x0F) else {
                        return Err(DecodeError::UnsupportedTwoByteOpcode(op2));
                    };
                    let rel = match read_i32(bytes, pos) {
                        Ok(v) => v,
                        Err(e) => return Err(e),
                    };
                    Ok((Instruction::JccRel32 { cond, rel }, pos + 4))
                }

                // LFENCE (0F AE E8) & MFENCE (0F AE F0)
                0xAE if !has_rex => {
                    if pos >= bytes.len() {
                        return Err(DecodeError::Truncated);
                    }
                    match bytes[pos] {
                        0xE8 => Ok((Instruction::Lfence, pos + 1)),
                        0xF0 => Ok((Instruction::Mfence, pos + 1)),
                        other => Err(DecodeError::UnsupportedModRm(other)),
                    }
                }

                // Load8: MOVZX r64, byte ptr [base + disp32] (`REX.W 0F B6 /r`)
                0xB6 if rex_w => {
                    let (dst, base, disp, next) = match decode_mem_modrm(bytes, pos, rex_r, rex_b) {
                        Ok(v) => v,
                        Err(e) => return Err(e),
                    };
                    Ok((Instruction::Load8 { dst, base, disp }, next))
                }

                _ => Err(DecodeError::UnsupportedTwoByteOpcode(op2)),
            }
        }

        _ => Err(DecodeError::UnsupportedOpcode(op)),
    }
}
