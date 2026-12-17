//! Clean-room 32-bit ARMv8-A (`A64`) little-endian instruction decoder and encoder.
//!
//! 100% `#![no_std]` and `const fn`-compatible so both host verification tools and
//! bare-metal `Stage-0` firmware share exact architectural A64 bit encodings.

use core::fmt;

/// Standard ARMv8-A `A64` general-purpose register indices (`x0..x30`, `SP`/`XZR`).
pub mod reg {
    pub const X0: u8 = 0;
    pub const X1: u8 = 1;
    pub const X2: u8 = 2;
    pub const X3: u8 = 3;
    pub const X4: u8 = 4;
    pub const X5: u8 = 5;
    pub const X6: u8 = 6;
    pub const X7: u8 = 7;
    pub const X8: u8 = 8;
    pub const X9: u8 = 9;
    pub const X10: u8 = 10;
    pub const X11: u8 = 11;
    pub const X12: u8 = 12;
    pub const X13: u8 = 13;
    pub const X14: u8 = 14;
    pub const X15: u8 = 15;
    pub const X16: u8 = 16;
    pub const X17: u8 = 17;
    pub const X18: u8 = 18;
    pub const X19: u8 = 19;
    pub const X20: u8 = 20;
    pub const X21: u8 = 21;
    pub const X22: u8 = 22;
    pub const X23: u8 = 23;
    pub const X24: u8 = 24;
    pub const X25: u8 = 25;
    pub const X26: u8 = 26;
    pub const X27: u8 = 27;
    pub const X28: u8 = 28;
    pub const X29: u8 = 29;
    pub const X30: u8 = 30;

    /// Frame pointer alias (`x29`).
    pub const FP: u8 = 29;
    /// Link register alias (`x30`).
    pub const LR: u8 = 30;
    /// Stack pointer encoding (`31` in SP-accepting operand slots).
    pub const SP: u8 = 31;
    /// Zero register encoding (`31` in XZR-accepting operand slots).
    pub const XZR: u8 = 31;
}

/// Standard ARMv8-A 16-bit system register identifiers (`op0:op1:CRn:CRm:op2`).
pub mod sysreg {
    /// Pack architectural `(op0, op1, CRn, CRm, op2)` into the 16-bit `MRS`/`MSR` encoding.
    pub const fn pack(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8) -> u16 {
        (((op0 as u16) & 0x3) << 14)
            | (((op1 as u16) & 0x7) << 11)
            | (((crn as u16) & 0xF) << 7)
            | (((crm as u16) & 0xF) << 3)
            | ((op2 as u16) & 0x7)
    }

    pub const SCTLR_EL1: u16 = pack(3, 0, 1, 0, 0);
    pub const VBAR_EL1: u16 = pack(3, 0, 12, 0, 0);
    pub const ELR_EL1: u16 = pack(3, 0, 4, 0, 1);
    pub const SPSR_EL1: u16 = pack(3, 0, 4, 0, 0);

    pub const NZCV: u16 = pack(3, 3, 4, 2, 0);
    pub const DAIF: u16 = pack(3, 3, 4, 2, 1);
    pub const CNTVCT_EL0: u16 = pack(3, 3, 14, 0, 2);

    pub const SCTLR_EL2: u16 = pack(3, 4, 1, 0, 0);
    pub const HCR_EL2: u16 = pack(3, 4, 1, 1, 0);
    pub const VTTBR_EL2: u16 = pack(3, 4, 2, 1, 0);
    pub const VTCR_EL2: u16 = pack(3, 4, 2, 1, 2);
    pub const SPSR_EL2: u16 = pack(3, 4, 4, 0, 0);
    pub const ELR_EL2: u16 = pack(3, 4, 4, 0, 1);
    pub const CURRENT_EL: u16 = pack(3, 0, 4, 2, 2);
    pub const ESR_EL2: u16 = pack(3, 4, 5, 2, 0);
    pub const FAR_EL2: u16 = pack(3, 4, 6, 0, 0);
    pub const VBAR_EL2: u16 = pack(3, 4, 12, 0, 0);
}

/// ARMv8-A 4-bit condition codes (`cond[3:0]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cond {
    /// Equal (`Z == 1`).
    Eq = 0b0000,
    /// Not equal (`Z == 0`).
    Ne = 0b0001,
    /// Carry set / unsigned higher or same (`C == 1`, alias `HS`).
    Cs = 0b0010,
    /// Carry clear / unsigned lower (`C == 0`, alias `LO`).
    Cc = 0b0011,
    /// Minus / negative (`N == 1`).
    Mi = 0b0100,
    /// Plus / positive or zero (`N == 0`).
    Pl = 0b0101,
    /// Signed overflow (`V == 1`).
    Vs = 0b0110,
    /// No signed overflow (`V == 0`).
    Vc = 0b0111,
    /// Unsigned higher (`C == 1 && Z == 0`).
    Hi = 0b1000,
    /// Unsigned lower or same (`C == 0 || Z == 1`).
    Ls = 0b1001,
    /// Signed greater than or equal (`N == V`).
    Ge = 0b1010,
    /// Signed less than (`N != V`).
    Lt = 0b1011,
    /// Signed greater than (`Z == 0 && N == V`).
    Gt = 0b1100,
    /// Signed less than or equal (`Z == 1 || N != V`).
    Le = 0b1101,
    /// Always (`true`).
    Al = 0b1110,
    /// Always / reserved (`true` in A64).
    Nv = 0b1111,
}

impl Cond {
    /// Architectural alias for [`Cond::Cs`] (unsigned higher or same).
    pub const HS: Self = Self::Cs;
    /// Architectural alias for [`Cond::Cc`] (unsigned lower).
    pub const LO: Self = Self::Cc;

    /// Decode a 4-bit condition code.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0xF {
            0b0000 => Self::Eq,
            0b0001 => Self::Ne,
            0b0010 => Self::Cs,
            0b0011 => Self::Cc,
            0b0100 => Self::Mi,
            0b0101 => Self::Pl,
            0b0110 => Self::Vs,
            0b0111 => Self::Vc,
            0b1000 => Self::Hi,
            0b1001 => Self::Ls,
            0b1010 => Self::Ge,
            0b1011 => Self::Lt,
            0b1100 => Self::Gt,
            0b1101 => Self::Le,
            0b1110 => Self::Al,
            _ => Self::Nv,
        }
    }

    /// Return the raw 4-bit encoding.
    pub const fn bits(self) -> u8 {
        self as u8
    }

    /// Return the logical inverse of this condition code (`Al`/`Nv` stay `Al`).
    pub const fn invert(self) -> Self {
        match self {
            Self::Al | Self::Nv => Self::Al,
            _ => Self::from_bits((self as u8) ^ 1),
        }
    }
}

/// Exact canonical barrier/system encodings.
pub const WORD_NOP: u32 = 0xD503_201F;
pub const WORD_WFI: u32 = 0xD503_207F;
pub const WORD_CSDB: u32 = 0xD503_229F;
pub const WORD_DSB_SY: u32 = 0xD503_3F9F;
pub const WORD_ISB: u32 = 0xD503_3FDF;
pub const WORD_ERET: u32 = 0xD69F_03E0;

/// Decoded 32-bit ARMv8-A (`A64`) instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    // Wide move immediates (64-bit, hw in 0..=3 shifts imm16 by hw * 16).
    Movz { rd: u8, imm16: u16, hw: u8 },
    Movk { rd: u8, imm16: u16, hw: u8 },
    Movn { rd: u8, imm16: u16, hw: u8 },

    // PC-relative addressing (signed byte offsets; Adrp must be 4 KiB-aligned).
    Adr { rd: u8, imm: i32 },
    Adrp { rd: u8, imm: i64 },

    // Data-processing immediate (64-bit).
    AddImm { rd: u8, rn: u8, imm12: u16, shift12: bool },
    SubImm { rd: u8, rn: u8, imm12: u16, shift12: bool },
    SubsImm { rd: u8, rn: u8, imm12: u16, shift12: bool },
    AndImm { rd: u8, rn: u8, imm: u64 },
    OrrImm { rd: u8, rn: u8, imm: u64 },
    LslImm { rd: u8, rn: u8, shift: u8 },
    LsrImm { rd: u8, rn: u8, shift: u8 },

    // Data-processing register (64-bit).
    AddReg { rd: u8, rn: u8, rm: u8 },
    SubReg { rd: u8, rn: u8, rm: u8 },
    SubsReg { rd: u8, rn: u8, rm: u8 },
    AndReg { rd: u8, rn: u8, rm: u8 },
    OrrReg { rd: u8, rn: u8, rm: u8 },
    EorReg { rd: u8, rn: u8, rm: u8 },
    LslReg { rd: u8, rn: u8, rm: u8 },
    LsrReg { rd: u8, rn: u8, rm: u8 },
    Mul { rd: u8, rn: u8, rm: u8 },
    Csel { rd: u8, rn: u8, rm: u8, cond: Cond },

    // Loads / Stores (unsigned scaled immediate byte offset).
    Ldrb { rt: u8, rn: u8, offset: u16 },
    Ldrh { rt: u8, rn: u8, offset: u16 },
    Ldrw { rt: u8, rn: u8, offset: u16 },
    Ldrx { rt: u8, rn: u8, offset: u16 },
    Strb { rt: u8, rn: u8, offset: u16 },
    Strh { rt: u8, rn: u8, offset: u16 },
    Strw { rt: u8, rn: u8, offset: u16 },
    Strx { rt: u8, rn: u8, offset: u16 },

    // Control flow (signed 4-byte-aligned PC-relative byte offsets).
    B { imm26: i32 },
    Bl { imm26: i32 },
    BCond { cond: Cond, imm19: i32 },
    Cbz { rt: u8, imm19: i32 },
    Cbnz { rt: u8, imm19: i32 },
    Ret { rn: u8 },
    Br { rn: u8 },

    // Barriers & System instructions.
    Nop,
    Csdb,
    DsbSy,
    Isb,
    Svc { imm16: u16 },
    Wfi,
    Eret,
    Mrs { rt: u8, sysreg: u16 },
    Msr { sysreg: u16, rt: u8 },
    Hvc { imm16: u16 },
    Smc { imm16: u16 },
    Hlt { imm16: u16 },
}

/// Errors produced when decoding an invalid or unsupported 32-bit A64 word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    UnsupportedInstruction(u32),
    InvalidEncoding(u32),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedInstruction(w) => {
                write!(f, "unsupported A64 instruction word: 0x{w:08x}")
            }
            Self::InvalidEncoding(w) => {
                write!(f, "invalid A64 instruction encoding: 0x{w:08x}")
            }
        }
    }
}

impl core::error::Error for DecodeError {}

/// Errors produced when encoding an [`Instruction`] with out-of-range operands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    InvalidRegister(u8),
    InvalidHalfwordShift(u8),
    ImmediateOutOfRange(i64),
    UnalignedImmediate(i64),
    InvalidBitmaskImmediate(u64),
    ShiftOutOfRange(u8),
    InvalidSysreg(u16),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegister(r) => write!(f, "A64 register index out of range: x{r}"),
            Self::InvalidHalfwordShift(hw) => {
                write!(f, "MOVZ/MOVK/MOVN hw shift index out of range (0..=3): {hw}")
            }
            Self::ImmediateOutOfRange(imm) => write!(f, "immediate out of range: {imm}"),
            Self::UnalignedImmediate(imm) => write!(f, "immediate alignment violation: {imm}"),
            Self::InvalidBitmaskImmediate(v) => {
                write!(f, "value 0x{v:016x} is not a valid 64-bit A64 logical bitmask immediate")
            }
            Self::ShiftOutOfRange(s) => write!(f, "shift amount out of range: {s}"),
            Self::InvalidSysreg(sr) => {
                write!(f, "invalid A64 MRS/MSR sysreg encoding (op0 must be 2 or 3): 0x{sr:04x}")
            }
        }
    }
}

impl core::error::Error for EncodeError {}

/// Decode a 64-bit ARMv8-A logical bitmask immediate `(N, immr, imms)` per `DecodeBitMasks`.
pub const fn decode_bitmask_imm64(n: u8, immr: u8, imms: u8) -> Option<u64> {
    let len_bits: u32 = (((n as u32) & 1) << 6) | ((!(imms as u32)) & 0x3F);
    if len_bits == 0 {
        return None;
    }
    let len = 31 - len_bits.leading_zeros();
    if len < 1 {
        return None;
    }
    let esize: u32 = 1u32 << len;
    let levels: u32 = esize - 1;
    let s = (imms as u32) & levels;
    let r = (immr as u32) & levels;
    if s == levels {
        // All-ones pattern is reserved/UNDEFINED in ARMv8-A logical immediates.
        return None;
    }

    let welem: u64 = (1u64 << (s + 1)) - 1;
    let elem_mask: u64 = if esize == 64 {
        !0u64
    } else {
        (1u64 << esize) - 1
    };
    let rot: u64 = if r == 0 {
        welem
    } else {
        ((welem >> r) | (welem << (esize - r))) & elem_mask
    };

    let mut out = rot;
    let mut width = esize;
    while width < 64 {
        out |= out << width;
        width <<= 1;
    }
    Some(out)
}

/// Encode a 64-bit value into canonical ARMv8-A logical bitmask fields `(N, immr, imms)`.
pub const fn encode_bitmask_imm64(val: u64) -> Option<(u8, u8, u8)> {
    if val == 0 || val == !0u64 {
        return None;
    }

    // Find smallest power-of-two repeating element size in {2, 4, 8, 16, 32, 64}.
    let mut esize: u32 = 64;
    while esize > 2 {
        let half = esize >> 1;
        if val == val.rotate_right(half) {
            esize = half;
        } else {
            break;
        }
    }

    let elem_mask: u64 = if esize == 64 {
        !0u64
    } else {
        (1u64 << esize) - 1
    };
    let elem = val & elem_mask;
    let ones = elem.count_ones();
    if ones == 0 || ones >= esize {
        return None;
    }

    // Compute right-rotation `r` that transforms `(1 << ones) - 1` into `elem` modulo `esize`.
    let expected: u64 = (1u64 << ones) - 1;
    let r: u32 = if (elem & 1) == 0 {
        let tz = elem.trailing_zeros();
        (esize - tz) % esize
    } else if elem == expected {
        0
    } else {
        // Run wraps across bit 0 / bit (esize - 1): locate start of upper 1s after the 0-gap.
        let low_ones = elem.trailing_ones();
        let zero_len = ((!elem) >> low_ones).trailing_ones();
        let upper_start = low_ones + zero_len;
        if upper_start >= esize {
            return None;
        }
        (esize - upper_start) % esize
    };

    let s = ones - 1;
    let (n, imms): (u8, u8) = if esize == 64 {
        (1, s as u8)
    } else {
        let prefix = (!((esize << 1) - 1)) & 0x3F;
        (0, (prefix | s) as u8)
    };
    let immr = r as u8;

    // Self-verify round-trip so non-bitmask patterns are guaranteed rejected.
    match decode_bitmask_imm64(n, immr, imms) {
        Some(decoded) if decoded == val => Some((n, immr, imms)),
        _ => None,
    }
}

/// Sign-extend an `N`-bit unsigned value (stored in the low `bits` bits) into `i32`.
#[inline]
const fn sign_extend_i32(raw: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((raw << shift) as i32) >> shift
}

/// Decode a single 32-bit little-endian ARMv8-A (`A64`) instruction word.
pub const fn decode(word: u32) -> Result<Instruction, DecodeError> {
    // 1. Exact fixed-encoding barriers and system instructions.
    match word {
        WORD_NOP => return Ok(Instruction::Nop),
        WORD_WFI => return Ok(Instruction::Wfi),
        WORD_CSDB => return Ok(Instruction::Csdb),
        WORD_DSB_SY => return Ok(Instruction::DsbSy),
        WORD_ISB => return Ok(Instruction::Isb),
        WORD_ERET => return Ok(Instruction::Eret),
        _ => {}
    }

    let rd = (word & 0x1F) as u8;
    let rn = ((word >> 5) & 0x1F) as u8;
    let rm = ((word >> 16) & 0x1F) as u8;

    // 2. System register moves (`MRS`/`MSR`) and exception-generating instructions (`SVC`/`HVC`/`SMC`).
    if (word & 0xFFF0_0000) == 0xD530_0000 {
        let sysreg = ((word >> 5) & 0xFFFF) as u16;
        return Ok(Instruction::Mrs { rt: rd, sysreg });
    }
    if (word & 0xFFF0_0000) == 0xD510_0000 {
        let sysreg = ((word >> 5) & 0xFFFF) as u16;
        return Ok(Instruction::Msr { sysreg, rt: rd });
    }
    if (word & 0xFFE0_001F) == 0xD400_0001 {
        let imm16 = ((word >> 5) & 0xFFFF) as u16;
        return Ok(Instruction::Svc { imm16 });
    }
    if (word & 0xFFE0_001F) == 0xD400_0002 {
        let imm16 = ((word >> 5) & 0xFFFF) as u16;
        return Ok(Instruction::Hvc { imm16 });
    }
    if (word & 0xFFE0_001F) == 0xD400_0003 {
        let imm16 = ((word >> 5) & 0xFFFF) as u16;
        return Ok(Instruction::Smc { imm16 });
    }
    if (word & 0xFFE0_001F) == 0xD440_0000 {
        let imm16 = ((word >> 5) & 0xFFFF) as u16;
        return Ok(Instruction::Hlt { imm16 });
    }

    // 3. Unconditional branch (register): `BR` / `RET`.
    if (word & 0xFFFF_FC1F) == 0xD61F_0000 {
        return Ok(Instruction::Br { rn });
    }
    if (word & 0xFFFF_FC1F) == 0xD65F_0000 {
        return Ok(Instruction::Ret { rn });
    }

    // 4. Branches: `B`, `BL`, `B.cond`, `CBZ`, `CBNZ`.
    if (word & 0xFC00_0000) == 0x1400_0000 {
        let imm26 = sign_extend_i32(word & 0x03FF_FFFF, 26) << 2;
        return Ok(Instruction::B { imm26 });
    }
    if (word & 0xFC00_0000) == 0x9400_0000 {
        let imm26 = sign_extend_i32(word & 0x03FF_FFFF, 26) << 2;
        return Ok(Instruction::Bl { imm26 });
    }
    if (word & 0xFF00_0010) == 0x5400_0000 {
        let imm19 = sign_extend_i32((word >> 5) & 0x7_FFFF, 19) << 2;
        let cond = Cond::from_bits((word & 0xF) as u8);
        return Ok(Instruction::BCond { cond, imm19 });
    }
    if (word & 0xFF00_0000) == 0xB400_0000 {
        let imm19 = sign_extend_i32((word >> 5) & 0x7_FFFF, 19) << 2;
        return Ok(Instruction::Cbz { rt: rd, imm19 });
    }
    if (word & 0xFF00_0000) == 0xB500_0000 {
        let imm19 = sign_extend_i32((word >> 5) & 0x7_FFFF, 19) << 2;
        return Ok(Instruction::Cbnz { rt: rd, imm19 });
    }

    // 5. PC-relative addressing: `ADR` / `ADRP`.
    if (word & 0x9F00_0000) == 0x1000_0000 {
        let immlo = (word >> 29) & 0x3;
        let immhi = (word >> 5) & 0x7_FFFF;
        let imm = sign_extend_i32((immhi << 2) | immlo, 21);
        return Ok(Instruction::Adr { rd, imm });
    }
    if (word & 0x9F00_0000) == 0x9000_0000 {
        let immlo = (word >> 29) & 0x3;
        let immhi = (word >> 5) & 0x7_FFFF;
        let pages = sign_extend_i32((immhi << 2) | immlo, 21) as i64;
        return Ok(Instruction::Adrp {
            rd,
            imm: pages << 12,
        });
    }

    // 6. Wide move immediates (64-bit): `MOVZ` / `MOVK` / `MOVN`.
    let top9 = word & 0xFF80_0000;
    if top9 == 0xD280_0000 || top9 == 0xF280_0000 || top9 == 0x9280_0000 {
        let hw = ((word >> 21) & 0x3) as u8;
        let imm16 = ((word >> 5) & 0xFFFF) as u16;
        return match top9 {
            0xD280_0000 => Ok(Instruction::Movz { rd, imm16, hw }),
            0xF280_0000 => Ok(Instruction::Movk { rd, imm16, hw }),
            _ => Ok(Instruction::Movn { rd, imm16, hw }),
        };
    }

    // 7. Add/Sub immediate (64-bit): `ADD` / `SUB` / `SUBS`.
    if top9 == 0x9100_0000 || top9 == 0xD100_0000 || top9 == 0xF100_0000 {
        let shift12 = ((word >> 22) & 1) != 0;
        let imm12 = ((word >> 10) & 0xFFF) as u16;
        return match top9 {
            0x9100_0000 => Ok(Instruction::AddImm {
                rd,
                rn,
                imm12,
                shift12,
            }),
            0xD100_0000 => Ok(Instruction::SubImm {
                rd,
                rn,
                imm12,
                shift12,
            }),
            _ => Ok(Instruction::SubsImm {
                rd,
                rn,
                imm12,
                shift12,
            }),
        };
    }

    // 8. Logical immediate (64-bit): `AND` / `ORR`.
    if top9 == 0x9200_0000 || top9 == 0xB200_0000 {
        let n = ((word >> 22) & 1) as u8;
        let immr = ((word >> 16) & 0x3F) as u8;
        let imms = ((word >> 10) & 0x3F) as u8;
        let imm = match decode_bitmask_imm64(n, immr, imms) {
            Some(v) => v,
            None => return Err(DecodeError::InvalidEncoding(word)),
        };
        return match top9 {
            0x9200_0000 => Ok(Instruction::AndImm { rd, rn, imm }),
            _ => Ok(Instruction::OrrImm { rd, rn, imm }),
        };
    }

    // 9. Bitfield shifts via `UBFM` (64-bit, `sf=1, N=1`): `LSL` / `LSR` immediate.
    if (word & 0xFFC0_0000) == 0xD340_0000 {
        let immr = ((word >> 16) & 0x3F) as u8;
        let imms = ((word >> 10) & 0x3F) as u8;
        if imms == 63 {
            return Ok(Instruction::LsrImm {
                rd,
                rn,
                shift: immr,
            });
        }
        if immr == imms + 1 && immr >= 1 {
            return Ok(Instruction::LslImm {
                rd,
                rn,
                shift: 64 - immr,
            });
        }
        return Err(DecodeError::InvalidEncoding(word));
    }

    // 10. Data-processing register (64-bit).
    let dp_mask = word & 0xFFE0_FC00;
    match dp_mask {
        0x8B00_0000 => return Ok(Instruction::AddReg { rd, rn, rm }),
        0xCB00_0000 => return Ok(Instruction::SubReg { rd, rn, rm }),
        0xEB00_0000 => return Ok(Instruction::SubsReg { rd, rn, rm }),
        0x8A00_0000 => return Ok(Instruction::AndReg { rd, rn, rm }),
        0xAA00_0000 => return Ok(Instruction::OrrReg { rd, rn, rm }),
        0xCA00_0000 => return Ok(Instruction::EorReg { rd, rn, rm }),
        0x9AC0_2000 => return Ok(Instruction::LslReg { rd, rn, rm }),
        0x9AC0_2400 => return Ok(Instruction::LsrReg { rd, rn, rm }),
        0x9B00_7C00 => return Ok(Instruction::Mul { rd, rn, rm }),
        _ => {}
    }
    if (word & 0xFFE0_0C00) == 0x9A80_0000 {
        let cond = Cond::from_bits(((word >> 12) & 0xF) as u8);
        return Ok(Instruction::Csel { rd, rn, rm, cond });
    }

    // 11. Loads / Stores (unsigned immediate offset).
    let ldst_top = word & 0xFFC0_0000;
    let imm12 = ((word >> 10) & 0xFFF) as u16;
    match ldst_top {
        0x3940_0000 => Ok(Instruction::Ldrb { rt: rd, rn, offset: imm12 }),
        0x7940_0000 => Ok(Instruction::Ldrh { rt: rd, rn, offset: imm12 << 1 }),
        0xB940_0000 => Ok(Instruction::Ldrw { rt: rd, rn, offset: imm12 << 2 }),
        0xF940_0000 => Ok(Instruction::Ldrx { rt: rd, rn, offset: imm12 << 3 }),
        0x3900_0000 => Ok(Instruction::Strb { rt: rd, rn, offset: imm12 }),
        0x7900_0000 => Ok(Instruction::Strh { rt: rd, rn, offset: imm12 << 1 }),
        0xB900_0000 => Ok(Instruction::Strw { rt: rd, rn, offset: imm12 << 2 }),
        0xF900_0000 => Ok(Instruction::Strx { rt: rd, rn, offset: imm12 << 3 }),
        _ => Err(DecodeError::UnsupportedInstruction(word)),
    }
}

#[inline]
const fn chk_reg(r: u8) -> Result<u32, EncodeError> {
    if r < 32 {
        Ok(r as u32)
    } else {
        Err(EncodeError::InvalidRegister(r))
    }
}

#[inline]
const fn enc_mov_wide(base: u32, rd: u8, imm16: u16, hw: u8) -> Result<u32, EncodeError> {
    let rd = match chk_reg(rd) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if hw > 3 {
        return Err(EncodeError::InvalidHalfwordShift(hw));
    }
    Ok(base | ((hw as u32) << 21) | ((imm16 as u32) << 5) | rd)
}

#[inline]
const fn enc_addsub_imm(
    base: u32,
    rd: u8,
    rn: u8,
    imm12: u16,
    shift12: bool,
) -> Result<u32, EncodeError> {
    let rd = match chk_reg(rd) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let rn = match chk_reg(rn) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if imm12 > 0xFFF {
        return Err(EncodeError::ImmediateOutOfRange(imm12 as i64));
    }
    let sh: u32 = if shift12 { 1 } else { 0 };
    Ok(base | (sh << 22) | ((imm12 as u32) << 10) | (rn << 5) | rd)
}

#[inline]
const fn enc_logical_imm(base: u32, rd: u8, rn: u8, imm: u64) -> Result<u32, EncodeError> {
    let rd = match chk_reg(rd) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let rn = match chk_reg(rn) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let (n, immr, imms) = match encode_bitmask_imm64(imm) {
        Some(parts) => parts,
        None => return Err(EncodeError::InvalidBitmaskImmediate(imm)),
    };
    Ok(base | ((n as u32) << 22) | ((immr as u32) << 16) | ((imms as u32) << 10) | (rn << 5) | rd)
}

#[inline]
const fn enc_dp_reg(base: u32, rd: u8, rn: u8, rm: u8) -> Result<u32, EncodeError> {
    let rd = match chk_reg(rd) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let rn = match chk_reg(rn) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let rm = match chk_reg(rm) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok(base | (rm << 16) | (rn << 5) | rd)
}

#[inline]
const fn enc_ldst_uoff(
    base: u32,
    scale_shift: u32,
    rt: u8,
    rn: u8,
    offset: u16,
) -> Result<u32, EncodeError> {
    let rt = match chk_reg(rt) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let rn = match chk_reg(rn) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let align_mask = (1u16 << scale_shift) - 1;
    if (offset & align_mask) != 0 {
        return Err(EncodeError::UnalignedImmediate(offset as i64));
    }
    let scaled = (offset as u32) >> scale_shift;
    if scaled > 0xFFF {
        return Err(EncodeError::ImmediateOutOfRange(offset as i64));
    }
    Ok(base | (scaled << 10) | (rn << 5) | rt)
}

#[inline]
const fn chk_imm26_branch(imm26: i32) -> Result<u32, EncodeError> {
    if (imm26 & 3) != 0 {
        return Err(EncodeError::UnalignedImmediate(imm26 as i64));
    }
    if imm26 < -(1 << 27) || imm26 > ((1 << 27) - 4) {
        return Err(EncodeError::ImmediateOutOfRange(imm26 as i64));
    }
    Ok(((imm26 >> 2) as u32) & 0x03FF_FFFF)
}

#[inline]
const fn chk_imm19_branch(imm19: i32) -> Result<u32, EncodeError> {
    if (imm19 & 3) != 0 {
        return Err(EncodeError::UnalignedImmediate(imm19 as i64));
    }
    if imm19 < -(1 << 20) || imm19 > ((1 << 20) - 4) {
        return Err(EncodeError::ImmediateOutOfRange(imm19 as i64));
    }
    Ok(((imm19 >> 2) as u32) & 0x7_FFFF)
}

/// Encode an [`Instruction`] into a canonical 32-bit ARMv8-A (`A64`) machine word.
pub const fn encode(inst: Instruction) -> Result<u32, EncodeError> {
    match inst {
        Instruction::Movz { rd, imm16, hw } => enc_mov_wide(0xD280_0000, rd, imm16, hw),
        Instruction::Movk { rd, imm16, hw } => enc_mov_wide(0xF280_0000, rd, imm16, hw),
        Instruction::Movn { rd, imm16, hw } => enc_mov_wide(0x9280_0000, rd, imm16, hw),

        Instruction::Adr { rd, imm } => {
            let rd = match chk_reg(rd) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if imm < -(1 << 20) || imm > ((1 << 20) - 1) {
                return Err(EncodeError::ImmediateOutOfRange(imm as i64));
            }
            let u = (imm as u32) & 0x1F_FFFF;
            let immlo = u & 0x3;
            let immhi = (u >> 2) & 0x7_FFFF;
            Ok(0x1000_0000 | (immlo << 29) | (immhi << 5) | rd)
        }
        Instruction::Adrp { rd, imm } => {
            let rd = match chk_reg(rd) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if (imm & 0xFFF) != 0 {
                return Err(EncodeError::UnalignedImmediate(imm));
            }
            let pages = imm >> 12;
            if pages < -(1 << 20) || pages > ((1 << 20) - 1) {
                return Err(EncodeError::ImmediateOutOfRange(imm));
            }
            let u = (pages as u32) & 0x1F_FFFF;
            let immlo = u & 0x3;
            let immhi = (u >> 2) & 0x7_FFFF;
            Ok(0x9000_0000 | (immlo << 29) | (immhi << 5) | rd)
        }

        Instruction::AddImm {
            rd,
            rn,
            imm12,
            shift12,
        } => enc_addsub_imm(0x9100_0000, rd, rn, imm12, shift12),
        Instruction::SubImm {
            rd,
            rn,
            imm12,
            shift12,
        } => enc_addsub_imm(0xD100_0000, rd, rn, imm12, shift12),
        Instruction::SubsImm {
            rd,
            rn,
            imm12,
            shift12,
        } => enc_addsub_imm(0xF100_0000, rd, rn, imm12, shift12),
        Instruction::AndImm { rd, rn, imm } => enc_logical_imm(0x9200_0000, rd, rn, imm),
        Instruction::OrrImm { rd, rn, imm } => enc_logical_imm(0xB200_0000, rd, rn, imm),
        Instruction::LslImm { rd, rn, shift } => {
            let rd = match chk_reg(rd) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let rn = match chk_reg(rn) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if shift == 0 || shift >= 64 {
                return Err(EncodeError::ShiftOutOfRange(shift));
            }
            let immr = (64 - shift) as u32;
            let imms = (63 - shift) as u32;
            Ok(0xD340_0000 | (immr << 16) | (imms << 10) | (rn << 5) | rd)
        }
        Instruction::LsrImm { rd, rn, shift } => {
            let rd = match chk_reg(rd) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let rn = match chk_reg(rn) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if shift >= 64 {
                return Err(EncodeError::ShiftOutOfRange(shift));
            }
            let immr = shift as u32;
            let imms = 63u32;
            Ok(0xD340_0000 | (immr << 16) | (imms << 10) | (rn << 5) | rd)
        }

        Instruction::AddReg { rd, rn, rm } => enc_dp_reg(0x8B00_0000, rd, rn, rm),
        Instruction::SubReg { rd, rn, rm } => enc_dp_reg(0xCB00_0000, rd, rn, rm),
        Instruction::SubsReg { rd, rn, rm } => enc_dp_reg(0xEB00_0000, rd, rn, rm),
        Instruction::AndReg { rd, rn, rm } => enc_dp_reg(0x8A00_0000, rd, rn, rm),
        Instruction::OrrReg { rd, rn, rm } => enc_dp_reg(0xAA00_0000, rd, rn, rm),
        Instruction::EorReg { rd, rn, rm } => enc_dp_reg(0xCA00_0000, rd, rn, rm),
        Instruction::LslReg { rd, rn, rm } => enc_dp_reg(0x9AC0_2000, rd, rn, rm),
        Instruction::LsrReg { rd, rn, rm } => enc_dp_reg(0x9AC0_2400, rd, rn, rm),
        Instruction::Mul { rd, rn, rm } => enc_dp_reg(0x9B00_7C00, rd, rn, rm),
        Instruction::Csel { rd, rn, rm, cond } => {
            let rd = match chk_reg(rd) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let rn = match chk_reg(rn) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let rm = match chk_reg(rm) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0x9A80_0000 | (rm << 16) | ((cond.bits() as u32) << 12) | (rn << 5) | rd)
        }

        Instruction::Ldrb { rt, rn, offset } => enc_ldst_uoff(0x3940_0000, 0, rt, rn, offset),
        Instruction::Ldrh { rt, rn, offset } => enc_ldst_uoff(0x7940_0000, 1, rt, rn, offset),
        Instruction::Ldrw { rt, rn, offset } => enc_ldst_uoff(0xB940_0000, 2, rt, rn, offset),
        Instruction::Ldrx { rt, rn, offset } => enc_ldst_uoff(0xF940_0000, 3, rt, rn, offset),
        Instruction::Strb { rt, rn, offset } => enc_ldst_uoff(0x3900_0000, 0, rt, rn, offset),
        Instruction::Strh { rt, rn, offset } => enc_ldst_uoff(0x7900_0000, 1, rt, rn, offset),
        Instruction::Strw { rt, rn, offset } => enc_ldst_uoff(0xB900_0000, 2, rt, rn, offset),
        Instruction::Strx { rt, rn, offset } => enc_ldst_uoff(0xF900_0000, 3, rt, rn, offset),

        Instruction::B { imm26 } => {
            let field = match chk_imm26_branch(imm26) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0x1400_0000 | field)
        }
        Instruction::Bl { imm26 } => {
            let field = match chk_imm26_branch(imm26) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0x9400_0000 | field)
        }
        Instruction::BCond { cond, imm19 } => {
            let field = match chk_imm19_branch(imm19) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0x5400_0000 | (field << 5) | (cond.bits() as u32))
        }
        Instruction::Cbz { rt, imm19 } => {
            let rt = match chk_reg(rt) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let field = match chk_imm19_branch(imm19) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0xB400_0000 | (field << 5) | rt)
        }
        Instruction::Cbnz { rt, imm19 } => {
            let rt = match chk_reg(rt) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            let field = match chk_imm19_branch(imm19) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0xB500_0000 | (field << 5) | rt)
        }
        Instruction::Ret { rn } => {
            let rn = match chk_reg(rn) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0xD65F_0000 | (rn << 5))
        }
        Instruction::Br { rn } => {
            let rn = match chk_reg(rn) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            Ok(0xD61F_0000 | (rn << 5))
        }

        Instruction::Nop => Ok(WORD_NOP),
        Instruction::Csdb => Ok(WORD_CSDB),
        Instruction::DsbSy => Ok(WORD_DSB_SY),
        Instruction::Isb => Ok(WORD_ISB),
        Instruction::Wfi => Ok(WORD_WFI),
        Instruction::Eret => Ok(WORD_ERET),
        Instruction::Svc { imm16 } => Ok(0xD400_0001 | ((imm16 as u32) << 5)),
        Instruction::Hvc { imm16 } => Ok(0xD400_0002 | ((imm16 as u32) << 5)),
        Instruction::Smc { imm16 } => Ok(0xD400_0003 | ((imm16 as u32) << 5)),
        Instruction::Hlt { imm16 } => Ok(0xD440_0000 | ((imm16 as u32) << 5)),
        Instruction::Mrs { rt, sysreg } => {
            let rt = match chk_reg(rt) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if (sysreg & 0x8000) == 0 {
                return Err(EncodeError::InvalidSysreg(sysreg));
            }
            Ok(0xD520_0000 | ((sysreg as u32) << 5) | rt)
        }
        Instruction::Msr { sysreg, rt } => {
            let rt = match chk_reg(rt) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            if (sysreg & 0x8000) == 0 {
                return Err(EncodeError::InvalidSysreg(sysreg));
            }
            Ok(0xD500_0000 | ((sysreg as u32) << 5) | rt)
        }
    }
}

/// Const-evaluable wrapper around [`encode`] that panics at compile time on invalid operands.
pub const fn encode_const(inst: Instruction) -> u32 {
    match encode(inst) {
        Ok(word) => word,
        Err(_) => panic!("invalid ARMv8-A A64 instruction operand in const assembly"),
    }
}
