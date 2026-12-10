//! Fixed-width BitVector (`QF_BV`) circuit encoder (`1..=64` bits) lowered onto [`Aig`].

use crate::aig::{Aig, AigLit};

/// A symbolic or constant fixed-width bitvector (`1..=64` bits), stored LSB-first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BvExpr {
    bits: Vec<AigLit>,
}

impl BvExpr {
    /// Creates a `BvExpr` from LSB-first AIG literals (`1 <= bits.len() <= 64`).
    pub fn from_bits(bits: Vec<AigLit>) -> Self {
        assert!(
            (1..=64).contains(&bits.len()),
            "bitvector width must be in 1..=64, got {}",
            bits.len()
        );
        Self { bits }
    }

    /// Bit width (`1..=64`).
    #[inline]
    pub fn width(&self) -> usize {
        self.bits.len()
    }

    /// Underlying LSB-first AIG literals.
    #[inline]
    pub fn bits(&self) -> &[AigLit] {
        &self.bits
    }

    /// Returns the concrete `u64` value if every bit is a compile-time constant.
    pub fn as_const(&self) -> Option<u64> {
        let mut acc = 0u64;
        for (i, &b) in self.bits.iter().enumerate() {
            if b.const_bool()? {
                acc |= 1u64 << i;
            }
        }
        Some(acc)
    }

    /// Evaluates this bitvector against a precomputed AIG value table.
    pub fn eval_from_table(&self, vals: &[bool]) -> u64 {
        let mut acc = 0u64;
        for (i, &b) in self.bits.iter().enumerate() {
            if Aig::eval_lit_from_table(b, vals) {
                acc |= 1u64 << i;
            }
        }
        acc
    }
}

#[inline]
fn assert_same_width(a: &BvExpr, b: &BvExpr, op: &str) -> usize {
    assert_eq!(
        a.width(),
        b.width(),
        "{op}: mismatched bitvector widths ({} vs {})",
        a.width(),
        b.width()
    );
    a.width()
}

/// Allocates a fresh symbolic bitvector variable of `width` bits (`1..=64`).
pub fn bv_var(aig: &mut Aig, width: usize) -> BvExpr {
    assert!((1..=64).contains(&width), "bv_var width must be in 1..=64");
    let bits = (0..width).map(|_| aig.new_input()).collect();
    BvExpr::from_bits(bits)
}

/// Constructs a constant bitvector of `width` bits (`1..=64`), masking upper bits.
pub fn bv_const(val: u64, width: usize) -> BvExpr {
    assert!((1..=64).contains(&width), "bv_const width must be in 1..=64");
    let bits = (0..width)
        .map(|i| {
            if ((val >> i) & 1) != 0 {
                AigLit::TRUE
            } else {
                AigLit::FALSE
            }
        })
        .collect();
    BvExpr::from_bits(bits)
}

/// Bitwise NOT (`~a`). Zero AND gates.
pub fn bv_not(a: &BvExpr) -> BvExpr {
    BvExpr::from_bits(a.bits.iter().map(|&b| b.not()).collect())
}

/// Bitwise AND (`a & b`).
pub fn bv_and(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> BvExpr {
    let w = assert_same_width(a, b, "bv_and");
    let bits = (0..w).map(|i| aig.and(a.bits[i], b.bits[i])).collect();
    BvExpr::from_bits(bits)
}

/// Bitwise OR (`a | b`).
pub fn bv_or(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> BvExpr {
    let w = assert_same_width(a, b, "bv_or");
    let bits = (0..w).map(|i| aig.or(a.bits[i], b.bits[i])).collect();
    BvExpr::from_bits(bits)
}

/// Bitwise XOR (`a ^ b`).
pub fn bv_xor(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> BvExpr {
    let w = assert_same_width(a, b, "bv_xor");
    let bits = (0..w).map(|i| aig.xor(a.bits[i], b.bits[i])).collect();
    BvExpr::from_bits(bits)
}

/// Full-adder chain returning `(sum, carry_out)` for `a + b + carry_in`.
pub fn bv_add_carry_in(
    aig: &mut Aig,
    a: &BvExpr,
    b: &BvExpr,
    mut carry: AigLit,
) -> (BvExpr, AigLit) {
    let w = assert_same_width(a, b, "bv_add");
    let mut sum = Vec::with_capacity(w);
    for i in 0..w {
        let ai = a.bits[i];
        let bi = b.bits[i];
        let p = aig.xor(ai, bi);
        let s = aig.xor(p, carry);
        let g = aig.and(ai, bi);
        let pc = aig.and(p, carry);
        carry = aig.or(g, pc);
        sum.push(s);
    }
    (BvExpr::from_bits(sum), carry)
}

/// Bitvector addition returning `(a + b, carry_out)` where `carry_out` is unsigned wraparound.
#[inline]
pub fn bv_add_with_carry(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> (BvExpr, AigLit) {
    bv_add_carry_in(aig, a, b, AigLit::FALSE)
}

/// Wrapping bitvector addition (`a + b mod 2^w`).
#[inline]
pub fn bv_add(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> BvExpr {
    bv_add_with_carry(aig, a, b).0
}

/// Bitvector subtraction returning `(a - b, underflow)` where `underflow` holds iff `a <_u b`.
pub fn bv_sub_with_borrow(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> (BvExpr, AigLit) {
    let b_inv = bv_not(b);
    let (diff, carry_out) = bv_add_carry_in(aig, a, &b_inv, AigLit::TRUE);
    (diff, carry_out.not())
}

/// Wrapping bitvector subtraction (`a - b mod 2^w`).
#[inline]
pub fn bv_sub(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> BvExpr {
    bv_sub_with_borrow(aig, a, b).0
}

/// Logical shift left by constant amount `shift`. Zero AND gates.
pub fn bv_shl_const(a: &BvExpr, shift: usize) -> BvExpr {
    let w = a.width();
    let mut bits = Vec::with_capacity(w);
    for i in 0..w {
        if i < shift {
            bits.push(AigLit::FALSE);
        } else {
            bits.push(a.bits[i - shift]);
        }
    }
    BvExpr::from_bits(bits)
}

/// Logical shift right by constant amount `shift`. Zero AND gates.
pub fn bv_lshr_const(a: &BvExpr, shift: usize) -> BvExpr {
    let w = a.width();
    let mut bits = Vec::with_capacity(w);
    for i in 0..w {
        if i + shift < w {
            bits.push(a.bits[i + shift]);
        } else {
            bits.push(AigLit::FALSE);
        }
    }
    BvExpr::from_bits(bits)
}

/// Arithmetic shift right by constant amount `shift`. Zero AND gates.
pub fn bv_ashr_const(a: &BvExpr, shift: usize) -> BvExpr {
    let w = a.width();
    let sign = a.bits[w - 1];
    let mut bits = Vec::with_capacity(w);
    for i in 0..w {
        if i + shift < w {
            bits.push(a.bits[i + shift]);
        } else {
            bits.push(sign);
        }
    }
    BvExpr::from_bits(bits)
}

/// Shift-add multiplication by a constant `c` (`a * c mod 2^w`).
pub fn bv_mul_const(aig: &mut Aig, a: &BvExpr, c: u64) -> BvExpr {
    let w = a.width();
    let mask = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
    let cm = c & mask;
    if cm == 0 {
        return bv_const(0, w);
    }
    if cm == 1 {
        return a.clone();
    }
    if cm.is_power_of_two() {
        return bv_shl_const(a, cm.trailing_zeros() as usize);
    }
    let mut acc: Option<BvExpr> = None;
    for k in 0..w {
        if ((cm >> k) & 1) != 0 {
            let term = bv_shl_const(a, k);
            acc = Some(match acc {
                None => term,
                Some(prev) => bv_add(aig, &prev, &term),
            });
        }
    }
    acc.unwrap_or_else(|| bv_const(0, w))
}

/// General fixed-width bitvector multiplication (`a * b mod 2^w`) using
/// Wallace carry-save reduction with constant-operand fast paths.
pub fn bv_mul(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> BvExpr {
    let w = assert_same_width(a, b, "bv_mul");
    if let Some(c) = b.as_const() {
        return bv_mul_const(aig, a, c);
    }
    if let Some(c) = a.as_const() {
        return bv_mul_const(aig, b, c);
    }

    let mut cols: Vec<Vec<AigLit>> = vec![Vec::new(); w];
    for i in 0..w {
        if a.bits[i].is_false() {
            continue;
        }
        for j in 0..(w - i) {
            if b.bits[j].is_false() {
                continue;
            }
            let pp = aig.and(a.bits[i], b.bits[j]);
            if !pp.is_false() {
                cols[i + j].push(pp);
            }
        }
    }

    // Carry-save (Wallace 3:2) reduction until every column has height <= 2.
    // Canonical sorting per column maximizes AIG structural sharing across operands.
    for col in &mut cols {
        col.sort_unstable();
    }
    while cols.iter().any(|col| col.len() > 2) {
        let mut next: Vec<Vec<AigLit>> = vec![Vec::new(); w];
        for k in 0..w {
            let col = &cols[k];
            let mut idx = 0;
            while idx + 2 < col.len() {
                let (x, y, z) = (col[idx], col[idx + 1], col[idx + 2]);
                let p = aig.xor(x, y);
                let s = aig.xor(p, z);
                if !s.is_false() {
                    next[k].push(s);
                }
                if k + 1 < w {
                    let g = aig.and(x, y);
                    let pz = aig.and(p, z);
                    let carry = aig.or(g, pz);
                    if !carry.is_false() {
                        next[k + 1].push(carry);
                    }
                }
                idx += 3;
            }
            while idx < col.len() {
                next[k].push(col[idx]);
                idx += 1;
            }
        }
        for col in &mut next {
            col.sort_unstable();
        }
        cols = next;
    }

    let mut row0 = Vec::with_capacity(w);
    let mut row1 = Vec::with_capacity(w);
    for col in &cols {
        row0.push(col.first().copied().unwrap_or(AigLit::FALSE));
        row1.push(col.get(1).copied().unwrap_or(AigLit::FALSE));
    }
    bv_add(aig, &BvExpr::from_bits(row0), &BvExpr::from_bits(row1))
}

fn bv_unsigned_cmp(aig: &mut Aig, a: &BvExpr, b: &BvExpr, mut acc: AigLit) -> AigLit {
    let w = assert_same_width(a, b, "bv_cmp");
    for i in 0..w {
        let ai = a.bits[i];
        let bi = b.bits[i];
        // acc_next = (!ai & bi) | (acc & (!ai | bi))
        let lt_here = aig.and(ai.not(), bi);
        let le_here = aig.or(ai.not(), bi);
        let carry_lt = aig.and(acc, le_here);
        acc = aig.or(lt_here, carry_lt);
    }
    acc
}

/// Unsigned less-than (`a <_u b`).
#[inline]
pub fn bv_ult(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    bv_unsigned_cmp(aig, a, b, AigLit::FALSE)
}

/// Unsigned less-than-or-equal (`a <=_u b`).
#[inline]
pub fn bv_ule(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    bv_unsigned_cmp(aig, a, b, AigLit::TRUE)
}

/// Unsigned greater-than (`a >_u b`).
#[inline]
pub fn bv_ugt(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    bv_ult(aig, b, a)
}

/// Unsigned greater-than-or-equal (`a >=_u b`).
#[inline]
pub fn bv_uge(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    bv_ule(aig, b, a)
}

fn flip_sign(a: &BvExpr) -> BvExpr {
    let mut bits = a.bits.clone();
    let msb = bits.len() - 1;
    bits[msb] = bits[msb].not();
    BvExpr::from_bits(bits)
}

/// Signed two's-complement less-than (`a <_s b`).
pub fn bv_slt(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    assert_same_width(a, b, "bv_slt");
    let af = flip_sign(a);
    let bf = flip_sign(b);
    bv_ult(aig, &af, &bf)
}

/// Signed two's-complement less-than-or-equal (`a <=_s b`).
pub fn bv_sle(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    assert_same_width(a, b, "bv_sle");
    let af = flip_sign(a);
    let bf = flip_sign(b);
    bv_ule(aig, &af, &bf)
}

/// Signed two's-complement greater-than (`a >_s b`).
#[inline]
pub fn bv_sgt(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    bv_slt(aig, b, a)
}

/// Signed two's-complement greater-than-or-equal (`a >=_s b`).
#[inline]
pub fn bv_sge(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    bv_sle(aig, b, a)
}

/// Bitvector equality (`a == b`), balanced AND tree.
pub fn bv_eq(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    let w = assert_same_width(a, b, "bv_eq");
    let eq_bits: Vec<AigLit> = (0..w).map(|i| aig.iff(a.bits[i], b.bits[i])).collect();
    aig.and_many(&eq_bits)
}

/// Bitvector inequality (`a != b`).
#[inline]
pub fn bv_ne(aig: &mut Aig, a: &BvExpr, b: &BvExpr) -> AigLit {
    bv_eq(aig, a, b).not()
}

/// Bitvector if-then-else (`if cond { then_bv } else { else_bv }`).
pub fn bv_ite(aig: &mut Aig, cond: AigLit, then_bv: &BvExpr, else_bv: &BvExpr) -> BvExpr {
    let w = assert_same_width(then_bv, else_bv, "bv_ite");
    let bits = (0..w)
        .map(|i| aig.ite(cond, then_bv.bits[i], else_bv.bits[i]))
        .collect();
    BvExpr::from_bits(bits)
}

/// Inclusive bit slice `a[lo..=hi]` (matches SMT-LIB `((_ extract hi lo) a)`). Zero AND gates.
pub fn bv_extract(a: &BvExpr, hi: usize, lo: usize) -> BvExpr {
    assert!(
        lo <= hi && hi < a.width(),
        "bv_extract: invalid slice [{lo}..={hi}] for width {}",
        a.width()
    );
    BvExpr::from_bits(a.bits[lo..=hi].to_vec())
}

/// Zero-extends `a` by appending `extra_bits` zero bits on the MSB side. Zero AND gates.
pub fn bv_zext(a: &BvExpr, extra_bits: usize) -> BvExpr {
    let new_w = a.width() + extra_bits;
    assert!(
        new_w <= 64,
        "bv_zext: resulting width {new_w} exceeds 64 bits"
    );
    let mut bits = Vec::with_capacity(new_w);
    bits.extend_from_slice(&a.bits);
    bits.resize(new_w, AigLit::FALSE);
    BvExpr::from_bits(bits)
}

/// Sign-extends `a` by repeating the MSB `extra_bits` times. Zero AND gates.
pub fn bv_sext(a: &BvExpr, extra_bits: usize) -> BvExpr {
    let new_w = a.width() + extra_bits;
    assert!(
        new_w <= 64,
        "bv_sext: resulting width {new_w} exceeds 64 bits"
    );
    let sign = a.bits[a.width() - 1];
    let mut bits = Vec::with_capacity(new_w);
    bits.extend_from_slice(&a.bits);
    bits.resize(new_w, sign);
    BvExpr::from_bits(bits)
}

/// Concatenates MSB `hi` with LSB `lo` (`(hi << lo.width()) | lo`). Zero AND gates.
pub fn bv_concat(hi: &BvExpr, lo: &BvExpr) -> BvExpr {
    let new_w = hi.width() + lo.width();
    assert!(
        new_w <= 64,
        "bv_concat: resulting width {new_w} exceeds 64 bits"
    );
    let mut bits = Vec::with_capacity(new_w);
    bits.extend_from_slice(&lo.bits);
    bits.extend_from_slice(&hi.bits);
    BvExpr::from_bits(bits)
}
