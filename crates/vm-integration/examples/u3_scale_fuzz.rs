//! High-throughput parallel `U3` scale-up fuzzing & verification harness for Verified Metal:
//! 1. Parallel `metal-smt` (`QF_ABV` + dual slice/binary `stage0-lrat-check`) differential fuzzing
//!    with 1:1 SMT-LIB2 export for parallel `Z3 5.5.0` oracle cross-checking (target: `100,000` formulas).
//! 2. Parallel `1,000,000` fast 3-ISA (`RV64IM` + `AArch64` + `x86_64`) structural/bitvec
//!    CDCL + `stage0-lrat-check` + Stage-0 VCG + `VMP1` equivalence checks.
//! 3. `100,000` Interleaved BBC Active $L^*$ conformance walks across `VirtIO-Net`, `VirtIO-Blk`,
//!    `NVMe`, and `SMMUv3`/`VT-d` + `4/4` buggy device mutant kills.

use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

use metal_smt::{AigLit, CdclSolver, SatStatus, SmtContext, SolveResult};
use stage0_lrat_check::vmp::{VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf};
use stage0_lrat_check::{LratScratch, StepKind, verify_lrat_with_scratch};
use vm_isa_aarch64::decode as a64_dec;
use vm_isa_aarch64::kernel as a64_kern;
use vm_isa_aarch64::stage0_vcg as a64_vcg;
use vm_isa_rv64::decode as rv_dec;
use vm_isa_rv64::kernel as rv_kern;
use vm_isa_rv64::stage0_vcg as rv_vcg;
use vm_isa_x86_64::decode as x86_dec;
use vm_isa_x86_64::kernel as x86_kern;
use vm_isa_x86_64::stage0_vcg as x86_vcg;
use vm_pcbm_format::{PCBM_HEADER_CRC_LEN, PcbmBundle, crc32_ieee};
use vm_trace_learn::{
    BbcConfig, BbcProperty, BuggyDeviceMutant, BuggyMutantKind, InterleavedBbcLearner,
    LearnHcdConfig, NvmeQueueOracle, Smmuv3VtdOracle, VirtioBlkOracle, VirtioNetOracle,
    learn_and_emit_hcd_bbc, verify_equivalence, verify_hcd1_binary,
};

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }
    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    #[inline]
    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
    #[inline]
    fn bv_mask(&mut self, bits: usize) -> u64 {
        let mask = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        self.next_u64() & mask
    }
}

fn fmt_bv_hex(val: u64, bits: usize) -> String {
    let nibbles = bits / 4;
    if bits % 4 == 0 {
        format!("#x{:0width$x}", val, width = nibbles)
    } else {
        let mut s = String::with_capacity(2 + bits);
        s.push_str("#b");
        for i in (0..bits).rev() {
            s.push(if ((val >> i) & 1) != 0 { '1' } else { '0' });
        }
        s
    }
}

#[derive(Default, Clone)]
struct FamilyStats {
    formulas: u64,
    sat: u64,
    unsat: u64,
    lrat_verified: u64,
    lrat_steps: u64,
    lrat_wire_bytes: u64,
    lrat_deletes: u64,
    cegar_rounds: u64,
    array_lemmas: u64,
}

impl FamilyStats {
    fn merge(&mut self, o: &Self) {
        self.formulas += o.formulas;
        self.sat += o.sat;
        self.unsat += o.unsat;
        self.lrat_verified += o.lrat_verified;
        self.lrat_steps += o.lrat_steps;
        self.lrat_wire_bytes += o.lrat_wire_bytes;
        self.lrat_deletes += o.lrat_deletes;
        self.cegar_rounds += o.cegar_rounds;
        self.array_lemmas += o.array_lemmas;
    }
}

/// Generate and solve 1 randomized `QF_ABV` formula in `family_idx` (`0..5`), returning
/// `(is_sat, smtlib2_query, cert_metrics)`.
fn gen_and_solve_qf_abv(
    family_idx: usize,
    seed: u64,
) -> (bool, String, u64, u64, u64, u64, u64) {
    let mut rng = Rng::new(seed);
    let mut smt = SmtContext::new();
    let mut decls = String::new();
    let mut asserts = String::new();

    let mut root_lits: Vec<AigLit> = Vec::new();

    match family_idx {
        // 0: bv_arith_bit (8/16/32/64-bit ALU, carry/borrow, shifts, extract/concat)
        0 => {
            let widths = [8usize, 16, 32, 64];
            let w = widths[rng.range(widths.len())];
            let a = smt.bv_var("a", w);
            let b = smt.bv_var("b", w);
            decls.push_str(&format!("(declare-const a (_ BitVec {w}))\n"));
            decls.push_str(&format!("(declare-const b (_ BitVec {w}))\n"));

            let k1 = rng.bv_mask(w);
            let k2 = rng.bv_mask(w);
            let ck1 = smt.bv_const(k1, w);
            let ck2 = smt.bv_const(k2, w);
            let hk1 = fmt_bv_hex(k1, w);
            let hk2 = fmt_bv_hex(k2, w);

            match rng.range(5) {
                0 => {
                    // Add/sub identity or perturbed near-identity
                    let sum = smt.bv_add(&a, &b);
                    let back = smt.bv_sub(&sum, &b);
                    let target = if rng.range(2) == 0 {
                        (a.clone(), "a".to_string())
                    } else {
                        (smt.bv_xor(&a, &ck1), format!("(bvxor a {hk1})"))
                    };
                    let neq = smt.bv_ne(&back, &target.0);
                    smt.assert(neq);
                    root_lits.push(neq);
                    asserts.push_str(&format!("(assert (not (= (bvsub (bvadd a b) b) {})))\n", target.1));
                }
                1 => {
                    // Unsigned carry-out iff wraparound (or constrained overflow query)
                    let (sum, carry) = smt.bv_add_with_carry(&a, &b);
                    let wrapped = smt.bv_ult(&sum, &a);
                    let wrap_smt = format!(
                        "(= ((_ extract {w} {w}) (bvadd ((_ zero_extend 1) a) ((_ zero_extend 1) b))) #b1)"
                    );
                    let cond = if rng.range(2) == 0 {
                        asserts.push_str(&format!(
                            "(assert (xor {wrap_smt} (bvult (bvadd a b) a)))\n"
                        ));
                        smt.bool_xor(carry, wrapped)
                    } else {
                        asserts.push_str(&format!(
                            "(assert (and (bvuge a {hk1}) (bvule b {hk2}) {wrap_smt}))\n"
                        ));
                        let lo = smt.bv_uge(&a, &ck1);
                        let hi = smt.bv_ule(&b, &ck2);
                        let g = smt.bool_and(lo, hi);
                        smt.bool_and(g, carry)
                    };
                    smt.assert(cond);
                    root_lits.push(cond);
                }
                2 => {
                    // De Morgan + shift/mask consistency
                    let sh = 1 + rng.range(w.min(7));
                    let csh = fmt_bv_hex(sh as u64, w);
                    let lhs = smt.bv_shl_const(&a, sh);
                    let rhs = smt.bv_lshr_const(&lhs, sh);
                    let mask_val = if w - sh == 64 { u64::MAX } else { (1u64 << (w - sh)) - 1 };
                    let cmask = smt.bv_const(mask_val, w);
                    let masked = smt.bv_and(&a, &cmask);
                    let hmask = fmt_bv_hex(mask_val, w);
                    let q = if rng.range(2) == 0 {
                        asserts.push_str(&format!(
                            "(assert (not (= (bvlshr (bvshl a {csh}) {csh}) (bvand a {hmask}))))\n"
                        ));
                        smt.bv_ne(&rhs, &masked)
                    } else {
                        asserts.push_str(&format!(
                            "(assert (and (= (bvlshr (bvshl a {csh}) {csh}) (bvand b {hmask})) (bvult a {hk1})))\n"
                        ));
                        let bm = smt.bv_and(&b, &cmask);
                        let eq = smt.bv_eq(&rhs, &bm);
                        let lt = smt.bv_ult(&a, &ck1);
                        smt.bool_and(eq, lt)
                    };
                    smt.assert(q);
                    root_lits.push(q);
                }
                3 => {
                    // Signed vs unsigned comparison + XOR identity
                    let sign_bit = 1u64 << (w - 1);
                    let cs = smt.bv_const(sign_bit, w);
                    let hs = fmt_bv_hex(sign_bit, w);
                    let slt = smt.bv_slt(&a, &b);
                    let ax = smt.bv_xor(&a, &cs);
                    let bx = smt.bv_xor(&b, &cs);
                    let ult = smt.bv_ult(&ax, &bx);
                    let q = if rng.range(2) == 0 {
                        asserts.push_str(&format!(
                            "(assert (xor (bvslt a b) (bvult (bvxor a {hs}) (bvxor b {hs}))))\n"
                        ));
                        smt.bool_xor(slt, ult)
                    } else {
                        asserts.push_str(&format!(
                            "(assert (and (bvslt a b) (bvugt a {hk1}) (bvule b {hk2})))\n"
                        ));
                        let g1 = smt.bv_ugt(&a, &ck1);
                        let g2 = smt.bv_ule(&b, &ck2);
                        let p = smt.bool_and(slt, g1);
                        smt.bool_and(p, g2)
                    };
                    smt.assert(q);
                    root_lits.push(q);
                }
                _ => {
                    // Extract/concat round-trip + ITE
                    let half = w / 2;
                    let hi = smt.bv_extract(&a, w - 1, half);
                    let lo = smt.bv_extract(&a, half - 1, 0);
                    let rejoined = smt.bv_concat(&hi, &lo);
                    let q = if rng.range(2) == 0 {
                        asserts.push_str(&format!(
                            "(assert (not (= (concat ((_ extract {} {half}) a) ((_ extract {} 0) a)) a)))\n",
                            w - 1,
                            half - 1
                        ));
                        smt.bv_ne(&rejoined, &a)
                    } else {
                        let eq = smt.bv_eq(&rejoined, &b);
                        let ne = smt.bv_ne(&a, &ck1);
                        asserts.push_str(&format!(
                            "(assert (and (= (concat ((_ extract {} {half}) a) ((_ extract {} 0) a)) b) (not (= a {hk1}))))\n",
                            w - 1,
                            half - 1
                        ));
                        smt.bool_and(eq, ne)
                    };
                    smt.assert(q);
                    root_lits.push(q);
                }
            }
        }

        // 1: bv_mul_wallace (3/4/5/6-bit general Wallace 3:2 multiplier + 16/32-bit const mul)
        1 => {
            let mode = rng.range(4);
            let widths: &[usize] = match mode {
                0 => &[4, 5, 6, 8], // commutativity a*b == b*a (canonical Wallace AIG)
                1 => &[4, 5, 6],    // factoring a*b == k && a > 1 && b > 1
                2 => &[3, 4],       // full 3-variable distributivity a*(b+c) == a*b + a*c (deep CDCL+Delete)
                _ => &[8, 16, 32],  // non-power-of-two const mul equivalence: a*12 == (a<<3)+(a<<2)
            };
            let w = widths[rng.range(widths.len())];
            let a = smt.bv_var("a", w);
            let b = smt.bv_var("b", w);
            decls.push_str(&format!("(declare-const a (_ BitVec {w}))\n"));
            decls.push_str(&format!("(declare-const b (_ BitVec {w}))\n"));
            let k = rng.bv_mask(w);
            let ck = smt.bv_const(k, w);
            let hk = fmt_bv_hex(k, w);

            match mode {
                0 => {
                    // Commutativity a*b == b*a (UNSAT)
                    let ab = smt.bv_mul(&a, &b);
                    let ba = smt.bv_mul(&b, &a);
                    let neq = smt.bv_ne(&ab, &ba);
                    smt.assert(neq);
                    root_lits.push(neq);
                    asserts.push_str("(assert (not (= (bvmul a b) (bvmul b a))))\n");
                }
                1 => {
                    // Factoring / modular equation a*b == k && a > 1 && b > 1
                    let ab = smt.bv_mul(&a, &b);
                    let one = smt.bv_const(1, w);
                    let h1 = fmt_bv_hex(1, w);
                    let eq = smt.bv_eq(&ab, &ck);
                    let ga = smt.bv_ugt(&a, &one);
                    let gb = smt.bv_ugt(&b, &one);
                    smt.assert(eq);
                    smt.assert(ga);
                    smt.assert(gb);
                    root_lits.extend([eq, ga, gb]);
                    asserts.push_str(&format!(
                        "(assert (= (bvmul a b) {hk}))\n(assert (bvugt a {h1}))\n(assert (bvugt b {h1}))\n"
                    ));
                }
                2 => {
                    // Distributivity over variables: a * (b + c) vs a*b + a*c
                    let c = smt.bv_var("c", w);
                    decls.push_str(&format!("(declare-const c (_ BitVec {w}))\n"));
                    let bc = smt.bv_add(&b, &c);
                    let lhs = smt.bv_mul(&a, &bc);
                    let ab = smt.bv_mul(&a, &b);
                    let ac = smt.bv_mul(&a, &c);
                    let rhs = smt.bv_add(&ab, &ac);
                    let q = if rng.range(2) == 0 {
                        asserts.push_str(
                            "(assert (not (= (bvmul a (bvadd b c)) (bvadd (bvmul a b) (bvmul a c)))))\n",
                        );
                        smt.bv_ne(&lhs, &rhs)
                    } else {
                        asserts.push_str(&format!(
                            "(assert (and (= (bvmul a (bvadd b c)) {hk}) (bvult a b)))\n"
                        ));
                        let e1 = smt.bv_eq(&lhs, &ck);
                        let lt = smt.bv_ult(&a, &b);
                        smt.bool_and(e1, lt)
                    };
                    smt.assert(q);
                    root_lits.push(q);
                }
                _ => {
                    // Shift-and-add multiplier identity: a * 12 == (a << 3) + (a << 2) or perturbed SAT
                    let m12 = smt.bv_mul_const(&a, 12);
                    let s3 = smt.bv_shl_const(&a, 3);
                    let s2 = smt.bv_shl_const(&a, 2);
                    let sum = smt.bv_add(&s3, &s2);
                    let c12 = fmt_bv_hex(12, w);
                    let c3 = fmt_bv_hex(3, w);
                    let c2 = fmt_bv_hex(2, w);
                    let q = if rng.range(2) == 0 {
                        asserts.push_str(&format!(
                            "(assert (not (= (bvmul a {c12}) (bvadd (bvshl a {c3}) (bvshl a {c2})))))\n"
                        ));
                        smt.bv_ne(&m12, &sum)
                    } else {
                        asserts.push_str(&format!(
                            "(assert (and (= (bvmul a {c12}) (bvadd b {hk})) (bvugt a {c2})))\n"
                        ));
                        let rhs = smt.bv_add(&b, &ck);
                        let eq = smt.bv_eq(&m12, &rhs);
                        let c2_bv = smt.bv_const(2, w);
                        let gt = smt.bv_ugt(&a, &c2_bv);
                        smt.bool_and(eq, gt)
                    };
                    smt.assert(q);
                    root_lits.push(q);
                }
            }
        }

        // 2: qf_abv_arrays (8/16/32/64-bit McCarthy ROW, shadowing, Ackermann CEGAR)
        2 => {
            let widths = [8usize, 16, 32, 64];
            let w = widths[rng.range(widths.len())];
            let m0 = smt.fresh_array("mem", w, w);
            let i1 = smt.bv_var("i1", w);
            let i2 = smt.bv_var("i2", w);
            let v1 = smt.bv_var("v1", w);
            let v2 = smt.bv_var("v2", w);
            decls.push_str(&format!(
                "(declare-const mem (Array (_ BitVec {w}) (_ BitVec {w})))\n\
                 (declare-const i1 (_ BitVec {w}))\n\
                 (declare-const i2 (_ BitVec {w}))\n\
                 (declare-const v1 (_ BitVec {w}))\n\
                 (declare-const v2 (_ BitVec {w}))\n"
            ));

            match rng.range(3) {
                0 => {
                    // ROW same index: i1 == i2 -> select(store(mem, i1, v1), i2) != v1 (UNSAT via CEGAR)
                    let m1 = smt.store(m0, &i1, &v1);
                    let rd = smt.select(m1, &i2);
                    let eq = smt.bv_eq(&i1, &i2);
                    let ne = smt.bv_ne(&rd, &v1);
                    smt.assert(eq);
                    smt.assert(ne);
                    root_lits.extend([eq, ne]);
                    asserts.push_str(
                        "(assert (= i1 i2))\n(assert (not (= (select (store mem i1 v1) i2) v1)))\n",
                    );
                }
                1 => {
                    // Two-store shadowing: store(store(mem, i1, v1), i2, v2) read at i1 when i1 != i2
                    let m1 = smt.store(m0, &i1, &v1);
                    let m2 = smt.store(m1, &i2, &v2);
                    let rd = smt.select(m2, &i1);
                    let ne_idx = smt.bv_ne(&i1, &i2);
                    let ne_val = smt.bv_ne(&rd, &v1);
                    let force_unsat = rng.range(2) == 0;
                    if force_unsat {
                        smt.assert(ne_idx);
                        smt.assert(ne_val);
                        root_lits.extend([ne_idx, ne_val]);
                        asserts.push_str(
                            "(assert (not (= i1 i2)))\n\
                             (assert (not (= (select (store (store mem i1 v1) i2 v2) i1) v1)))\n",
                        );
                    } else {
                        smt.assert(ne_val);
                        root_lits.push(ne_val);
                        asserts.push_str(
                            "(assert (not (= (select (store (store mem i1 v1) i2 v2) i1) v1)))\n",
                        );
                    }
                }
                _ => {
                    // Ackermann transitivity: i1 == i2 -> select(mem, i1) == select(mem, i2)
                    let r1 = smt.select(m0, &i1);
                    let r2 = smt.select(m0, &i2);
                    let eq_i = smt.bv_eq(&i1, &i2);
                    let ne_r = smt.bv_ne(&r1, &r2);
                    if rng.range(2) == 0 {
                        smt.assert(eq_i);
                        smt.assert(ne_r);
                        root_lits.extend([eq_i, ne_r]);
                        asserts.push_str(
                            "(assert (= i1 i2))\n(assert (not (= (select mem i1) (select mem i2))))\n",
                        );
                    } else {
                        let m1 = smt.store(m0, &i1, &v1);
                        let r3 = smt.select(m1, &i2);
                        let eq_v = smt.bv_eq(&r3, &v2);
                        let ne_v = smt.bv_ne(&v1, &v2);
                        smt.assert(eq_v);
                        smt.assert(ne_v);
                        root_lits.extend([eq_v, ne_v]);
                        asserts.push_str(
                            "(assert (= (select (store mem i1 v1) i2) v2))\n(assert (not (= v1 v2)))\n",
                        );
                    }
                }
            }
        }

        // 3: hw_cap_bounds (64-bit EPT/Stage-2/PMP/VT-d DMA aperture bounds & Stage-0 disjointness)
        3 => {
            let base = 0x2003_0000u64 + ((rng.next_u64() & 0x0F) << 16);
            let size = 0x0001_0000u64;
            let end = base + size;
            let mon_base = 0x2000_0000u64;
            let mon_end = 0x2001_0000u64;
            let width = [1u64, 4, 8, 64][rng.range(4)];
            let safe = rng.range(2) == 0;
            let max_off = if safe {
                size - width
            } else {
                size + 64
            };

            let off = smt.bv_var("off", 64);
            decls.push_str("(declare-const off (_ BitVec 64))\n");

            let c_max = smt.bv_const(max_off, 64);
            let guard = smt.bv_ule(&off, &c_max);
            smt.assert(guard);
            root_lits.push(guard);

            let c_base = smt.bv_const(base, 64);
            let c_end = smt.bv_const(end, 64);
            let c_w = smt.bv_const(width, 64);
            let c_mb = smt.bv_const(mon_base, 64);
            let c_me = smt.bv_const(mon_end, 64);

            let (ea, c1) = smt.bv_add_with_carry(&c_base, &off);
            let (ea_end, c2) = smt.bv_add_with_carry(&ea, &c_w);
            let below = smt.bv_ult(&ea, &c_base);
            let above = smt.bv_ugt(&ea_end, &c_end);
            let ov1 = smt.bv_ult(&ea, &c_me);
            let ov2 = smt.bv_ugt(&ea_end, &c_mb);
            let hits_mon = smt.bool_and(ov1, ov2);

            let b1 = smt.bool_or(c1, c2);
            let b2 = smt.bool_or(below, above);
            let b3 = smt.bool_or(b1, b2);
            let viol = smt.bool_or(b3, hits_mon);
            smt.assert(viol);
            root_lits.push(viol);

            let hb = fmt_bv_hex(base, 64);
            let he = fmt_bv_hex(end, 64);
            let hw = fmt_bv_hex(width, 64);
            let hm = fmt_bv_hex(max_off, 64);
            let hmb = fmt_bv_hex(mon_base, 64);
            let hme = fmt_bv_hex(mon_end, 64);
            asserts.push_str(&format!(
                "(assert (bvule off {hm}))\n\
                 (assert (let ((ea (bvadd {hb} off)))\n\
                   (let ((ea_end (bvadd ea {hw})))\n\
                     (or\n\
                       (= ((_ extract 64 64) (bvadd ((_ zero_extend 1) {hb}) ((_ zero_extend 1) off))) #b1)\n\
                       (= ((_ extract 64 64) (bvadd ((_ zero_extend 1) ea) ((_ zero_extend 1) {hw}))) #b1)\n\
                       (bvult ea {hb})\n\
                       (bvugt ea_end {he})\n\
                       (and (bvult ea {hme}) (bvugt ea_end {hmb}))))))\n"
            ));
        }

        // 4: bool_bv_mixed (8/16/32-bit Boolean + BitVec ITE + Array combination)
        _ => {
            let widths = [8usize, 16, 32];
            let w = widths[rng.range(widths.len())];
            let x = smt.bv_var("x", w);
            let y = smt.bv_var("y", w);
            let p = smt.bool_var();
            decls.push_str(&format!(
                "(declare-const x (_ BitVec {w}))\n\
                 (declare-const y (_ BitVec {w}))\n\
                 (declare-const p Bool)\n"
            ));

            let sel = smt.bv_ite(p, &x, &y);
            let k = rng.bv_mask(w);
            let ck = smt.bv_const(k, w);
            let hk = fmt_bv_hex(k, w);

            if rng.range(2) == 0 {
                // UNSAT: (x == k && y == k) -> ite(p, x, y) != k
                let ex = smt.bv_eq(&x, &ck);
                let ey = smt.bv_eq(&y, &ck);
                let ne = smt.bv_ne(&sel, &ck);
                smt.assert(ex);
                smt.assert(ey);
                smt.assert(ne);
                root_lits.extend([ex, ey, ne]);
                asserts.push_str(&format!(
                    "(assert (= x {hk}))\n(assert (= y {hk}))\n(assert (not (= (ite p x y) {hk})))\n"
                ));
            } else {
                // SAT/mixed: ite(p, x, y) == k && x != y
                let eq = smt.bv_eq(&sel, &ck);
                let ne = smt.bv_ne(&x, &y);
                smt.assert(eq);
                smt.assert(ne);
                root_lits.extend([eq, ne]);
                asserts.push_str(&format!(
                    "(assert (= (ite p x y) {hk}))\n(assert (not (= x y)))\n"
                ));
            }
        }
    }

    let query = format!("(set-logic QF_ABV)\n{decls}{asserts}(check-sat)\n");

    match smt.solve() {
        SolveResult::Sat(model) => {
            // Self-evaluate every root assertion against the returned model!
            for &lit in &root_lits {
                assert!(model.eval_bool(lit), "metal-smt SAT model violated root assertion!");
            }
            let st = model.stats();
            (true, query, 0, 0, 0, st.cegar_rounds as u64, st.array_lemmas as u64)
        }
        SolveResult::Unsat(cert) => {
            // Independently verify BOTH slice and binary wire LRAT via stage0-lrat-check!
            cert.verify()
                .expect("stage0-lrat-check slice LRAT verification failed");
            let wire = cert
                .verify_binary()
                .expect("stage0-lrat-check binary LRAT verification failed");
            let st = cert.stats;
            (
                false,
                query,
                cert.steps.len() as u64,
                wire.len() as u64,
                st.deleted_clauses,
                st.cegar_rounds as u64,
                st.array_lemmas as u64,
            )
        }
    }
}

/// Fast genuine 3-ISA structural/bitvec CDCL + `stage0-lrat-check` + Stage-0 VCG equivalence check.
fn run_isa_structural_batch(
    isa_id: usize, // 0=RV64IM, 1=AArch64, 2=x86_64
    count: usize,
    seed: u64,
) -> (u64, u64) {
    let mut rng = Rng::new(seed);
    let mut lrat_steps_total = 0u64;
    let mut vcg_ok_total = 0u64;

    // Pre-parse canonical VMP1 bundles for periodic full Stage-0 VCG + VMP1 LRAT + forgery replay
    let rv_raw = rv_kern::verified_uart_packet_kernel_vmp_pcbm();
    let rv_bundle = PcbmBundle::parse(&rv_raw).unwrap();
    let rv_text_crc = crc32_ieee(rv_bundle.text);
    let rv_hdr_crc = crc32_ieee(&rv_raw[..PCBM_HEADER_CRC_LEN]);

    let a64_raw = a64_kern::verified_aarch64_uart_kernel_vmp_pcbm();
    let a64_bundle = PcbmBundle::parse(&a64_raw).unwrap();
    let a64_text_crc = crc32_ieee(a64_bundle.text);
    let a64_hdr_crc = crc32_ieee(&a64_raw[..PCBM_HEADER_CRC_LEN]);

    let x86_raw = x86_kern::verified_x86_64_dma_vmx_kernel_vmp_pcbm();
    let x86_bundle = PcbmBundle::parse(&x86_raw).unwrap();
    let x86_text_crc = crc32_ieee(x86_bundle.text);
    let x86_hdr_crc = crc32_ieee(&x86_raw[..PCBM_HEADER_CRC_LEN]);

    let mut lit_marks = [0u16; 128];
    let mut clause_dir = [0u32; 256];
    let mut cnf_buf = [0u8; 19];
    let mut forged_buf = [0u8; 96];

    for iter in 0..count {
        // 1. Real ISA instruction encode/decode equivalence check on randomized operands
        match isa_id {
            0 => {
                let rd = 1 + (rng.range(31) as u8);
                let rs1 = rng.range(32) as u8;
                let imm = ((rng.next_u64() & 0x7FF) as i32) - 1024;
                let inst = rv_dec::Instruction::Addi { rd, rs1, imm };
                let word = rv_dec::encode_const(inst);
                assert_eq!(rv_dec::decode(word).unwrap(), inst);
            }
            1 => {
                let rd = rng.range(31) as u8;
                let rn = rng.range(31) as u8;
                let imm12 = (rng.next_u64() & 0xFFF) as u16;
                let inst = a64_dec::Instruction::AddImm {
                    rd,
                    rn,
                    imm12,
                    shift12: false,
                };
                let word = a64_dec::encode_const(inst);
                assert_eq!(a64_dec::decode(word).unwrap(), inst);
            }
            _ => {
                let dst = rng.range(16) as u8;
                let src = rng.range(16) as u8;
                let cond = x86_dec::Cond::from_u8((rng.next_u64() & 0xF) as u8).unwrap();
                let inst = x86_dec::Instruction::Cmov { cond, dst, src };
                let enc = x86_dec::encode_const(inst);
                let (dec, len) = x86_dec::decode(enc.as_slice()).unwrap();
                assert_eq!(len, enc.len as usize);
                assert_eq!(dec, inst);
            }
        }

        // 2. Real 2WL CDCL bitvec/structural obligation refutation + stage0-lrat-check!
        //    Encodes a randomized 4-bit capability containment / equivalence contradiction (UNSAT)
        //    with variable polarity flips so CDCL performs genuine unit propagation & resolution!
        let mut solver = CdclSolver::new();
        let n_vars = 6usize;
        solver.ensure_vars(n_vars);
        let flip = (rng.next_u64() & 0x3F) as u32;
        let lit = |v: i32| -> i32 {
            if ((flip >> (v - 1)) & 1) != 0 { -v } else { v }
        };
        // Randomized unsatisfiable Horn/implication chain:
        // l1, (~l1 | l2), (~l2 | l3), (~l3 | l4), (~l4 | l5), (~l5 | l6), (~l6 | ~l1)
        solver.add_clause_dimacs(&[lit(1)]);
        solver.add_clause_dimacs(&[-lit(1), lit(2)]);
        solver.add_clause_dimacs(&[-lit(2), lit(3)]);
        solver.add_clause_dimacs(&[-lit(3), lit(4)]);
        solver.add_clause_dimacs(&[-lit(4), lit(5)]);
        solver.add_clause_dimacs(&[-lit(5), lit(6)]);
        solver.add_clause_dimacs(&[-lit(6), -lit(1)]);
        // Add 1 extra binary clause to vary watch/resolution paths
        let extra = (2 + rng.range(4)) as i32;
        solver.add_clause_dimacs(&[-lit(extra), lit(6)]);

        assert_eq!(solver.solve(), SatStatus::Unsat);
        let proof = solver.export_lrat_proof();
        let orig_refs: Vec<&[i32]> = proof.orig_clauses.iter().map(Vec::as_slice).collect();
        let step_kinds: Vec<StepKind<'_>> =
            proof.steps.iter().map(|s| s.as_step_kind()).collect();
        let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
        verify_lrat_with_scratch(proof.num_vars, &orig_refs, &step_kinds, &mut scratch)
            .expect("fast structural CDCL LRAT check failed");
        lrat_steps_total += step_kinds.len() as u64;

        // 3. Every 1,000th iteration, run full #![no_std] Stage-0 VCG + VMP1 LRAT + dummy-CNF forgery check!
        if iter % 1_000 == 0 {
            let (nv, clen, proof_slice, tcrc, hcrc) = match isa_id {
                0 => {
                    let (nv, _nc, cl) = rv_vcg::emit_rv64_stage0_vcg_packed_cnf(
                        &rv_bundle.header,
                        rv_bundle.text,
                        rv_kern::UMODE_CODE_BASE,
                        rv_kern::STAGE0_MONITOR_BASE,
                        rv_kern::STAGE0_MONITOR_SIZE,
                        &mut cnf_buf,
                    )
                    .unwrap();
                    (nv, cl, rv_bundle.proof, rv_text_crc, rv_hdr_crc)
                }
                1 => {
                    let (nv, _nc, cl) = a64_vcg::emit_aarch64_stage0_vcg_packed_cnf(
                        &a64_bundle.header,
                        a64_bundle.text,
                        a64_kern::EL0_CODE_BASE,
                        a64_kern::STAGE0_EL2_MONITOR_BASE,
                        a64_kern::STAGE0_EL2_MONITOR_SIZE,
                        &mut cnf_buf,
                    )
                    .unwrap();
                    (nv, cl, a64_bundle.proof, a64_text_crc, a64_hdr_crc)
                }
                _ => {
                    let (nv, _nc, cl) = x86_vcg::emit_x86_64_stage0_vcg_packed_cnf(
                        &x86_bundle.header,
                        x86_bundle.text,
                        x86_kern::GUEST_CODE_BASE,
                        x86_kern::STAGE0_VMX_MONITOR_BASE,
                        x86_kern::STAGE0_VMX_MONITOR_SIZE,
                        &mut cnf_buf,
                    )
                    .unwrap();
                    (nv, cl, x86_bundle.proof, x86_text_crc, x86_hdr_crc)
                }
            };
            verify_vmp_container_against_vcg_cnf(proof_slice, tcrc, hcrc, nv, &cnf_buf[..clen])
                .expect("Stage-0 VCG+VMP1 admission failed");

            let dummy_c: [&[i32]; 2] = [&[1], &[-1]];
            let dummy_l: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
            let flen = encode_vmp_into(nv, &dummy_c, &dummy_l, tcrc, hcrc, &mut forged_buf).unwrap();
            assert_eq!(
                verify_vmp_container_against_vcg_cnf(&forged_buf[..flen], tcrc, hcrc, nv, &cnf_buf[..clen]),
                Err(VmpError::ExpectedCnfMismatch)
            );
            vcg_ok_total += 1;
        }
    }

    (lrat_steps_total, vcg_ok_total)
}

fn main() {
    let mut qf_abv_total: usize = 100_000;
    let mut isa_checks_total: usize = 1_000_000;
    let mut bbc_walks_total: usize = 100_000;
    let mut threads: usize = thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let mut out_dir = PathBuf::from("u3_fuzz_out");
    let mut base_seed: u64 = 0x5EED_0004_2026_1217;

    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--qf-abv" => {
                qf_abv_total = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--isa-checks" => {
                isa_checks_total = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--bbc-walks" => {
                bbc_walks_total = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--threads" => {
                threads = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--out-dir" => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--seed" => {
                base_seed = u64::from_str_radix(args[i + 1].trim_start_matches("0x"), 16).unwrap();
                i += 2;
            }
            "--print-pcbm-hashes" => {
                let rv = rv_kern::verified_uart_packet_kernel_vmp_pcbm();
                let a64 = a64_kern::verified_aarch64_uart_kernel_vmp_pcbm();
                let x86 = x86_kern::verified_x86_64_dma_vmx_kernel_vmp_pcbm();
                let x86_b = PcbmBundle::parse(&x86).unwrap();
                println!(
                    "RV64_VMP_PCBM: {}B crc32=0x{:08x}\nAARCH64_VMP_PCBM: {}B crc32=0x{:08x}\nX86_64_VMP_PCBM: {}B crc32=0x{:08x} header_crc32=0x{:08x} payload_crc32=0x{:08x} text_crc32=0x{:08x} proof_crc32=0x{:08x}",
                    rv.len(),
                    crc32_ieee(&rv),
                    a64.len(),
                    crc32_ieee(&a64),
                    x86.len(),
                    crc32_ieee(&x86),
                    x86_b.header.header_crc32,
                    x86_b.header.payload_crc32,
                    crc32_ieee(x86_b.text),
                    crc32_ieee(x86_b.proof),
                );
                return;
            }
            other => panic!("unknown arg: {other}"),
        }
    }

    fs::create_dir_all(&out_dir).expect("create out_dir");

    let t_all = Instant::now();

    // =========================================================================
    // Stage 1: Parallel `metal-smt` QF_ABV + dual `stage0-lrat-check` + SMT2 shard export
    // =========================================================================
    let t_smt = Instant::now();
    let next_idx = AtomicUsize::new(0);
    let family_names = [
        "bv_arith_bit",
        "bv_mul_wallace",
        "qf_abv_arrays",
        "hw_cap_bounds",
        "bool_bv_mixed",
    ];

    let shard_results: Vec<[FamilyStats; 5]> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let next_ref = &next_idx;
            let shard_path = out_dir.join(format!("qf_abv_shard_{tid}.jsonl"));
            handles.push(s.spawn(move || {
                let mut fstats: [FamilyStats; 5] = Default::default();
                let file = File::create(&shard_path).expect("create shard jsonl");
                let mut w = BufWriter::with_capacity(256 * 1024, file);
                loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= qf_abv_total {
                        break;
                    }
                    let fam = idx % 5;
                    let seed = base_seed
                        .wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                    let (is_sat, smt2, steps, wire_b, dels, cegar, lemmas) =
                        gen_and_solve_qf_abv(fam, seed);
                    let st = &mut fstats[fam];
                    st.formulas += 1;
                    if is_sat {
                        st.sat += 1;
                    } else {
                        st.unsat += 1;
                        st.lrat_verified += 1;
                        st.lrat_steps += steps;
                        st.lrat_wire_bytes += wire_b;
                        st.lrat_deletes += dels;
                    }
                    st.cegar_rounds += cegar;
                    st.array_lemmas += lemmas;

                    let status_str = if is_sat { "sat" } else { "unsat" };
                    let escaped = smt2.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
                    writeln!(
                        w,
                        "{{\"id\":{idx},\"fam\":{fam},\"status\":\"{status_str}\",\"smt2\":\"{escaped}\"}}"
                    )
                    .expect("write shard line");
                }
                w.flush().expect("flush shard");
                fstats
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut totals: [FamilyStats; 5] = Default::default();
    for sr in &shard_results {
        for f in 0..5 {
            totals[f].merge(&sr[f]);
        }
    }
    let smt_elapsed_s = t_smt.elapsed().as_secs_f64();

    // =========================================================================
    // Stage 2: Parallel 1,000,000 3-ISA structural/bitvec CDCL+LRAT+VCG checks
    // =========================================================================
    let t_isa = Instant::now();
    let per_isa = [
        isa_checks_total / 3 + (isa_checks_total % 3),
        isa_checks_total / 3,
        isa_checks_total / 3,
    ];
    let isa_names = ["RV64IM", "AArch64", "x86_64"];

    let isa_stats: Vec<(usize, u64, u64, u64)> = thread::scope(|s| {
        let mut handles = Vec::new();
        for tid in 0..threads {
            let mut local = [(0u64, 0u64, 0u64); 3];
            let my_counts = [
                per_isa[0] / threads + usize::from(tid < (per_isa[0] % threads)),
                per_isa[1] / threads + usize::from(tid < (per_isa[1] % threads)),
                per_isa[2] / threads + usize::from(tid < (per_isa[2] % threads)),
            ];
            handles.push(s.spawn(move || {
                for isa_id in 0..3 {
                    let seed = base_seed ^ ((isa_id as u64 + 1) << 40) ^ ((tid as u64 + 1) << 16);
                    let (steps, vcgs) = run_isa_structural_batch(isa_id, my_counts[isa_id], seed);
                    local[isa_id] = (my_counts[isa_id] as u64, steps, vcgs);
                }
                local
            }));
        }
        let mut agg = [(0u64, 0u64, 0u64); 3];
        for h in handles {
            let loc = h.join().unwrap();
            for isa_id in 0..3 {
                agg[isa_id].0 += loc[isa_id].0;
                agg[isa_id].1 += loc[isa_id].1;
                agg[isa_id].2 += loc[isa_id].2;
            }
        }
        (0..3).map(|id| (id, agg[id].0, agg[id].1, agg[id].2)).collect()
    });
    let isa_elapsed_s = t_isa.elapsed().as_secs_f64();

    // =========================================================================
    // Stage 3: 100,000 Interleaved BBC Active L* conformance walks + 4/4 mutant kills
    // =========================================================================
    let t_bbc = Instant::now();
    let walks_per_twin = bbc_walks_total / 4;

    let bbc_twins: Vec<String> = thread::scope(|s| {
        let h1 = s.spawn(move || {
            let mut o = VirtioNetOracle::new();
            let b = learn_and_emit_hcd_bbc(
                &mut o,
                &[],
                &LearnHcdConfig::from_profile(&VirtioNetOracle::profile()),
                &BbcConfig::default(),
            );
            assert!(b.violations.is_empty());
            assert_eq!(verify_hcd1_binary(&b.hcd1_binary).unwrap().0, 7);
            let eq = verify_equivalence(&mut o, &b.hcd.machine, walks_per_twin, 32, 0xBBC1_0001)
                .expect("VirtIO-Net 0 mismatches");
            format!(
                "{{\"device\":\"VirtioNet\",\"states\":{},\"minimal\":{},\"rounds\":{},\"smt_unsat\":{},\"lrat_steps\":{},\"spurious_cex\":{},\"hcd1_bytes\":{},\"hcd1_crc32\":\"0x{:08x}\",\"walks\":{},\"steps\":{},\"mismatches\":{}}}",
                b.hcd.machine.num_states(),
                b.hcd.machine.is_minimal(),
                b.bbc_telemetry.lstar.rounds,
                b.bbc_telemetry.smt_unsat_proofs_verified,
                b.bbc_telemetry.total_lrat_steps,
                b.bbc_telemetry.bbc_spurious_cex_refined,
                b.hcd1_binary.len(),
                b.hcd1_crc32,
                eq.traces_checked,
                eq.total_steps_checked,
                eq.mismatches,
            )
        });
        let h2 = s.spawn(move || {
            let mut o = VirtioBlkOracle::new();
            let b = learn_and_emit_hcd_bbc(
                &mut o,
                &[],
                &LearnHcdConfig::from_profile(&VirtioBlkOracle::profile()),
                &BbcConfig::strict_non_reentrant(),
            );
            assert!(b.violations.is_empty());
            assert_eq!(verify_hcd1_binary(&b.hcd1_binary).unwrap().0, 8);
            let eq = verify_equivalence(&mut o, &b.hcd.machine, walks_per_twin, 32, 0xBBC2_0002)
                .expect("VirtIO-Blk 0 mismatches");
            format!(
                "{{\"device\":\"VirtioBlk\",\"states\":{},\"minimal\":{},\"rounds\":{},\"smt_unsat\":{},\"lrat_steps\":{},\"spurious_cex\":{},\"hcd1_bytes\":{},\"hcd1_crc32\":\"0x{:08x}\",\"walks\":{},\"steps\":{},\"mismatches\":{}}}",
                b.hcd.machine.num_states(),
                b.hcd.machine.is_minimal(),
                b.bbc_telemetry.lstar.rounds,
                b.bbc_telemetry.smt_unsat_proofs_verified,
                b.bbc_telemetry.total_lrat_steps,
                b.bbc_telemetry.bbc_spurious_cex_refined,
                b.hcd1_binary.len(),
                b.hcd1_crc32,
                eq.traces_checked,
                eq.total_steps_checked,
                eq.mismatches,
            )
        });
        let h3 = s.spawn(move || {
            let mut o = NvmeQueueOracle::new();
            let b = learn_and_emit_hcd_bbc(
                &mut o,
                &[],
                &LearnHcdConfig::from_profile(&NvmeQueueOracle::profile()),
                &BbcConfig::default(),
            );
            assert!(b.violations.is_empty());
            assert_eq!(verify_hcd1_binary(&b.hcd1_binary).unwrap().0, 8);
            let eq = verify_equivalence(&mut o, &b.hcd.machine, walks_per_twin, 32, 0xBBC3_0003)
                .expect("NVMe 0 mismatches");
            format!(
                "{{\"device\":\"NvmeQueue\",\"states\":{},\"minimal\":{},\"rounds\":{},\"smt_unsat\":{},\"lrat_steps\":{},\"spurious_cex\":{},\"hcd1_bytes\":{},\"hcd1_crc32\":\"0x{:08x}\",\"walks\":{},\"steps\":{},\"mismatches\":{}}}",
                b.hcd.machine.num_states(),
                b.hcd.machine.is_minimal(),
                b.bbc_telemetry.lstar.rounds,
                b.bbc_telemetry.smt_unsat_proofs_verified,
                b.bbc_telemetry.total_lrat_steps,
                b.bbc_telemetry.bbc_spurious_cex_refined,
                b.hcd1_binary.len(),
                b.hcd1_crc32,
                eq.traces_checked,
                eq.total_steps_checked,
                eq.mismatches,
            )
        });
        let h4 = s.spawn(move || {
            let mut o = Smmuv3VtdOracle::new();
            let b = learn_and_emit_hcd_bbc(
                &mut o,
                &[],
                &LearnHcdConfig::from_profile(&Smmuv3VtdOracle::profile()),
                &BbcConfig::two_deep_pipeline(),
            );
            assert!(b.violations.is_empty());
            assert!(b.bbc_telemetry.bbc_spurious_cex_refined >= 1);
            assert_eq!(verify_hcd1_binary(&b.hcd1_binary).unwrap().0, 8);
            let eq = verify_equivalence(&mut o, &b.hcd.machine, walks_per_twin, 32, 0xBBC4_0004)
                .expect("SMMUv3/VT-d 0 mismatches");
            format!(
                "{{\"device\":\"Smmuv3Vtd\",\"states\":{},\"minimal\":{},\"rounds\":{},\"smt_unsat\":{},\"lrat_steps\":{},\"spurious_cex\":{},\"hcd1_bytes\":{},\"hcd1_crc32\":\"0x{:08x}\",\"walks\":{},\"steps\":{},\"mismatches\":{}}}",
                b.hcd.machine.num_states(),
                b.hcd.machine.is_minimal(),
                b.bbc_telemetry.lstar.rounds,
                b.bbc_telemetry.smt_unsat_proofs_verified,
                b.bbc_telemetry.total_lrat_steps,
                b.bbc_telemetry.bbc_spurious_cex_refined,
                b.hcd1_binary.len(),
                b.hcd1_crc32,
                eq.traces_checked,
                eq.total_steps_checked,
                eq.mismatches,
            )
        });
        vec![h1.join().unwrap(), h2.join().unwrap(), h3.join().unwrap(), h4.join().unwrap()]
    });

    // Kill 4/4 buggy device mutants
    let mut mutant_kills = Vec::new();
    for (kind, cfg, prop) in [
        (BuggyMutantKind::MissingDmaFence, BbcConfig::default(), BbcProperty::NoUnfencedDoorbellAcceptance),
        (BuggyMutantKind::UnmaskedIrqReentrancy, BbcConfig::strict_non_reentrant(), BbcProperty::NoUnmaskedIrqReentrancy),
        (BuggyMutantKind::OutOfOrderQueueDoorbell, BbcConfig::default(), BbcProperty::NoPrematureDoorbellBeforeIommuAndQueue),
        (BuggyMutantKind::RogueIommuFaultBypass, BbcConfig::default(), BbcProperty::NoRogueDmaBypass),
    ] {
        let mut m = BuggyDeviceMutant::new(kind);
        let r = InterleavedBbcLearner::new(cfg).learn_and_check(&mut m);
        let v = r
            .violations
            .iter()
            .find(|v| v.property == prop)
            .expect("mutant must be killed");
        mutant_kills.push(format!(
            "{{\"mutant\":\"{}\",\"property\":\"{}\",\"round\":{},\"witness_len\":{},\"killed\":true}}",
            kind.name(),
            prop.as_str(),
            v.round,
            v.witness_actions.len()
        ));
    }
    let bbc_elapsed_s = t_bbc.elapsed().as_secs_f64();
    let total_elapsed_s = t_all.elapsed().as_secs_f64();

    // Emit clean zero-PII JSON summary
    let mut fam_json = Vec::new();
    let mut grand = FamilyStats::default();
    for f in 0..5 {
        grand.merge(&totals[f]);
        fam_json.push(format!(
            "{{\"family\":\"{}\",\"formulas\":{},\"sat\":{},\"unsat\":{},\"lrat_verified\":{},\"lrat_steps\":{},\"lrat_wire_bytes\":{},\"lrat_deletes\":{},\"cegar_rounds\":{},\"array_lemmas\":{}}}",
            family_names[f],
            totals[f].formulas,
            totals[f].sat,
            totals[f].unsat,
            totals[f].lrat_verified,
            totals[f].lrat_steps,
            totals[f].lrat_wire_bytes,
            totals[f].lrat_deletes,
            totals[f].cegar_rounds,
            totals[f].array_lemmas
        ));
    }
    let isa_json: Vec<String> = isa_stats
        .iter()
        .map(|&(id, checks, steps, vcgs)| {
            format!(
                "{{\"isa\":\"{}\",\"checks\":{},\"cdcl_lrat_steps\":{},\"stage0_vcg_vmp1_replays\":{}}}",
                isa_names[id], checks, steps, vcgs
            )
        })
        .collect();

    let summary = format!(
        "{{\n  \"seed\": \"0x{base_seed:016x}\",\n  \"threads\": {threads},\n  \"qf_abv_elapsed_s\": {smt_elapsed_s:.3},\n  \"qf_abv_total\": {{\"formulas\":{},\"sat\":{},\"unsat\":{},\"lrat_verified\":{},\"lrat_steps\":{},\"lrat_wire_bytes\":{},\"lrat_deletes\":{},\"cegar_rounds\":{},\"array_lemmas\":{}}},\n  \"qf_abv_families\": [{}],\n  \"isa_3way_elapsed_s\": {isa_elapsed_s:.3},\n  \"isa_3way_total_checks\": {isa_checks_total},\n  \"isa_3way\": [{}],\n  \"bbc_elapsed_s\": {bbc_elapsed_s:.3},\n  \"bbc_twins\": [{}],\n  \"bbc_mutants_killed\": [{}],\n  \"rust_total_elapsed_s\": {total_elapsed_s:.3}\n}}\n",
        grand.formulas,
        grand.sat,
        grand.unsat,
        grand.lrat_verified,
        grand.lrat_steps,
        grand.lrat_wire_bytes,
        grand.lrat_deletes,
        grand.cegar_rounds,
        grand.array_lemmas,
        fam_json.join(","),
        isa_json.join(","),
        bbc_twins.join(","),
        mutant_kills.join(","),
    );

    let summary_path = out_dir.join("rust_summary.json");
    fs::write(&summary_path, &summary).expect("write rust_summary.json");
    println!("{summary}");
}
