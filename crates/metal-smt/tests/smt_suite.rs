use std::time::Instant;

use metal_smt::{CdclSolver, SatStatus, SmtContext, SolveResult};
use stage0_lrat_check::{LratScratch, StepKind, verify_lrat_binary_with_scratch, verify_lrat_with_scratch};

fn assert_unsat_and_verify_both(ctx: &mut SmtContext, label: &str) -> metal_smt::LratCertificate {
    let t0 = Instant::now();
    match ctx.solve() {
        SolveResult::Unsat(cert) => {
            // Double-check both slice LRAT and compact binary wire LRAT independently!
            cert.verify()
                .unwrap_or_else(|e| panic!("{label}: slice LRAT verification failed: {e:?}"));
            let wire = cert
                .verify_binary()
                .unwrap_or_else(|e| panic!("{label}: binary LRAT verification failed: {e:?}"));
            let elapsed = t0.elapsed();
            assert!(
                !wire.is_empty(),
                "{label}: binary LRAT wire encoding should be non-empty"
            );
            eprintln!(
                "[UNSAT OK] {label}: {:.2} ms | vars={} orig={} steps={} wire={}B cegar={} lemmas={}",
                elapsed.as_secs_f64() * 1000.0,
                cert.stats.num_vars,
                cert.stats.num_orig_clauses,
                cert.stats.lrat_steps,
                wire.len(),
                cert.stats.cegar_rounds,
                cert.stats.array_lemmas,
            );
            cert
        }
        SolveResult::Sat(model) => {
            panic!("{label}: expected UNSAT, got SAT (stats={:?})", model.stats());
        }
    }
}

// ===========================================================================
// 1. BitVector Arithmetic Identities (`QF_BV`, 1..=64 bits)
// ===========================================================================

#[test]
fn bv64_addition_commutativity_and_associativity_unsat_lrat() {
    // 64-bit commutativity: a + b == b + a
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let lhs = ctx.bv_add(&a, &b);
        let rhs = ctx.bv_add(&b, &a);
        let neq = ctx.bv_ne(&lhs, &rhs);
        ctx.assert(neq);
        assert_unsat_and_verify_both(&mut ctx, "bv64_add_commutativity");
    }

    // 64-bit associativity: (a + b) + c == a + (b + c)
    // Exercises deep 2WL CDCL search, Luby restarts, clause DB reduction (LRAT Delete), and verification.
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let c = ctx.bv_var("c", 64);
        let ab = ctx.bv_add(&a, &b);
        let lhs = ctx.bv_add(&ab, &c);
        let bc = ctx.bv_add(&b, &c);
        let rhs = ctx.bv_add(&a, &bc);
        let neq = ctx.bv_ne(&lhs, &rhs);
        ctx.assert(neq);
        let cert = assert_unsat_and_verify_both(&mut ctx, "bv64_add_associativity");
        assert!(
            cert.stats.deleted_clauses > 0,
            "64-bit associativity proof should exercise clause DB reduction + LRAT Delete"
        );
    }
}

#[test]
fn bv64_add_sub_inverse_and_wraparound_overflow_detection() {
    // Part A: (a + b) - b == a for all 64-bit a, b
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let sum = ctx.bv_add(&a, &b);
        let back = ctx.bv_sub(&sum, &b);
        let neq = ctx.bv_ne(&back, &a);
        ctx.assert(neq);
        assert_unsat_and_verify_both(&mut ctx, "bv64_add_sub_inverse");
    }

    // Part B: 64-bit carry_out == 1 iff (a + b) <_u a
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let (sum, carry_out) = ctx.bv_add_with_carry(&a, &b);
        let wrapped = ctx.bv_ult(&sum, &a);
        let mismatch = ctx.bool_xor(carry_out, wrapped);
        ctx.assert(mismatch);
        assert_unsat_and_verify_both(&mut ctx, "bv64_carry_iff_wraparound");
    }

    // Part C: Concrete wraparound detection finds valid SAT witness
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let floor_a = ctx.bv_const(0xFFFF_FFFF_FFFF_0000, 64);
        let min_b = ctx.bv_const(0x0001_0000, 64);
        let c1 = ctx.bv_uge(&a, &floor_a);
        let c2 = ctx.bv_uge(&b, &min_b);
        let (sum, carry) = ctx.bv_add_with_carry(&a, &b);
        let target = ctx.bv_const(0x0001_0000, 64);
        let c3 = ctx.bv_ult(&sum, &target);
        ctx.assert(c1);
        ctx.assert(c2);
        ctx.assert(carry);
        ctx.assert(c3);

        match ctx.solve() {
            SolveResult::Sat(m) => {
                let va = m.get_var("a").unwrap();
                let vb = m.get_var("b").unwrap();
                let (vsum, vcarry) = va.overflowing_add(vb);
                assert!(va >= 0xFFFF_FFFF_FFFF_0000);
                assert!(vb >= 0x0001_0000);
                assert!(vcarry, "expected true 64-bit unsigned overflow");
                assert!(vsum < 0x0001_0000);
                assert_eq!(m.eval_bv(&sum), vsum);
            }
            SolveResult::Unsat(_) => panic!("expected SAT wraparound witness"),
        }
    }

    // Part D: Impossible tight wraparound window (min_b = 0x20000 forces wrapped sum >= 0x10000)
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let floor_a = ctx.bv_const(0xFFFF_FFFF_FFFF_0000, 64);
        let min_b = ctx.bv_const(0x0002_0000, 64);
        let c1 = ctx.bv_uge(&a, &floor_a);
        let c2 = ctx.bv_uge(&b, &min_b);
        let (sum, carry) = ctx.bv_add_with_carry(&a, &b);
        let target = ctx.bv_const(0x0001_0000, 64);
        let c3 = ctx.bv_ult(&sum, &target);
        ctx.assert(c1);
        ctx.assert(c2);
        ctx.assert(carry);
        ctx.assert(c3);
        assert_unsat_and_verify_both(&mut ctx, "bv64_impossible_tight_wraparound");
    }
}

#[test]
fn bv64_mul_const_and_general_bv_mul() {
    // 64-bit constant multiply: x * 4 == x << 2
    {
        let mut ctx = SmtContext::new();
        let x = ctx.bv_var("x", 64);
        let m4 = ctx.bv_mul_const(&x, 4);
        let sh2 = ctx.bv_shl_const(&x, 2);
        let neq = ctx.bv_ne(&m4, &sh2);
        ctx.assert(neq);
        assert_unsat_and_verify_both(&mut ctx, "bv64_mul4_eq_shl2");
    }

    // 64-bit non-power-of-two multiply: x * 12 == (x << 3) + (x << 2)
    {
        let mut ctx = SmtContext::new();
        let x = ctx.bv_var("x", 64);
        let m12 = ctx.bv_mul_const(&x, 12);
        let s3 = ctx.bv_shl_const(&x, 3);
        let s2 = ctx.bv_shl_const(&x, 2);
        let sum = ctx.bv_add(&s3, &s2);
        let neq = ctx.bv_ne(&m12, &sum);
        ctx.assert(neq);
        assert_unsat_and_verify_both(&mut ctx, "bv64_mul12_eq_shl3_plus_shl2");
    }

    // General variable-by-variable 32-bit bv_mul commutativity (canonical Wallace AIG)
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 32);
        let b = ctx.bv_var("b", 32);
        let ab = ctx.bv_mul(&a, &b);
        let ba = ctx.bv_mul(&b, &a);
        let neq = ctx.bv_ne(&ab, &ba);
        ctx.assert(neq);
        assert_unsat_and_verify_both(&mut ctx, "bv32_general_mul_commutativity");
    }

    // Non-trivial CDCL multiplier identity: 5-bit distributivity a * (b + c) == a * b + a * c
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 5);
        let b = ctx.bv_var("b", 5);
        let c = ctx.bv_var("c", 5);
        let bc = ctx.bv_add(&b, &c);
        let lhs = ctx.bv_mul(&a, &bc);
        let ab = ctx.bv_mul(&a, &b);
        let ac = ctx.bv_mul(&a, &c);
        let rhs = ctx.bv_add(&ab, &ac);
        let neq = ctx.bv_ne(&lhs, &rhs);
        ctx.assert(neq);
        assert_unsat_and_verify_both(&mut ctx, "bv5_general_mul_distributivity");
    }
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 16);
        let b = ctx.bv_var("b", 16);
        let one = ctx.bv_const(1, 16);
        let upper = ctx.bv_const(0xFF, 16);
        let prod = ctx.bv_mul(&a, &b);
        let target = ctx.bv_const(221, 16); // 13 * 17 = 221
        let c1 = ctx.bv_ugt(&a, &one);
        let c2 = ctx.bv_ugt(&b, &one);
        let c3 = ctx.bv_ule(&a, &upper);
        let c4 = ctx.bv_ule(&b, &upper);
        let c5 = ctx.bv_eq(&prod, &target);
        ctx.assert(c1);
        ctx.assert(c2);
        ctx.assert(c3);
        ctx.assert(c4);
        ctx.assert(c5);
        match ctx.solve() {
            SolveResult::Sat(m) => {
                let va = m.get_var("a").unwrap();
                let vb = m.get_var("b").unwrap();
                assert_eq!(va.wrapping_mul(vb) & 0xFFFF, 221);
                assert!((va == 13 && vb == 17) || (va == 17 && vb == 13));
            }
            SolveResult::Unsat(_) => panic!("expected factors of 221"),
        }
    }
}

#[test]
fn bv64_signed_vs_unsigned_and_bitwise_structural_identities() {
    // Signed vs unsigned comparison equivalence via MSB flip:
    // (a <_s b) <-> ((a ^ SIGN_BIT) <_u (b ^ SIGN_BIT))
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let sign_bit = ctx.bv_const(1u64 << 63, 64);
        let slt = ctx.bv_slt(&a, &b);
        let ax = ctx.bv_xor(&a, &sign_bit);
        let bx = ctx.bv_xor(&b, &sign_bit);
        let ult_flipped = ctx.bv_ult(&ax, &bx);
        let diff = ctx.bool_xor(slt, ult_flipped);
        ctx.assert(diff);
        assert_unsat_and_verify_both(&mut ctx, "bv64_signed_vs_unsigned_msb_flip");
    }

    // Concrete signed vs unsigned distinction: x < 0 (signed) implies x > 0x7FFF_FFFF_FFFF_FFFF (unsigned)
    {
        let mut ctx = SmtContext::new();
        let x = ctx.bv_var("x", 64);
        let zero = ctx.bv_const(0, 64);
        let max_pos = ctx.bv_const(i64::MAX as u64, 64);
        let is_neg = ctx.bv_slt(&x, &zero);
        let not_big = ctx.bv_ule(&x, &max_pos);
        ctx.assert(is_neg);
        ctx.assert(not_big);
        assert_unsat_and_verify_both(&mut ctx, "bv64_neg_signed_implies_gt_i64max_unsigned");
    }

    // De Morgan + extract/concat/zext/lshr/ite identity
    {
        let mut ctx = SmtContext::new();
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let cond = ctx.bool_var();

        // De Morgan: ~(a & b) == (~a) | (~b)
        let ab = ctx.bv_and(&a, &b);
        let lhs = ctx.bv_not(&ab);
        let na = ctx.bv_not(&a);
        let nb = ctx.bv_not(&b);
        let rhs = ctx.bv_or(&na, &nb);
        let dm_fail = ctx.bv_ne(&lhs, &rhs);

        // Extract/concat round-trip + lshr/zext match on upper 32 bits
        let hi = ctx.bv_extract(&a, 63, 32);
        let lo = ctx.bv_extract(&a, 31, 0);
        let rejoined = ctx.bv_concat(&hi, &lo);
        let roundtrip_fail = ctx.bv_ne(&rejoined, &a);

        let hi_zext = ctx.bv_zext(&hi, 32);
        let shifted = ctx.bv_lshr_const(&a, 32);
        let shift_fail = ctx.bv_ne(&hi_zext, &shifted);

        // ITE congruence: ite(cond, a, a) == a
        let ite_same = ctx.bv_ite(cond, &a, &a);
        let ite_fail = ctx.bv_ne(&ite_same, &a);

        let any_fail_1 = ctx.bool_or(dm_fail, roundtrip_fail);
        let any_fail_2 = ctx.bool_or(shift_fail, ite_fail);
        let any_fail = ctx.bool_or(any_fail_1, any_fail_2);
        ctx.assert(any_fail);
        assert_unsat_and_verify_both(&mut ctx, "bv64_bitwise_extract_concat_zext_ite");
    }
}

// ===========================================================================
// 2. Real Hardware Capability Refutation (64-bit RAM + FB MMIO + IOMMU DMA)
// ===========================================================================

const STAGE0_BASE: u64 = 0x8000_0000;
const STAGE0_END: u64 = 0x8010_0000;
const ARENA_BASE: u64 = 0x8010_0000;
const ARENA_END: u64 = 0x8050_0000; // 4 MiB workload arena
const DMA_BASE: u64 = 0x8100_0000;
const DMA_END: u64 = 0x8104_0000; // 256 KiB = 128 * 2048B DMA ring
const FB_BASE: u64 = 0x9000_0000;
const FB_END: u64 = 0x9040_0000; // 1024 * 1024 * 4B framebuffer MMIO

#[test]
fn hardware_capability_bounds_safe_proofs_unsat_and_lrat_verified() {
    // Property 1: 64-bit Physical RAM Arena bounds & Stage-0 monitor non-overlap
    {
        let mut ctx = SmtContext::new();
        let offset = ctx.bv_var("offset", 64);
        let len = ctx.bv_var("len", 64);

        let max_off = ctx.bv_const(0x003F_F000, 64);
        let max_len = ctx.bv_const(0x0000_1000, 64);
        let g1 = ctx.bv_ule(&offset, &max_off);
        let g2 = ctx.bv_ule(&len, &max_len);
        ctx.assert(g1);
        ctx.assert(g2);

        let base = ctx.bv_const(ARENA_BASE, 64);
        let end_lim = ctx.bv_const(ARENA_END, 64);
        let s0_base = ctx.bv_const(STAGE0_BASE, 64);
        let s0_end = ctx.bv_const(STAGE0_END, 64);

        let (addr, c1) = ctx.bv_add_with_carry(&base, &offset);
        let (end_addr, c2) = ctx.bv_add_with_carry(&addr, &len);

        let under = ctx.bv_ult(&addr, &base);
        let over = ctx.bv_ugt(&end_addr, &end_lim);
        // Overlap with Stage-0 monitor: addr < STAGE0_END && end_addr > STAGE0_BASE
        let ov_a = ctx.bv_ult(&addr, &s0_end);
        let ov_b = ctx.bv_ugt(&end_addr, &s0_base);
        let overlaps_stage0 = ctx.bool_and(ov_a, ov_b);

        let bad_1 = ctx.bool_or(c1, c2);
        let bad_2 = ctx.bool_or(under, over);
        let bad_3 = ctx.bool_or(bad_1, bad_2);
        let violation = ctx.bool_or(bad_3, overlaps_stage0);
        ctx.assert(violation);

        assert_unsat_and_verify_both(&mut ctx, "hw_cap_ram_arena_64bit_safe");
    }

    // Property 2: 64-bit Framebuffer MMIO pixel write bounds (1024x1024 x 4 bytes)
    {
        let mut ctx = SmtContext::new();
        let x = ctx.bv_var("coord_x", 32);
        let y = ctx.bv_var("coord_y", 32);
        let dim = ctx.bv_const(1024, 32);
        let gx = ctx.bv_ult(&x, &dim);
        let gy = ctx.bv_ult(&y, &dim);
        ctx.assert(gx);
        ctx.assert(gy);

        let x64 = ctx.bv_zext(&x, 32);
        let y64 = ctx.bv_zext(&y, 32);
        let row_off = ctx.bv_mul_const(&y64, 1024);
        let pix_idx = ctx.bv_add(&row_off, &x64);
        let byte_off = ctx.bv_mul_const(&pix_idx, 4);

        let fb_base = ctx.bv_const(FB_BASE, 64);
        let fb_end = ctx.bv_const(FB_END, 64);
        let four = ctx.bv_const(4, 64);
        let (addr, c1) = ctx.bv_add_with_carry(&fb_base, &byte_off);
        let (end_addr, c2) = ctx.bv_add_with_carry(&addr, &four);

        let under = ctx.bv_ult(&addr, &fb_base);
        let over = ctx.bv_ugt(&end_addr, &fb_end);
        let bad_1 = ctx.bool_or(c1, c2);
        let bad_2 = ctx.bool_or(under, over);
        let violation = ctx.bool_or(bad_1, bad_2);
        ctx.assert(violation);

        assert_unsat_and_verify_both(&mut ctx, "hw_cap_fb_mmio_64bit_safe");
    }

    // Property 3: 64-bit IOMMU DMA Ring descriptor bounds (128 slots x 2048 B, max Ethernet 1518 B)
    {
        let mut ctx = SmtContext::new();
        let desc_idx = ctx.bv_var("desc_idx", 16);
        let pkt_len = ctx.bv_var("pkt_len", 16);

        let max_slots = ctx.bv_const(128, 16);
        let max_eth = ctx.bv_const(1518, 16);
        let g1 = ctx.bv_ult(&desc_idx, &max_slots);
        let g2 = ctx.bv_ule(&pkt_len, &max_eth);
        ctx.assert(g1);
        ctx.assert(g2);

        let idx64 = ctx.bv_zext(&desc_idx, 48);
        let len64 = ctx.bv_zext(&pkt_len, 48);
        let slot_off = ctx.bv_mul_const(&idx64, 2048);

        let dma_base = ctx.bv_const(DMA_BASE, 64);
        let dma_end = ctx.bv_const(DMA_END, 64);
        let (addr, c1) = ctx.bv_add_with_carry(&dma_base, &slot_off);
        let (end_addr, c2) = ctx.bv_add_with_carry(&addr, &len64);

        let under = ctx.bv_ult(&addr, &dma_base);
        let over = ctx.bv_ugt(&end_addr, &dma_end);
        let bad_1 = ctx.bool_or(c1, c2);
        let bad_2 = ctx.bool_or(under, over);
        let violation = ctx.bool_or(bad_1, bad_2);
        ctx.assert(violation);

        assert_unsat_and_verify_both(&mut ctx, "hw_cap_iommu_dma_ring_64bit_safe");
    }
}

#[test]
fn hardware_capability_mutants_yield_exact_breaking_sat_models() {
    // Mutant A: Off-by-one FB MMIO guard (coord_y <= 1024 instead of < 1024)
    {
        let mut ctx = SmtContext::new();
        let x = ctx.bv_var("coord_x", 32);
        let y = ctx.bv_var("coord_y", 32);
        let dim = ctx.bv_const(1024, 32);
        let gx = ctx.bv_ult(&x, &dim);
        let gy_buggy = ctx.bv_ule(&y, &dim); // MUTANT: <= instead of <
        ctx.assert(gx);
        ctx.assert(gy_buggy);

        let x64 = ctx.bv_zext(&x, 32);
        let y64 = ctx.bv_zext(&y, 32);
        let row_off = ctx.bv_mul_const(&y64, 1024);
        let pix_idx = ctx.bv_add(&row_off, &x64);
        let byte_off = ctx.bv_mul_const(&pix_idx, 4);

        let fb_base = ctx.bv_const(FB_BASE, 64);
        let fb_end = ctx.bv_const(FB_END, 64);
        let four = ctx.bv_const(4, 64);
        let addr = ctx.bv_add(&fb_base, &byte_off);
        let end_addr = ctx.bv_add(&addr, &four);
        let violation = ctx.bv_ugt(&end_addr, &fb_end);
        ctx.assert(violation);

        match ctx.solve() {
            SolveResult::Sat(m) => {
                let cx = m.get_var("coord_x").unwrap();
                let cy = m.get_var("coord_y").unwrap();
                let concrete_end = FB_BASE + ((cy * 1024 + cx) * 4) + 4;
                assert!(cx < 1024 && cy == 1024);
                assert!(concrete_end > FB_END, "concrete witness must break FB_END");
            }
            SolveResult::Unsat(_) => panic!("buggy FB MMIO mutant must be SAT"),
        }
    }

    // Mutant B: Rogue DMA packet length (pkt_len <= 4096 in 2048B slot)
    {
        let mut ctx = SmtContext::new();
        let desc_idx = ctx.bv_var("desc_idx", 16);
        let pkt_len = ctx.bv_var("pkt_len", 16);

        let max_slots = ctx.bv_const(128, 16);
        let buggy_len = ctx.bv_const(4096, 16); // MUTANT: jumbo packet overflows last slot!
        let g1 = ctx.bv_ult(&desc_idx, &max_slots);
        let g2 = ctx.bv_ule(&pkt_len, &buggy_len);
        ctx.assert(g1);
        ctx.assert(g2);

        let idx64 = ctx.bv_zext(&desc_idx, 48);
        let len64 = ctx.bv_zext(&pkt_len, 48);
        let slot_off = ctx.bv_mul_const(&idx64, 2048);

        let dma_base = ctx.bv_const(DMA_BASE, 64);
        let dma_end = ctx.bv_const(DMA_END, 64);
        let addr = ctx.bv_add(&dma_base, &slot_off);
        let end_addr = ctx.bv_add(&addr, &len64);
        let violation = ctx.bv_ugt(&end_addr, &dma_end);
        ctx.assert(violation);

        match ctx.solve() {
            SolveResult::Sat(m) => {
                let di = m.get_var("desc_idx").unwrap();
                let pl = m.get_var("pkt_len").unwrap();
                let concrete_end = DMA_BASE + di * 2048 + pl;
                assert!(di < 128 && pl <= 4096);
                assert!(
                    concrete_end > DMA_END,
                    "DMA witness (desc_idx={di}, pkt_len={pl}) must overflow DMA_END"
                );
            }
            SolveResult::Unsat(_) => panic!("buggy DMA mutant must be SAT"),
        }
    }
}

// ===========================================================================
// 3. Disjoint Capability Array Theory (`QF_ABV`)
// ===========================================================================

#[test]
fn array_row_same_address_unsat_and_unconstrained_sat() {
    // Part A: a == b -> select(store(m, a, v), b) == v (negation is UNSAT + LRAT verified!)
    {
        let mut ctx = SmtContext::new();
        let m = ctx.fresh_array("ram", 64, 64);
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let v = ctx.bv_var("v", 64);

        let m1 = ctx.store(m, &a, &v);
        let read_b = ctx.select(m1, &b);

        let eq_ab = ctx.bv_eq(&a, &b);
        let neq_val = ctx.bv_ne(&read_b, &v);
        ctx.assert(eq_ab);
        ctx.assert(neq_val);

        let cert = assert_unsat_and_verify_both(&mut ctx, "qf_abv_row_same_addr");
        assert!(cert.stats.array_lemmas >= 1, "expected CEGAR ROW lemma");
    }

    // Part B: Unconstrained a, b with select(store(m, a, v), b) != v MUST find SAT with a != b!
    {
        let mut ctx = SmtContext::new();
        let m = ctx.fresh_array("ram", 64, 64);
        let a = ctx.bv_var("a", 64);
        let b = ctx.bv_var("b", 64);
        let v = ctx.bv_var("v", 64);

        let m1 = ctx.store(m, &a, &v);
        let read_b = ctx.select(m1, &b);
        let neq_val = ctx.bv_ne(&read_b, &v);
        ctx.assert(neq_val);

        match ctx.solve() {
            SolveResult::Sat(model) => {
                let va = model.get_var("a").unwrap();
                let vb = model.get_var("b").unwrap();
                let vv = model.get_var("v").unwrap();
                let vr = model.eval_bv(&read_b);
                assert_ne!(va, vb, "array model MUST satisfy a != b when select != v");
                assert_ne!(vr, vv);
            }
            SolveResult::Unsat(_) => panic!("unconstrained select(store(m, a, v), b) != v must be SAT"),
        }
    }
}

#[test]
fn array_multi_store_disjoint_memory_region_safety_and_shadowing() {
    // Multi-store disjoint region isolation:
    // Writes into WORKLOAD_ARENA and DMA_RING cannot alter any word inside STAGE0_MONITOR.
    {
        let mut ctx = SmtContext::new();
        let mem0 = ctx.fresh_array("phys_mem", 64, 64);

        let addr_sec = ctx.bv_var("addr_stage0", 64);
        let addr_arena = ctx.bv_var("addr_arena", 64);
        let addr_dma = ctx.bv_var("addr_dma", 64);
        let val_arena = ctx.bv_var("val_arena", 64);
        let val_dma = ctx.bv_var("val_dma", 64);

        // Capability address guards
        let s0_lo = ctx.bv_const(STAGE0_BASE, 64);
        let s0_hi = ctx.bv_const(STAGE0_END, 64);
        let ar_lo = ctx.bv_const(ARENA_BASE, 64);
        let ar_hi = ctx.bv_const(ARENA_END, 64);
        let dm_lo = ctx.bv_const(DMA_BASE, 64);
        let dm_hi = ctx.bv_const(DMA_END, 64);

        let g1 = ctx.bv_uge(&addr_sec, &s0_lo);
        let g2 = ctx.bv_ult(&addr_sec, &s0_hi);
        let g3 = ctx.bv_uge(&addr_arena, &ar_lo);
        let g4 = ctx.bv_ult(&addr_arena, &ar_hi);
        let g5 = ctx.bv_uge(&addr_dma, &dm_lo);
        let g6 = ctx.bv_ult(&addr_dma, &dm_hi);
        for g in [g1, g2, g3, g4, g5, g6] {
            ctx.assert(g);
        }

        let before = ctx.select(mem0, &addr_sec);
        let mem1 = ctx.store(mem0, &addr_arena, &val_arena);
        let mem2 = ctx.store(mem1, &addr_dma, &val_dma);
        let after = ctx.select(mem2, &addr_sec);

        let corrupted = ctx.bv_ne(&before, &after);
        ctx.assert(corrupted);

        let cert = assert_unsat_and_verify_both(&mut ctx, "qf_abv_multi_store_disjoint_stage0_safe");
        assert!(cert.stats.array_lemmas >= 1);
    }

    // Two-store shadowing: store(store(m, a, v1), b, v2) read at c:
    // if c == a && a != b, then select == v1
    {
        let mut ctx = SmtContext::new();
        let m0 = ctx.fresh_array("regs", 32, 32);
        let a = ctx.bv_var("a", 32);
        let b = ctx.bv_var("b", 32);
        let c = ctx.bv_var("c", 32);
        let v1 = ctx.bv_var("v1", 32);
        let v2 = ctx.bv_var("v2", 32);

        let m1 = ctx.store(m0, &a, &v1);
        let m2 = ctx.store(m1, &b, &v2);
        let out = ctx.select(m2, &c);

        let c_eq_a = ctx.bv_eq(&c, &a);
        let a_ne_b = ctx.bv_ne(&a, &b);
        let out_ne_v1 = ctx.bv_ne(&out, &v1);
        ctx.assert(c_eq_a);
        ctx.assert(a_ne_b);
        ctx.assert(out_ne_v1);

        assert_unsat_and_verify_both(&mut ctx, "qf_abv_two_store_shadowing_first");
    }

    // Disjoint capability arrays (ram vs mmio) do NOT interfere even at identical addresses!
    {
        let mut ctx = SmtContext::new();
        let ram = ctx.fresh_array("ram_cap", 32, 32);
        let mmio = ctx.fresh_array("mmio_cap", 32, 32);
        let addr = ctx.bv_var("addr", 32);
        let val = ctx.bv_var("val", 32);

        let ram1 = ctx.store(ram, &addr, &val);
        let r_ram = ctx.select(ram1, &addr);
        let r_mmio = ctx.select(mmio, &addr);
        let diff = ctx.bv_ne(&r_ram, &r_mmio);
        ctx.assert(diff);

        match ctx.solve() {
            SolveResult::Sat(m) => {
                assert_eq!(m.eval_bv(&r_ram), m.get_var("val").unwrap());
                assert_ne!(m.eval_bv(&r_ram), m.eval_bv(&r_mmio));
            }
            SolveResult::Unsat(_) => panic!("disjoint capability arrays must remain independent"),
        }
    }
}

// ===========================================================================
// 4. Performance & CDCL Stress Tests (2WL + Minimization + Restarts + LRAT)
// ===========================================================================

#[test]
fn performance_64bit_bv_and_array_pipeline_solves_in_milliseconds() {
    // Non-trivial 64-bit capability ring-buffer + 4-stage store/select + arithmetic stride invariant:
    // Proves that writing 4 consecutive 64-bit packet headers into a 16-slot ring buffer at
    // ring_base + ((head + k) & 15) * 64 preserves the header written at k = 1 after k = 2, 3 write,
    // and stays strictly within [ring_base, ring_base + 1024).
    let t0 = Instant::now();
    let mut ctx = SmtContext::new();

    let ring_mem = ctx.fresh_array("dma_ring_mem", 64, 64);
    let head = ctx.bv_var("head", 64);
    let hdr0 = ctx.bv_var("hdr0", 64);
    let hdr1 = ctx.bv_var("hdr1", 64);
    let hdr2 = ctx.bv_var("hdr2", 64);
    let hdr3 = ctx.bv_var("hdr3", 64);

    let ring_base = ctx.bv_const(0x8100_0000, 64);
    let ring_end = ctx.bv_const(0x8100_0400, 64);
    let mask15 = ctx.bv_const(15, 64);
    let eight = ctx.bv_const(8, 64);

    let mut slot_addrs = Vec::with_capacity(4);
    for k in 0..4u64 {
        let k_bv = ctx.bv_const(k, 64);
        let idx_raw = ctx.bv_add(&head, &k_bv);
        let idx_mod = ctx.bv_and(&idx_raw, &mask15);
        let byte_off = ctx.bv_mul_const(&idx_mod, 64);
        let addr = ctx.bv_add(&ring_base, &byte_off);
        slot_addrs.push(addr);
    }

    let m1 = ctx.store(ring_mem, &slot_addrs[0], &hdr0);
    let m2 = ctx.store(m1, &slot_addrs[1], &hdr1);
    let m3 = ctx.store(m2, &slot_addrs[2], &hdr2);
    let m4 = ctx.store(m3, &slot_addrs[3], &hdr3);

    let read_slot1 = ctx.select(m4, &slot_addrs[1]);
    let end_slot3 = ctx.bv_add(&slot_addrs[3], &eight);

    // Violate EITHER value preservation of slot 1 OR ring bounds of slot 3
    let val_corrupt = ctx.bv_ne(&read_slot1, &hdr1);
    let out_of_bounds = ctx.bv_ugt(&end_slot3, &ring_end);
    let violation = ctx.bool_or(val_corrupt, out_of_bounds);
    ctx.assert(violation);

    let cert = assert_unsat_and_verify_both(&mut ctx, "perf_64bit_ring_4store_bv_array");
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        elapsed_ms < 2000.0,
        "expected fast solve on 64-bit BV+array ring problem, took {elapsed_ms:.2} ms"
    );
    assert!(cert.stats.lrat_steps > 0);
}

#[test]
fn cdcl_pigeonhole_7_6_exercises_2wl_restarts_db_reduction_and_lrat_delete() {
    // PHP(7, 6): 7 pigeons into 6 holes (42 vars, 133 clauses).
    // Heavily exercises 2WL BCP, 1-UIP conflict learning, recursive clause minimization,
    // Luby restarts, learned-clause DB reduction (LRAT Delete steps), and exact hint ordering!
    let t0 = Instant::now();
    let pigeons = 7usize;
    let holes = 6usize;
    let var = |p: usize, h: usize| -> i32 { (p * holes + h + 1) as i32 };

    let mut solver = CdclSolver::new();
    solver.ensure_vars(pigeons * holes);

    // Every pigeon in at least one hole
    for p in 0..pigeons {
        let clause: Vec<i32> = (0..holes).map(|h| var(p, h)).collect();
        solver.add_clause_dimacs(&clause);
    }
    // At most one pigeon per hole
    for h in 0..holes {
        for p1 in 0..pigeons {
            for p2 in (p1 + 1)..pigeons {
                solver.add_clause_dimacs(&[-var(p1, h), -var(p2, h)]);
            }
        }
    }

    assert_eq!(solver.solve(), SatStatus::Unsat);
    let proof = solver.export_lrat_proof();
    let stats = solver.stats();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Independently verify via stage0-lrat-check (both slice AND binary wire!)
    let orig_refs: Vec<&[i32]> = proof.orig_clauses.iter().map(Vec::as_slice).collect();
    let steps: Vec<StepKind<'_>> = proof.steps.iter().map(|s| s.as_step_kind()).collect();
    let max_id = proof
        .steps
        .iter()
        .filter_map(|s| match s {
            metal_smt::OwnedLratStep::Add { id, .. } => Some(*id as usize),
            metal_smt::OwnedLratStep::Delete { .. } => None,
        })
        .max()
        .unwrap_or(proof.orig_clauses.len());

    let mut lit_marks = vec![0u16; 2 * (proof.num_vars as usize + 1)];
    let mut clause_dir = vec![0u32; max_id + 1];
    let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
    verify_lrat_with_scratch(proof.num_vars, &orig_refs, &steps, &mut scratch)
        .expect("PHP(7,6) LRAT proof must verify cleanly");

    // Also encode to binary wire and verify!
    let mut wire = Vec::new();
    let mut tmp = vec![0u8; 65536];
    for step in &steps {
        let n = stage0_lrat_check::encode_lrat_step(step, &mut tmp)
            .expect("binary encode must succeed");
        wire.extend_from_slice(&tmp[..n]);
    }
    verify_lrat_binary_with_scratch(proof.num_vars, &orig_refs, &wire, &mut scratch)
        .expect("PHP(7,6) binary LRAT proof must verify cleanly");

    let delete_steps = steps
        .iter()
        .filter(|s| matches!(s, StepKind::Delete { .. }))
        .count();

    eprintln!(
        "[PHP(7,6) OK] {:.2} ms | conflicts={} learned={} deleted={} del_steps={} restarts={} steps={} wire={}B",
        elapsed_ms,
        stats.conflicts,
        stats.learned_clauses,
        stats.deleted_clauses,
        delete_steps,
        stats.restarts,
        steps.len(),
        wire.len()
    );
    assert!(stats.conflicts > 500, "PHP(7,6) should exercise deep CDCL search");
    assert!(stats.restarts >= 1, "PHP(7,6) should trigger Luby restarts");
}

#[test]
fn array_multi_round_cegar_chained_ackermann_and_incremental_solve() {
    // Re-entrant solve + chained Ackermann transitivity across 3 reads of a shared base array:
    // i1 == i2 && i2 == i3 -> select(m, i1) == select(m, i3)
    let mut ctx = SmtContext::new();
    let m = ctx.fresh_array("shared_ram", 32, 32);
    let i1 = ctx.bv_var("i1", 32);
    let i2 = ctx.bv_var("i2", 32);
    let i3 = ctx.bv_var("i3", 32);

    let r1 = ctx.select(m, &i1);
    let r2 = ctx.select(m, &i2);
    let r3 = ctx.select(m, &i3);

    let eq12 = ctx.bv_eq(&i1, &i2);
    let neq13 = ctx.bv_ne(&r1, &r3);
    ctx.assert(eq12);
    ctx.assert(neq13);

    // First solve: i3 is unconstrained, so SAT with i3 != i1 and r1 == r2 != r3!
    match ctx.solve() {
        SolveResult::Sat(model) => {
            assert_eq!(model.get_var("i1"), model.get_var("i2"));
            assert_ne!(model.get_var("i1"), model.get_var("i3"));
            assert_eq!(model.eval_bv(&r1), model.eval_bv(&r2));
            assert_ne!(model.eval_bv(&r1), model.eval_bv(&r3));
        }
        SolveResult::Unsat(_) => panic!("expected SAT before constraining i2 == i3"),
    }

    // Add i2 == i3 and re-solve on the SAME SmtContext: now UNSAT + LRAT verified!
    let eq23 = ctx.bv_eq(&i2, &i3);
    ctx.assert(eq23);
    assert_unsat_and_verify_both(&mut ctx, "qf_abv_incremental_ackermann_chain");
}

#[test]
fn end_to_end_tampered_smt_lrat_certificate_is_rejected_by_stage0() {
    let mut ctx = SmtContext::new();
    let a = ctx.bv_var("a", 64);
    let b = ctx.bv_var("b", 64);
    let (sum, carry) = ctx.bv_add_with_carry(&a, &b);
    let wrapped = ctx.bv_ult(&sum, &a);
    let mismatch = ctx.bool_xor(carry, wrapped);
    ctx.assert(mismatch);

    let cert = assert_unsat_and_verify_both(&mut ctx, "tamper_baseline_bv64_carry");
    assert!(cert.steps.len() > 2);

    // Tamper 1: drop the final empty clause □ step
    let mut missing_empty = cert.clone();
    missing_empty.steps.pop();
    assert_eq!(
        missing_empty.verify(),
        Err(stage0_lrat_check::LratError::MissingEmptyClause)
    );

    // Tamper 2: drop a hint from the first Add step
    let mut missing_hint = cert.clone();
    if let Some(metal_smt::OwnedLratStep::Add { hints, .. }) = missing_hint.steps.first_mut() {
        hints.pop();
    }
    assert!(
        missing_hint.verify().is_err(),
        "dropping a hint from a real SMT LRAT certificate must fail verification"
    );

    // Tamper 3: flip a literal in a non-empty derived clause
    let mut flipped_lit = cert.clone();
    for step in &mut flipped_lit.steps {
        if let metal_smt::OwnedLratStep::Add { lits, .. } = step
            && !lits.is_empty()
        {
            lits[0] = -lits[0];
            break;
        }
    }
    assert!(
        flipped_lit.verify().is_err(),
        "flipping a literal in a real SMT LRAT certificate must fail verification"
    );
}
