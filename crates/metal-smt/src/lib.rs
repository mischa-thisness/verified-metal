//! `metal-smt` — Clean-room programmable `QF_ABV` SMT solver with:
//! - Structurally hash-consed AIG bit-blaster (`aig`)
//! - General-purpose `1..=64`-bit BitVector theory (`bv`)
//! - True 2-Watched Literals (`2WL`) CDCL SAT core with 1-UIP learning, minimization,
//!   VSIDS heap, phase saving, Luby restarts, and exact LRAT hint recording (`cdcl`)
//! - Lazy CEGAR Disjoint Capability Array theory (`array`)
//! - Independent `stage0-lrat-check` verification on **every** `UNSAT` certificate!

pub mod aig;
pub mod array;
pub mod bv;
pub mod cdcl;

use std::collections::HashMap;

use stage0_lrat_check::{
    DEFAULT_MAX_CLAUSES, DEFAULT_MAX_VARS, LratError, LratScratch, StepKind, encode_lrat_step,
    verify_lrat, verify_lrat_binary, verify_lrat_binary_with_scratch, verify_lrat_with_scratch,
};

pub use crate::aig::{Aig, AigLit, TseitinEncoder};
pub use crate::array::{ArrayExpr, ArrayId, ArrayTheory};
pub use crate::bv::BvExpr;
pub use crate::cdcl::{CdclSolver, CdclStats, OwnedLratStep, SatStatus};

/// Combined SMT/CDCL solving metrics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SolveStats {
    pub num_vars: u32,
    pub num_orig_clauses: u32,
    pub aig_nodes: usize,
    pub aig_and_gates: usize,
    pub decisions: u64,
    pub propagations: u64,
    pub conflicts: u64,
    pub learned_clauses: u64,
    pub deleted_clauses: u64,
    pub restarts: u64,
    pub cegar_rounds: u32,
    pub array_lemmas: u32,
    pub lrat_steps: usize,
}

/// Concrete satisfying assignment for a `SAT` query.
#[derive(Debug, Clone)]
pub struct Model {
    aig_vals: Vec<bool>,
    named_vars: HashMap<String, u64>,
    stats: SolveStats,
}

impl Model {
    /// Evaluates any [`AigLit`] Boolean expression under this model.
    #[inline]
    pub fn eval_bool(&self, lit: AigLit) -> bool {
        Aig::eval_lit_from_table(lit, &self.aig_vals)
    }

    /// Evaluates any [`BvExpr`] bitvector expression under this model.
    #[inline]
    pub fn eval_bv(&self, expr: &BvExpr) -> u64 {
        expr.eval_from_table(&self.aig_vals)
    }

    /// Looks up the concrete value of a named variable declared via [`SmtContext::bv_var`].
    #[inline]
    pub fn get_var(&self, name: &str) -> Option<u64> {
        self.named_vars.get(name).copied()
    }

    /// Returns solver statistics for this query.
    #[inline]
    pub fn stats(&self) -> SolveStats {
        self.stats
    }
}

/// Machine-checkable LRAT refutation certificate emitted upon `UNSAT`.
#[derive(Debug, Clone)]
pub struct LratCertificate {
    pub num_vars: u32,
    pub orig_clauses: Vec<Vec<i32>>,
    pub steps: Vec<OwnedLratStep>,
    pub stats: SolveStats,
}

impl LratCertificate {
    /// Maximum clause ID appearing in this certificate.
    pub fn max_clause_id(&self) -> u32 {
        let mut max_id = self.orig_clauses.len() as u32;
        for step in &self.steps {
            if let OwnedLratStep::Add { id, .. } = step {
                max_id = max_id.max(*id);
            }
        }
        max_id
    }

    /// Independently verifies this LRAT proof using `stage0-lrat-check`.
    pub fn verify(&self) -> Result<(), LratError> {
        let orig_refs: Vec<&[i32]> = self.orig_clauses.iter().map(Vec::as_slice).collect();
        let step_kinds: Vec<StepKind<'_>> =
            self.steps.iter().map(OwnedLratStep::as_step_kind).collect();
        let max_id = self.max_clause_id() as usize;

        if (self.num_vars as usize) <= DEFAULT_MAX_VARS && max_id <= DEFAULT_MAX_CLAUSES {
            verify_lrat(self.num_vars, &orig_refs, &step_kinds)
        } else {
            let mut lit_marks = vec![0u16; 2 * (self.num_vars as usize + 1)];
            let mut clause_dir = vec![0u32; max_id + 1];
            let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
            verify_lrat_with_scratch(self.num_vars, &orig_refs, &step_kinds, &mut scratch)
        }
    }

    /// Encodes all proof steps into the compact binary LRAT wire format via `stage0-lrat-check`.
    pub fn to_binary(&self) -> Result<Vec<u8>, LratError> {
        let mut out = Vec::new();
        let mut step_buf = Vec::new();
        for step in &self.steps {
            let kind = step.as_step_kind();
            let bound = match kind {
                StepKind::Add { lits, hints, .. } => 16 + 10 * (lits.len() + hints.len()),
                StepKind::Delete { ids } => 16 + 10 * ids.len(),
            };
            if step_buf.len() < bound {
                step_buf.resize(bound, 0);
            }
            let written = encode_lrat_step(&kind, &mut step_buf)?;
            out.extend_from_slice(&step_buf[..written]);
        }
        Ok(out)
    }

    /// Encodes this certificate to binary LRAT and independently verifies the binary stream
    /// via `stage0-lrat-check`.
    pub fn verify_binary(&self) -> Result<Vec<u8>, LratError> {
        let wire = self.to_binary()?;
        let orig_refs: Vec<&[i32]> = self.orig_clauses.iter().map(Vec::as_slice).collect();
        let max_id = self.max_clause_id() as usize;

        if (self.num_vars as usize) <= DEFAULT_MAX_VARS && max_id <= DEFAULT_MAX_CLAUSES {
            verify_lrat_binary(self.num_vars, &orig_refs, &wire)?;
        } else {
            let mut lit_marks = vec![0u16; 2 * (self.num_vars as usize + 1)];
            let mut clause_dir = vec![0u32; max_id + 1];
            let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
            verify_lrat_binary_with_scratch(self.num_vars, &orig_refs, &wire, &mut scratch)?;
        }
        Ok(wire)
    }
}

/// Outcome of [`SmtContext::solve`].
#[derive(Debug, Clone)]
pub enum SolveResult {
    Sat(Model),
    Unsat(LratCertificate),
}

/// High-level ergonomic `QF_ABV` SMT context.
pub struct SmtContext {
    aig: Aig,
    named_vars: HashMap<String, BvExpr>,
    arrays: ArrayTheory,
    assertions: Vec<AigLit>,
}

impl Default for SmtContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SmtContext {
    /// Creates an empty `QF_ABV` SMT context.
    pub fn new() -> Self {
        Self {
            aig: Aig::new(),
            named_vars: HashMap::new(),
            arrays: ArrayTheory::new(),
            assertions: Vec::new(),
        }
    }

    /// Direct read-only access to the underlying hash-consed AIG.
    #[inline]
    pub fn aig(&self) -> &Aig {
        &self.aig
    }

    // -----------------------------------------------------------------------
    // Boolean Operations
    // -----------------------------------------------------------------------

    #[inline]
    pub const fn bool_const(&self, val: bool) -> AigLit {
        self.aig.constant(val)
    }

    #[inline]
    pub fn bool_var(&mut self) -> AigLit {
        self.aig.new_input()
    }

    #[inline]
    pub const fn bool_not(&self, a: AigLit) -> AigLit {
        a.not()
    }

    #[inline]
    pub fn bool_and(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.aig.and(a, b)
    }

    #[inline]
    pub fn bool_or(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.aig.or(a, b)
    }

    #[inline]
    pub fn bool_xor(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.aig.xor(a, b)
    }

    #[inline]
    pub fn bool_iff(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.aig.iff(a, b)
    }

    #[inline]
    pub fn bool_implies(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.aig.implies(a, b)
    }

    #[inline]
    pub fn bool_ite(&mut self, cond: AigLit, then_b: AigLit, else_b: AigLit) -> AigLit {
        self.aig.ite(cond, then_b, else_b)
    }

    // -----------------------------------------------------------------------
    // Fixed-Width BitVector (`QF_BV`) Operations
    // -----------------------------------------------------------------------

    /// Declares a named symbolic bitvector of `width` bits (`1..=64`).
    pub fn bv_var(&mut self, name: &str, width: usize) -> BvExpr {
        assert!(
            !self.named_vars.contains_key(name),
            "duplicate bitvector variable name: {name}"
        );
        let expr = bv::bv_var(&mut self.aig, width);
        self.named_vars.insert(name.to_string(), expr.clone());
        expr
    }

    #[inline]
    pub fn bv_const(&self, val: u64, width: usize) -> BvExpr {
        bv::bv_const(val, width)
    }

    #[inline]
    pub fn bv_add(&mut self, a: &BvExpr, b: &BvExpr) -> BvExpr {
        bv::bv_add(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_add_with_carry(&mut self, a: &BvExpr, b: &BvExpr) -> (BvExpr, AigLit) {
        bv::bv_add_with_carry(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_sub(&mut self, a: &BvExpr, b: &BvExpr) -> BvExpr {
        bv::bv_sub(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_sub_with_borrow(&mut self, a: &BvExpr, b: &BvExpr) -> (BvExpr, AigLit) {
        bv::bv_sub_with_borrow(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_mul_const(&mut self, a: &BvExpr, c: u64) -> BvExpr {
        bv::bv_mul_const(&mut self.aig, a, c)
    }

    #[inline]
    pub fn bv_mul(&mut self, a: &BvExpr, b: &BvExpr) -> BvExpr {
        bv::bv_mul(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_and(&mut self, a: &BvExpr, b: &BvExpr) -> BvExpr {
        bv::bv_and(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_or(&mut self, a: &BvExpr, b: &BvExpr) -> BvExpr {
        bv::bv_or(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_xor(&mut self, a: &BvExpr, b: &BvExpr) -> BvExpr {
        bv::bv_xor(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_not(&self, a: &BvExpr) -> BvExpr {
        bv::bv_not(a)
    }

    #[inline]
    pub fn bv_shl_const(&self, a: &BvExpr, shift: usize) -> BvExpr {
        bv::bv_shl_const(a, shift)
    }

    #[inline]
    pub fn bv_lshr_const(&self, a: &BvExpr, shift: usize) -> BvExpr {
        bv::bv_lshr_const(a, shift)
    }

    #[inline]
    pub fn bv_ashr_const(&self, a: &BvExpr, shift: usize) -> BvExpr {
        bv::bv_ashr_const(a, shift)
    }

    #[inline]
    pub fn bv_ult(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_ult(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_ule(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_ule(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_ugt(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_ugt(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_uge(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_uge(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_slt(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_slt(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_sle(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_sle(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_sgt(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_sgt(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_sge(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_sge(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_eq(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_eq(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_ne(&mut self, a: &BvExpr, b: &BvExpr) -> AigLit {
        bv::bv_ne(&mut self.aig, a, b)
    }

    #[inline]
    pub fn bv_ite(&mut self, cond: AigLit, then_bv: &BvExpr, else_bv: &BvExpr) -> BvExpr {
        bv::bv_ite(&mut self.aig, cond, then_bv, else_bv)
    }

    #[inline]
    pub fn bv_extract(&self, a: &BvExpr, hi: usize, lo: usize) -> BvExpr {
        bv::bv_extract(a, hi, lo)
    }

    #[inline]
    pub fn bv_zext(&self, a: &BvExpr, extra_bits: usize) -> BvExpr {
        bv::bv_zext(a, extra_bits)
    }

    #[inline]
    pub fn bv_sext(&self, a: &BvExpr, extra_bits: usize) -> BvExpr {
        bv::bv_sext(a, extra_bits)
    }

    #[inline]
    pub fn bv_concat(&self, hi: &BvExpr, lo: &BvExpr) -> BvExpr {
        bv::bv_concat(hi, lo)
    }

    // -----------------------------------------------------------------------
    // Disjoint Capability Array (`QF_ABV`) Operations
    // -----------------------------------------------------------------------

    #[inline]
    pub fn fresh_array(&mut self, name: &str, idx_width: usize, val_width: usize) -> ArrayId {
        self.arrays.fresh_array(name, idx_width, val_width)
    }

    #[inline]
    pub fn store(&mut self, arr: ArrayId, index: &BvExpr, value: &BvExpr) -> ArrayId {
        self.arrays.store(arr, index.clone(), value.clone())
    }

    #[inline]
    pub fn select(&mut self, arr: ArrayId, index: &BvExpr) -> BvExpr {
        self.arrays.select(&mut self.aig, arr, index.clone())
    }

    // -----------------------------------------------------------------------
    // Assertions & CEGAR Solver Execution
    // -----------------------------------------------------------------------

    /// Asserts that Boolean condition `cond` must hold.
    #[inline]
    pub fn assert(&mut self, cond: AigLit) {
        self.assertions.push(cond);
    }

    /// Solves the current `QF_ABV` constraint system via AIG Tseitin bit-blasting,
    /// `2WL` CDCL SAT, and lazy CEGAR array lemma instantiation.
    ///
    /// **Soundness Guarantee:** Every returned [`SolveResult::Unsat`] certificate is
    /// independently cross-checked by `stage0-lrat-check` before returning.
    pub fn solve(&mut self) -> SolveResult {
        let mut tseitin = TseitinEncoder::new();
        let mut cdcl = CdclSolver::new();
        let mut arrays = self.arrays.clone();

        // Encode all user assertions into CNF.
        for &cond in &self.assertions {
            tseitin.assert_lit(&self.aig, cond, &mut |clause| cdcl.add_clause_dimacs(clause));
            if cdcl.is_unsat() {
                break;
            }
        }

        let mut cegar_rounds: u32 = 0;
        let mut array_lemmas: u32 = 0;

        loop {
            cegar_rounds += 1;
            match cdcl.solve() {
                SatStatus::Unsat => {
                    let raw = cdcl.export_lrat_proof();
                    let cdcl_stats = cdcl.stats();
                    let stats = SolveStats {
                        num_vars: raw.num_vars,
                        num_orig_clauses: raw.orig_clauses.len() as u32,
                        aig_nodes: self.aig.node_count(),
                        aig_and_gates: self.aig.and_gate_count(),
                        decisions: cdcl_stats.decisions,
                        propagations: cdcl_stats.propagations,
                        conflicts: cdcl_stats.conflicts,
                        learned_clauses: cdcl_stats.learned_clauses,
                        deleted_clauses: cdcl_stats.deleted_clauses,
                        restarts: cdcl_stats.restarts,
                        cegar_rounds,
                        array_lemmas,
                        lrat_steps: raw.steps.len(),
                    };
                    let cert = LratCertificate {
                        num_vars: raw.num_vars,
                        orig_clauses: raw.orig_clauses,
                        steps: raw.steps,
                        stats,
                    };
                    // Mandatory independent TCB cross-check!
                    cert.verify()
                        .expect("metal-smt soundness invariant violated: LRAT proof rejected by stage0-lrat-check");
                    return SolveResult::Unsat(cert);
                }
                SatStatus::Sat => {
                    // Evaluate every AIG node against the current SAT assignment.
                    let aig_vals = self.aig.eval_all(|node_id| {
                        tseitin
                            .node_sat_var(node_id)
                            .map(|var| cdcl.var_value_dimacs(var))
                            .unwrap_or(false)
                    });

                    // Check McCarthy array consistency; emit blocking ROW / Ackermann lemmas if violated.
                    let new_lemmas = arrays.check_model_and_emit_lemmas(&mut self.aig, &aig_vals);

                    if new_lemmas.is_empty() {
                        let cdcl_stats = cdcl.stats();
                        let stats = SolveStats {
                            num_vars: cdcl.num_vars() as u32,
                            num_orig_clauses: cdcl.num_orig_clauses() as u32,
                            aig_nodes: self.aig.node_count(),
                            aig_and_gates: self.aig.and_gate_count(),
                            decisions: cdcl_stats.decisions,
                            propagations: cdcl_stats.propagations,
                            conflicts: cdcl_stats.conflicts,
                            learned_clauses: cdcl_stats.learned_clauses,
                            deleted_clauses: cdcl_stats.deleted_clauses,
                            restarts: cdcl_stats.restarts,
                            cegar_rounds,
                            array_lemmas,
                            lrat_steps: 0,
                        };
                        let mut named_vals = HashMap::with_capacity(self.named_vars.len());
                        for (name, expr) in &self.named_vars {
                            named_vals.insert(name.clone(), expr.eval_from_table(&aig_vals));
                        }
                        return SolveResult::Sat(Model {
                            aig_vals,
                            named_vars: named_vals,
                            stats,
                        });
                    }

                    array_lemmas += new_lemmas.len() as u32;
                    for lemma in new_lemmas {
                        tseitin.assert_lit(&self.aig, lemma, &mut |clause| {
                            cdcl.add_clause_dimacs(clause)
                        });
                        if cdcl.is_unsat() {
                            break;
                        }
                    }
                }
            }
        }
    }
}
