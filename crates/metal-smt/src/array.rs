//! Disjoint Capability Array Theory (`QF_ABV`) with lazy CEGAR Read-Over-Write (ROW)
//! and path-conditioned Ackermann lemma instantiation.
//!
//! Each [`ArrayExpr::Fresh`] represents a statically disjoint memory/capability region
//! (for example physical RAM arena, MMIO window, or DMA ring). Ackermann congruence
//! lemmas are only ever instantiated between selects reaching the same base region.

use std::collections::{HashMap, HashSet};

use crate::aig::{Aig, AigLit};
use crate::bv::{self, BvExpr};

/// Opaque handle to a symbolic array term inside [`ArrayTheory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArrayId(pub usize);

/// Array expression AST node (`QF_ABV`).
#[derive(Debug, Clone)]
pub enum ArrayExpr {
    /// Fresh symbolic array mapping `idx_width`-bit indices to `val_width`-bit values.
    Fresh {
        name: String,
        idx_width: usize,
        val_width: usize,
    },
    /// Functional array write `store(base, index, value)`.
    Store {
        base: ArrayId,
        index: BvExpr,
        value: BvExpr,
    },
}

/// Recorded `select(array, index) == result` application.
#[derive(Debug, Clone)]
pub struct SelectRecord {
    pub array: ArrayId,
    pub index: BvExpr,
    pub result: BvExpr,
}

/// Lazy CEGAR array theory solver state.
#[derive(Debug, Default, Clone)]
pub struct ArrayTheory {
    exprs: Vec<ArrayExpr>,
    widths: Vec<(usize, usize)>, // (idx_width, val_width) per ArrayId
    selects: Vec<SelectRecord>,
    emitted_row: HashSet<(usize, usize)>,
    emitted_ack: HashSet<(usize, usize)>,
}

impl ArrayTheory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares a fresh disjoint array region.
    pub fn fresh_array(&mut self, name: impl Into<String>, idx_width: usize, val_width: usize) -> ArrayId {
        assert!((1..=64).contains(&idx_width), "array index width must be in 1..=64");
        assert!((1..=64).contains(&val_width), "array value width must be in 1..=64");
        let id = ArrayId(self.exprs.len());
        self.exprs.push(ArrayExpr::Fresh {
            name: name.into(),
            idx_width,
            val_width,
        });
        self.widths.push((idx_width, val_width));
        id
    }

    /// Returns `(idx_width, val_width)` of array `arr`.
    #[inline]
    pub fn array_widths(&self, arr: ArrayId) -> (usize, usize) {
        self.widths[arr.0]
    }

    /// Returns the underlying [`ArrayExpr`] node.
    #[inline]
    pub fn expr(&self, arr: ArrayId) -> &ArrayExpr {
        &self.exprs[arr.0]
    }

    /// Functional array store `store(base, index, value)`.
    pub fn store(&mut self, base: ArrayId, index: BvExpr, value: BvExpr) -> ArrayId {
        let (idx_w, val_w) = self.widths[base.0];
        assert_eq!(
            index.width(),
            idx_w,
            "store index width mismatch: expected {idx_w}, got {}",
            index.width()
        );
        assert_eq!(
            value.width(),
            val_w,
            "store value width mismatch: expected {val_w}, got {}",
            value.width()
        );
        let id = ArrayId(self.exprs.len());
        self.exprs.push(ArrayExpr::Store { base, index, value });
        self.widths.push((idx_w, val_w));
        id
    }

    /// Functional array select `select(array, index)`, returning a fresh symbolic bitvector
    /// constrained lazily via Read-Over-Write and Ackermann lemmas during CEGAR.
    pub fn select(&mut self, aig: &mut Aig, array: ArrayId, index: BvExpr) -> BvExpr {
        let (idx_w, val_w) = self.widths[array.0];
        assert_eq!(
            index.width(),
            idx_w,
            "select index width mismatch: expected {idx_w}, got {}",
            index.width()
        );
        let result = bv::bv_var(aig, val_w);
        self.selects.push(SelectRecord {
            array,
            index,
            result: result.clone(),
        });
        result
    }

    /// Returns all recorded selects.
    #[inline]
    pub fn selects(&self) -> &[SelectRecord] {
        &self.selects
    }

    /// Checks a concrete BV model (represented by evaluated AIG node table `aig_vals`)
    /// against McCarthy array axioms and returns any violated `QF_ABV` lemmas to assert.
    ///
    /// An empty return vector proves the model is fully array-consistent.
    pub fn check_model_and_emit_lemmas(&mut self, aig: &mut Aig, aig_vals: &[bool]) -> Vec<AigLit> {
        if self.selects.is_empty() {
            return Vec::new();
        }

        let mut lemmas: Vec<AigLit> = Vec::new();
        // Map (fresh_base_array_id, concrete_addr) -> list of (select_idx, concrete_val, bypassed_store_indices)
        let mut base_reads: HashMap<(ArrayId, u64), Vec<(usize, u64, Vec<BvExpr>)>> = HashMap::new();

        for sel_idx in 0..self.selects.len() {
            let sel_array = self.selects[sel_idx].array;
            let sel_index = self.selects[sel_idx].index.clone();
            let sel_result = self.selects[sel_idx].result.clone();
            let addr = sel_index.eval_from_table(aig_vals);
            let got = sel_result.eval_from_table(aig_vals);

            let mut curr = sel_array;
            let mut bypassed: Vec<BvExpr> = Vec::new();

            loop {
                match &self.exprs[curr.0] {
                    ArrayExpr::Store { base, index, value } => {
                        let s_addr = index.eval_from_table(aig_vals);
                        if s_addr == addr {
                            let expected = value.eval_from_table(aig_vals);
                            if got != expected && self.emitted_row.insert((sel_idx, curr.0)) {
                                // Path-ROW lemma:
                                // (AND_{b in bypassed} b != sel_index) & (index == sel_index) -> (sel_result == value)
                                let mut premises = Vec::with_capacity(bypassed.len() + 1);
                                for b in &bypassed {
                                    premises.push(bv::bv_ne(aig, b, &sel_index));
                                }
                                premises.push(bv::bv_eq(aig, index, &sel_index));
                                let ante = aig.and_many(&premises);
                                let cons = bv::bv_eq(aig, &sel_result, value);
                                lemmas.push(aig.implies(ante, cons));
                            }
                            break;
                        } else {
                            bypassed.push(index.clone());
                            curr = *base;
                        }
                    }
                    ArrayExpr::Fresh { .. } => {
                        let entry = base_reads.entry((curr, addr)).or_default();
                        for (prev_idx, prev_got, prev_bypassed) in entry.iter() {
                            if *prev_got != got {
                                let pair = if *prev_idx < sel_idx {
                                    (*prev_idx, sel_idx)
                                } else {
                                    (sel_idx, *prev_idx)
                                };
                                if self.emitted_ack.insert(pair) {
                                    // Path-Ackermann lemma on shared base region `curr`:
                                    // (AND prev_bypassed != prev_idx_expr)
                                    //   & (AND bypassed != sel_index)
                                    //   & (prev_idx_expr == sel_index)
                                    //   -> (prev_result == sel_result)
                                    let prev_sel = &self.selects[*prev_idx];
                                    let mut premises =
                                        Vec::with_capacity(prev_bypassed.len() + bypassed.len() + 1);
                                    for b in prev_bypassed {
                                        premises.push(bv::bv_ne(aig, b, &prev_sel.index));
                                    }
                                    for b in &bypassed {
                                        premises.push(bv::bv_ne(aig, b, &sel_index));
                                    }
                                    premises.push(bv::bv_eq(aig, &prev_sel.index, &sel_index));
                                    let ante = aig.and_many(&premises);
                                    let cons = bv::bv_eq(aig, &prev_sel.result, &sel_result);
                                    lemmas.push(aig.implies(ante, cons));
                                }
                            }
                        }
                        entry.push((sel_idx, got, bypassed));
                        break;
                    }
                }
            }
        }

        lemmas
    }
}
