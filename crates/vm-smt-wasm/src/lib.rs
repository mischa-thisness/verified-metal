#![cfg_attr(target_arch = "wasm32", no_std)]

//! `metal-smt` (`vm-smt-wasm`) — Clean-room `#![no_std]` Rust QF_BV Bit-Blaster,
//! CDCL SAT Solver (1-UIP conflict learning + backjumping + VSIDS + exact trail-ordered
//! binary LRAT proof emission) and the shared `#![no_std]` `#![forbid(unsafe_code)]`
//! `stage0-lrat-check` linear-time `O(|P|)` proof verifier kernel.
//!
//! Zero external crates, zero heap allocation (fixed static arenas), compiles natively
//! (for unit testing) and to `wasm32-unknown-unknown` (`+simd128`) for in-browser
//! independent verification using the exact same TCB proof kernel as bare-metal `Stage-0`.

use core::mem::MaybeUninit;
#[cfg(target_arch = "wasm32")]
use core::panic::PanicInfo;

use stage0_lrat_check::{
    LratScratch, StepKind, encode_lrat_step, verify_lrat_binary_with_scratch,
};

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

// ---------------------------------------------------------------------------
// Fixed Static Arenas (Zero Heap Allocation, Zero .data Bloat)
// ---------------------------------------------------------------------------
const MAX_VARS: usize = 1024;
const MAX_CLAUSES: usize = 6144;
const MAX_LIT_POOL: usize = 24576;
const MAX_PROOF_BYTES: usize = 131_072;

// Literal encoding: var in 1..MAX_VARS, lit = (var << 1) | neg_bit (0=pos, 1=neg)
type Lit = u32;

#[inline(always)]
const fn mk_lit(var: u32, neg: bool) -> Lit {
    (var << 1) | (neg as u32)
}

#[inline(always)]
const fn lit_var(l: Lit) -> usize {
    (l >> 1) as usize
}

#[inline(always)]
const fn lit_neg(l: Lit) -> Lit {
    l ^ 1
}

#[inline(always)]
const fn lit_is_neg(l: Lit) -> bool {
    (l & 1) != 0
}

// ---------------------------------------------------------------------------
// Exported Shared Result ABI (Flat C-layout struct read from JS Wasm memory)
// ---------------------------------------------------------------------------
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SmtResult {
    pub status: u32,             // 0 = UNSAT (PROVED), 1 = SAT (COUNTEREXAMPLE), 2 = ERROR/LIMIT
    pub violated_rule: u32,      // 0 = NONE, 1 = ARENA, 2 = FB_MMIO, 3 = CAP_MMIO, 4 = DMA_RING, 5 = WCET
    pub num_vars: u32,           // Total Tseitin/BitVec Boolean variables across all checked properties
    pub num_clauses: u32,        // Total bit-blasted CNF clauses across all checked properties
    pub decisions: u32,          // Total CDCL branch decisions
    pub propagations: u32,       // Total BCP unit propagations
    pub conflicts: u32,          // Total CDCL 1-UIP conflicts analyzed
    pub learned_clauses: u32,    // Total 1-UIP clauses learned
    pub lrat_steps: u32,         // Total LRAT proof derivation steps emitted
    pub lrat_verified: u32,      // 1 if shared stage0-lrat-check kernel verified empty clause □
    pub properties_checked: u32, // Number of QF_BV hardware properties checked (up to 5)
    pub cex_pkt_len: u32,        // SAT model: concrete breaking pkt_len
    pub cex_rx_offset: u32,      // SAT model: concrete breaking rx_offset
    pub cex_coord_x: u32,        // SAT model: concrete breaking coord_x
    pub cex_coord_y: u32,        // SAT model: concrete breaking coord_y
    pub cex_loop_iters: u32,     // SAT model: concrete breaking loop_iters
    pub cex_bad_addr_lo: u32,    // SAT model: concrete violating physical address (low 32)
    pub cex_bad_addr_hi: u32,    // SAT model: concrete violating physical address (high 32)
    pub cex_limit_lo: u32,       // Capability limit low 32
    pub cex_limit_hi: u32,       // Capability limit high 32
}

impl SmtResult {
    const fn zero() -> Self {
        Self {
            status: 0,
            violated_rule: 0,
            num_vars: 0,
            num_clauses: 0,
            decisions: 0,
            propagations: 0,
            conflicts: 0,
            learned_clauses: 0,
            lrat_steps: 0,
            lrat_verified: 0,
            properties_checked: 0,
            cex_pkt_len: 0,
            cex_rx_offset: 0,
            cex_coord_x: 0,
            cex_coord_y: 0,
            cex_loop_iters: 0,
            cex_bad_addr_lo: 0,
            cex_bad_addr_hi: 0,
            cex_limit_lo: 0,
            cex_limit_hi: 0,
        }
    }
}

// Compact preview buffer of real CNF clauses & LRAT proof steps for UI inspection:
const MAX_PREVIEW_RECORDS: usize = 64;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TraceRecord {
    pub kind: u32,
    pub clause_id: u32,
    pub lit_a: i32,
    pub lit_b: i32,
    pub lit_c: i32,
    pub width: u32,
}

impl TraceRecord {
    const fn zero() -> Self {
        Self {
            kind: 0,
            clause_id: 0,
            lit_a: 0,
            lit_b: 0,
            lit_c: 0,
            width: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Clean-Room CDCL SAT Solver + Exact Binary LRAT Proof Recorder
// ---------------------------------------------------------------------------
struct CdclSolver {
    num_vars: usize,
    // Clause pool: each clause has offset & len in `lits`
    lits: [Lit; MAX_LIT_POOL],
    lit_top: usize,
    cl_off: [u32; MAX_CLAUSES],
    cl_len: [u16; MAX_CLAUSES],
    num_clauses: usize,
    orig_clauses: usize,

    // Assignment state: 0 = unassigned, 1 = true, 2 = false
    val: [u8; MAX_VARS],
    level: [u16; MAX_VARS],
    reason: [u32; MAX_VARS], // 0-based clause idx or u32::MAX if decision
    trail_pos: [u16; MAX_VARS],

    // Trail
    trail: [Lit; MAX_VARS],
    trail_len: usize,
    trail_lim: [u16; MAX_VARS],
    cur_level: u16,

    // VSIDS variable activity (integer scaled) & conflict analysis scratch
    activity: [u32; MAX_VARS],
    seen: [bool; MAX_VARS],
    in_resolved: [bool; MAX_VARS],
    resolved_vars: [u16; MAX_VARS],
    l0_stack: [u16; MAX_VARS],
    learnt_buf: [Lit; MAX_VARS],
    dimacs_buf: [i32; MAX_VARS],
    hint_buf: [u32; MAX_VARS + 2],

    // Binary LRAT wire stream stats (bytes live in static `LRAT_PROOF_BYTES`)
    proof_byte_len: usize,
    proof_count: usize,
    proof_overflow: bool,

    // Stats
    decisions: u32,
    propagations: u32,
    conflicts: u32,
    learned: u32,

    // Preview capture
    preview: [TraceRecord; MAX_PREVIEW_RECORDS],
    preview_len: usize,
}

impl CdclSolver {
    const fn new() -> Self {
        Self {
            num_vars: 0,
            lits: [0; MAX_LIT_POOL],
            lit_top: 0,
            cl_off: [0; MAX_CLAUSES],
            cl_len: [0; MAX_CLAUSES],
            num_clauses: 0,
            orig_clauses: 0,
            val: [0; MAX_VARS],
            level: [0; MAX_VARS],
            reason: [u32::MAX; MAX_VARS],
            trail_pos: [0; MAX_VARS],
            trail: [0; MAX_VARS],
            trail_len: 0,
            trail_lim: [0; MAX_VARS],
            cur_level: 0,
            activity: [0; MAX_VARS],
            seen: [false; MAX_VARS],
            in_resolved: [false; MAX_VARS],
            resolved_vars: [0; MAX_VARS],
            l0_stack: [0; MAX_VARS],
            learnt_buf: [0; MAX_VARS],
            dimacs_buf: [0; MAX_VARS],
            hint_buf: [0; MAX_VARS + 2],
            proof_byte_len: 0,
            proof_count: 0,
            proof_overflow: false,
            decisions: 0,
            propagations: 0,
            conflicts: 0,
            learned: 0,
            preview: [TraceRecord::zero(); MAX_PREVIEW_RECORDS],
            preview_len: 0,
        }
    }

    fn reset(&mut self) {
        self.num_vars = 0;
        self.lit_top = 0;
        self.num_clauses = 0;
        self.orig_clauses = 0;
        self.trail_len = 0;
        self.cur_level = 0;
        self.proof_byte_len = 0;
        self.proof_count = 0;
        self.proof_overflow = false;
        self.decisions = 0;
        self.propagations = 0;
        self.conflicts = 0;
        self.learned = 0;
        self.preview_len = 0;
        let mut i = 0;
        while i < MAX_VARS {
            self.val[i] = 0;
            self.level[i] = 0;
            self.reason[i] = u32::MAX;
            self.trail_pos[i] = 0;
            self.activity[i] = 0;
            self.seen[i] = false;
            self.in_resolved[i] = false;
            i += 1;
        }
    }

    #[inline(always)]
    fn fresh_var(&mut self) -> u32 {
        self.num_vars += 1;
        let v = self.num_vars;
        if v < MAX_VARS {
            self.val[v] = 0;
            self.level[v] = 0;
            self.reason[v] = u32::MAX;
            self.trail_pos[v] = 0;
            // Higher activity on earlier/MSB variables gives fast bitvector propagation
            self.activity[v] = (MAX_VARS - v) as u32;
        }
        v as u32
    }

    #[inline(always)]
    fn lit_to_dimacs(l: Lit) -> i32 {
        let v = lit_var(l) as i32;
        if lit_is_neg(l) { -v } else { v }
    }

    fn push_preview_raw(&mut self, kind: u32, cid: u32, a: i32, b: i32, c: i32, width: u32) {
        if self.preview_len >= MAX_PREVIEW_RECORDS {
            return;
        }
        self.preview[self.preview_len] = TraceRecord {
            kind,
            clause_id: cid,
            lit_a: a,
            lit_b: b,
            lit_c: c,
            width,
        };
        self.preview_len += 1;
    }

    fn push_preview(&mut self, kind: u32, cid: u32, slice: &[Lit]) {
        let a = if !slice.is_empty() { Self::lit_to_dimacs(slice[0]) } else { 0 };
        let b = if slice.len() > 1 { Self::lit_to_dimacs(slice[1]) } else { 0 };
        let c = if slice.len() > 2 { Self::lit_to_dimacs(slice[2]) } else { 0 };
        self.push_preview_raw(kind, cid, a, b, c, slice.len() as u32);
    }

    fn add_clause(&mut self, c: &[Lit]) -> Option<usize> {
        if self.num_clauses >= MAX_CLAUSES || self.lit_top + c.len() > MAX_LIT_POOL {
            return None;
        }
        let cid = self.num_clauses;
        self.cl_off[cid] = self.lit_top as u32;
        self.cl_len[cid] = c.len() as u16;
        let mut i = 0;
        while i < c.len() {
            self.lits[self.lit_top] = c[i];
            self.lit_top += 1;
            i += 1;
        }
        self.num_clauses += 1;
        if self.orig_clauses == 0 && self.preview_len < 24 {
            self.push_preview(1, (cid + 1) as u32, c);
        }
        Some(cid)
    }

    fn add_learnt_clause(&mut self, llen: usize) -> Option<usize> {
        if self.num_clauses >= MAX_CLAUSES || self.lit_top + llen > MAX_LIT_POOL {
            return None;
        }
        let cid = self.num_clauses;
        self.cl_off[cid] = self.lit_top as u32;
        self.cl_len[cid] = llen as u16;
        let mut i = 0;
        while i < llen {
            self.lits[self.lit_top] = self.learnt_buf[i];
            self.lit_top += 1;
            i += 1;
        }
        self.num_clauses += 1;
        Some(cid)
    }

    /// Encode one LRAT `Add` derivation step with exact trail-ordered RUP hints directly
    /// into the compact binary LRAT wire buffer (`stage0_lrat_check::encode_lrat_step`).
    fn record_lrat_step(&mut self, id: u32, llen: usize, hint_len: usize, is_empty: bool) {
        if self.proof_overflow {
            return;
        }
        let mut i = 0;
        while i < llen {
            self.dimacs_buf[i] = Self::lit_to_dimacs(self.learnt_buf[i]);
            i += 1;
        }
        let step = StepKind::Add {
            id,
            lits: &self.dimacs_buf[..llen],
            hints: &self.hint_buf[..hint_len],
        };
        let wrote = unsafe {
            let buf = &mut *core::ptr::addr_of_mut!(LRAT_PROOF_BYTES);
            encode_lrat_step(&step, &mut buf[self.proof_byte_len..])
        };
        match wrote {
            Ok(n) => {
                self.proof_byte_len += n;
                self.proof_count += 1;
            }
            Err(_) => {
                self.proof_overflow = true;
            }
        }
        let a = if !is_empty && llen > 0 { self.dimacs_buf[0] } else { 0 };
        let b = if !is_empty && llen > 1 { self.dimacs_buf[1] } else { 0 };
        let c = if !is_empty && llen > 2 { self.dimacs_buf[2] } else { 0 };
        let width = if is_empty { 0 } else { llen as u32 };
        self.push_preview_raw(if is_empty { 3 } else { 2 }, id, a, b, c, width);
    }

    #[inline(always)]
    fn eval_lit(&self, l: Lit) -> u8 {
        let v = self.val[lit_var(l)];
        if v == 0 {
            0
        } else if (v == 1) != lit_is_neg(l) {
            1 // true
        } else {
            2 // false
        }
    }

    #[inline(always)]
    fn assign(&mut self, l: Lit, reason: u32) -> bool {
        let ev = self.eval_lit(l);
        if ev == 1 {
            return true;
        }
        if ev == 2 {
            return false;
        }
        let v = lit_var(l);
        self.val[v] = if lit_is_neg(l) { 2 } else { 1 };
        self.level[v] = self.cur_level;
        self.reason[v] = reason;
        self.trail_pos[v] = self.trail_len as u16;
        self.trail[self.trail_len] = l;
        self.trail_len += 1;
        true
    }

    fn backtrack(&mut self, target_level: u16) {
        if self.cur_level <= target_level {
            return;
        }
        let lim = self.trail_lim[target_level as usize] as usize;
        while self.trail_len > lim {
            self.trail_len -= 1;
            let v = lit_var(self.trail[self.trail_len]);
            self.val[v] = 0;
            self.level[v] = 0;
            self.reason[v] = u32::MAX;
            self.trail_pos[v] = 0;
        }
        self.cur_level = target_level;
    }

    /// Boolean Constraint Propagation over active clauses; returns Some(conflict_cid) on falsification.
    fn propagate(&mut self) -> Option<usize> {
        loop {
            let mut progressed = false;
            let mut cid = 0;
            while cid < self.num_clauses {
                let off = self.cl_off[cid] as usize;
                let len = self.cl_len[cid] as usize;
                let mut sat = false;
                let mut undef_count = 0usize;
                let mut last_undef: Lit = 0;

                let mut j = 0;
                while j < len {
                    let l = self.lits[off + j];
                    let ev = self.eval_lit(l);
                    if ev == 1 {
                        sat = true;
                        break;
                    }
                    if ev == 0 {
                        undef_count += 1;
                        last_undef = l;
                        if undef_count > 1 {
                            break;
                        }
                    }
                    j += 1;
                }

                if !sat {
                    if undef_count == 0 {
                        return Some(cid);
                    }
                    if undef_count == 1 {
                        self.propagations += 1;
                        self.assign(last_undef, cid as u32);
                        progressed = true;
                    }
                }
                cid += 1;
            }
            if !progressed {
                return None;
            }
        }
    }

    /// Transitively close all level-0 variables pushed onto `l0_stack[0..l0_top]`
    /// along their level-0 reason chains into `resolved_vars[resolved_len..]`.
    fn close_level0_reasons(&mut self, mut l0_top: usize, mut resolved_len: usize) -> usize {
        while l0_top > 0 {
            l0_top -= 1;
            let v = self.l0_stack[l0_top] as usize;
            self.resolved_vars[resolved_len] = v as u16;
            resolved_len += 1;
            let r = self.reason[v];
            if r != u32::MAX {
                let roff = self.cl_off[r as usize] as usize;
                let rlen = self.cl_len[r as usize] as usize;
                let mut k = 0;
                while k < rlen {
                    let qv = lit_var(self.lits[roff + k]);
                    if !self.in_resolved[qv] {
                        self.in_resolved[qv] = true;
                        self.l0_stack[l0_top] = qv as u16;
                        l0_top += 1;
                    }
                    k += 1;
                }
            }
        }
        resolved_len
    }

    /// Sort `resolved_vars[0..resolved_len]` by strictly ascending `trail_pos` and populate
    /// `hint_buf` with exact forward-trail 1-based LRAT clause IDs ending with `orig_confl_cid + 1`.
    fn build_sorted_hints(&mut self, resolved_len: usize, orig_confl_cid: usize) -> usize {
        let mut i = 1;
        while i < resolved_len {
            let key = self.resolved_vars[i];
            let key_pos = self.trail_pos[key as usize];
            let mut j = i;
            while j > 0 && self.trail_pos[self.resolved_vars[j - 1] as usize] > key_pos {
                self.resolved_vars[j] = self.resolved_vars[j - 1];
                j -= 1;
            }
            self.resolved_vars[j] = key;
            i += 1;
        }
        let mut hint_len = 0usize;
        let mut k = 0;
        while k < resolved_len {
            let v = self.resolved_vars[k] as usize;
            let r = self.reason[v];
            self.hint_buf[hint_len] = r + 1;
            hint_len += 1;
            k += 1;
        }
        self.hint_buf[hint_len] = (orig_confl_cid as u32) + 1;
        hint_len + 1
    }

    /// Root-level (level 0) conflict analysis -> populates `hint_buf` for empty clause `□`.
    fn analyze_root_conflict(&mut self, orig_confl_cid: usize) -> usize {
        let mut v = 1;
        while v <= self.num_vars {
            self.in_resolved[v] = false;
            v += 1;
        }
        let mut l0_top = 0usize;
        let off = self.cl_off[orig_confl_cid] as usize;
        let len = self.cl_len[orig_confl_cid] as usize;
        let mut j = 0;
        while j < len {
            let qv = lit_var(self.lits[off + j]);
            if !self.in_resolved[qv] {
                self.in_resolved[qv] = true;
                self.l0_stack[l0_top] = qv as u16;
                l0_top += 1;
            }
            j += 1;
        }
        let resolved_len = self.close_level0_reasons(l0_top, 0);
        self.build_sorted_hints(resolved_len, orig_confl_cid)
    }

    /// 1-UIP Conflict Analysis with exact trail-ordered LRAT RUP hint recording.
    /// Returns `(learnt_len, backjump_level, hint_len)`.
    fn analyze(&mut self, orig_confl_cid: usize) -> (usize, u16, usize) {
        let mut learnt_len = 1usize; // slot 0 reserved for 1-UIP asserting literal
        let mut path_c = 0usize;
        let mut p_var = 0usize;
        let mut idx = self.trail_len;
        let mut confl_cid = orig_confl_cid;
        let mut resolved_len = 0usize;
        let mut l0_top = 0usize;

        // Clear seen & in_resolved flags
        let mut v = 1;
        while v <= self.num_vars {
            self.seen[v] = false;
            self.in_resolved[v] = false;
            v += 1;
        }

        loop {
            let off = self.cl_off[confl_cid] as usize;
            let len = self.cl_len[confl_cid] as usize;
            let mut j = 0;
            while j < len {
                let q = self.lits[off + j];
                let qv = lit_var(q);
                if qv != p_var && !self.seen[qv] {
                    self.seen[qv] = true;
                    self.activity[qv] = self.activity[qv].saturating_add(64);
                    let lv = self.level[qv];
                    if lv == self.cur_level {
                        path_c += 1;
                    } else if lv > 0 {
                        self.learnt_buf[learnt_len] = q;
                        learnt_len += 1;
                    } else if !self.in_resolved[qv] {
                        self.in_resolved[qv] = true;
                        self.l0_stack[l0_top] = qv as u16;
                        l0_top += 1;
                    }
                }
                j += 1;
            }

            // Walk backward on trail to next seen literal at current decision level
            let p: Lit;
            loop {
                idx -= 1;
                let cand = self.trail[idx];
                if self.seen[lit_var(cand)] {
                    p = cand;
                    break;
                }
            }
            let pv = lit_var(p);
            self.seen[pv] = false;
            path_c -= 1;
            if path_c == 0 {
                self.learnt_buf[0] = lit_neg(p);
                break;
            }
            p_var = pv;
            if !self.in_resolved[pv] {
                self.in_resolved[pv] = true;
                self.resolved_vars[resolved_len] = pv as u16;
                resolved_len += 1;
            }
            let r = self.reason[pv];
            if r == u32::MAX {
                self.learnt_buf[0] = lit_neg(p);
                break;
            }
            confl_cid = r as usize;
        }

        // Transitively close all encountered level-0 reasons and sort hints by trail order.
        resolved_len = self.close_level0_reasons(l0_top, resolved_len);
        let hint_len = self.build_sorted_hints(resolved_len, orig_confl_cid);

        // Find highest decision level among remaining literals for non-chronological backjump
        let mut bt_level: u16 = 0;
        let mut k = 1;
        while k < learnt_len {
            let lv = self.level[lit_var(self.learnt_buf[k])];
            if lv > bt_level {
                bt_level = lv;
            }
            k += 1;
        }
        (learnt_len, bt_level, hint_len)
    }

    fn pick_branch_var(&self) -> Option<usize> {
        let mut best_v = 0usize;
        let mut best_act = 0u32;
        let mut v = 1;
        while v <= self.num_vars {
            if self.val[v] == 0 {
                let act = self.activity[v].saturating_add(1);
                if best_v == 0 || act > best_act {
                    best_v = v;
                    best_act = act;
                }
            }
            v += 1;
        }
        if best_v == 0 { None } else { Some(best_v) }
    }

    /// Solve CNF -> 0 = UNSAT (with exact binary LRAT certificate), 1 = SAT, 2 = LIMIT/ERROR
    fn solve(&mut self, max_conflicts: u32) -> u32 {
        self.orig_clauses = self.num_clauses;

        // Check for immediate empty clause
        let mut i = 0;
        while i < self.num_clauses {
            if self.cl_len[i] == 0 {
                self.hint_buf[0] = (i as u32) + 1;
                self.record_lrat_step((self.num_clauses as u32) + 1, 0, 1, true);
                return 0;
            }
            i += 1;
        }

        loop {
            if let Some(confl) = self.propagate() {
                self.conflicts += 1;
                if self.cur_level == 0 {
                    // Derived empty clause □ at root level with exact trail-ordered hints!
                    let hint_len = self.analyze_root_conflict(confl);
                    self.record_lrat_step((self.num_clauses as u32) + 1, 0, hint_len, true);
                    return 0;
                }
                if self.conflicts > max_conflicts {
                    return 2;
                }
                let (llen, bt_level, hint_len) = self.analyze(confl);
                self.backtrack(bt_level);

                let next_id = (self.num_clauses as u32) + 1;
                self.record_lrat_step(next_id, llen, hint_len, false);
                let new_cid = match self.add_learnt_clause(llen) {
                    Some(id) => id as u32,
                    None => return 2,
                };
                self.learned += 1;
                if !self.assign(self.learnt_buf[0], new_cid) {
                    return 2;
                }
            } else {
                match self.pick_branch_var() {
                    None => return 1, // All variables assigned cleanly -> SAT!
                    Some(v) => {
                        self.decisions += 1;
                        self.trail_lim[self.cur_level as usize] = self.trail_len as u16;
                        self.cur_level += 1;
                        // Prefer true polarity (forces overflows / large values early)
                        self.assign(mk_lit(v as u32, false), u32::MAX);
                    }
                }
            }
        }
    }

    /// Independent `#![no_std]` `#![forbid(unsafe_code)]` linear-time `O(|P|)` LRAT Proof
    /// Certificate Verifier backed directly by `stage0_lrat_check::verify_lrat_binary_with_scratch`.
    /// Shares the EXACT SAME TCB proof kernel compiled into bare-metal `Stage-0` firmware.
    fn independent_lrat_verify(&self) -> bool {
        if self.proof_count == 0 || self.proof_overflow || self.proof_byte_len == 0 {
            return false;
        }
        if self.num_vars >= MAX_VARS || self.orig_clauses > MAX_CLAUSES {
            return false;
        }
        unsafe {
            let orig_lits_buf = &mut *core::ptr::addr_of_mut!(LRAT_ORIG_LITS);
            let mut lit_cursor = 0usize;
            let mut c = 0usize;
            while c < self.orig_clauses {
                let off = self.cl_off[c] as usize;
                let len = self.cl_len[c] as usize;
                if lit_cursor + len > MAX_LIT_POOL {
                    return false;
                }
                let mut j = 0;
                while j < len {
                    orig_lits_buf[lit_cursor + j] = Self::lit_to_dimacs(self.lits[off + j]);
                    j += 1;
                }
                lit_cursor += len;
                c += 1;
            }

            let lits_ref: &'static [i32] = core::slice::from_raw_parts(
                core::ptr::addr_of!(LRAT_ORIG_LITS) as *const i32,
                lit_cursor,
            );
            let slices_buf = &mut *core::ptr::addr_of_mut!(LRAT_ORIG_SLICES);
            let mut pos = 0usize;
            let mut i = 0usize;
            while i < self.orig_clauses {
                let len = self.cl_len[i] as usize;
                slices_buf[i].write(&lits_ref[pos..pos + len]);
                pos += len;
                i += 1;
            }
            let orig_slices: &[&[i32]] = core::slice::from_raw_parts(
                slices_buf.as_ptr() as *const &[i32],
                self.orig_clauses,
            );
            let proof_bytes: &[u8] = core::slice::from_raw_parts(
                core::ptr::addr_of!(LRAT_PROOF_BYTES) as *const u8,
                self.proof_byte_len,
            );
            let mut scratch = LratScratch::new(
                &mut *core::ptr::addr_of_mut!(LRAT_LIT_MARKS),
                &mut *core::ptr::addr_of_mut!(LRAT_CLAUSE_DIR),
            );
            verify_lrat_binary_with_scratch(
                self.num_vars as u32,
                orig_slices,
                proof_bytes,
                &mut scratch,
            )
            .is_ok()
        }
    }

    // -----------------------------------------------------------------------
    // QF_BV Tseitin Gate & BitVector Circuit Builders
    // -----------------------------------------------------------------------
    fn bv_const(&mut self, bits: usize, val: u64, out: &mut [Lit]) {
        let mut i = 0;
        while i < bits {
            let v = self.fresh_var();
            let bit = ((val >> i) & 1) != 0;
            let l = mk_lit(v, !bit);
            self.add_clause(&[l]);
            out[i] = mk_lit(v, false);
            i += 1;
        }
    }

    fn bv_var(&mut self, bits: usize, out: &mut [Lit]) {
        let mut i = 0;
        while i < bits {
            let v = self.fresh_var();
            out[i] = mk_lit(v, false);
            i += 1;
        }
    }

    fn tseitin_and(&mut self, a: Lit, b: Lit) -> Lit {
        let z = mk_lit(self.fresh_var(), false);
        self.add_clause(&[lit_neg(z), a]);
        self.add_clause(&[lit_neg(z), b]);
        self.add_clause(&[z, lit_neg(a), lit_neg(b)]);
        z
    }

    fn tseitin_or(&mut self, a: Lit, b: Lit) -> Lit {
        let z = mk_lit(self.fresh_var(), false);
        self.add_clause(&[z, lit_neg(a)]);
        self.add_clause(&[z, lit_neg(b)]);
        self.add_clause(&[lit_neg(z), a, b]);
        z
    }

    fn tseitin_xor(&mut self, a: Lit, b: Lit) -> Lit {
        let z = mk_lit(self.fresh_var(), false);
        self.add_clause(&[lit_neg(z), lit_neg(a), lit_neg(b)]);
        self.add_clause(&[lit_neg(z), a, b]);
        self.add_clause(&[z, lit_neg(a), b]);
        self.add_clause(&[z, a, lit_neg(b)]);
        z
    }

    fn tseitin_ite(&mut self, cond: Lit, t_lit: Lit, f_lit: Lit) -> Lit {
        let z = mk_lit(self.fresh_var(), false);
        // cond -> (z <-> t_lit)
        self.add_clause(&[lit_neg(cond), lit_neg(z), t_lit]);
        self.add_clause(&[lit_neg(cond), z, lit_neg(t_lit)]);
        // !cond -> (z <-> f_lit)
        self.add_clause(&[cond, lit_neg(z), f_lit]);
        self.add_clause(&[cond, z, lit_neg(f_lit)]);
        z
    }

    /// Exact unsigned N-bit ripple-carry adder returning carry-out literal.
    fn bv_add(&mut self, bits: usize, a: &[Lit], b: &[Lit], sum: &mut [Lit]) -> Lit {
        let mut carry = mk_lit(self.fresh_var(), false);
        self.add_clause(&[lit_neg(carry)]); // carry_in = 0
        let mut i = 0;
        while i < bits {
            let axb = self.tseitin_xor(a[i], b[i]);
            sum[i] = self.tseitin_xor(axb, carry);
            let ab = self.tseitin_and(a[i], b[i]);
            let c_axb = self.tseitin_and(carry, axb);
            carry = self.tseitin_or(ab, c_axb);
            i += 1;
        }
        carry
    }

    /// Exact unsigned comparator: returns literal asserting `a > b` (strictly greater).
    fn bv_ugt(&mut self, bits: usize, a: &[Lit], b: &[Lit]) -> Lit {
        // Recursive from LSB to MSB: gt[i] = (a[i] & !b[i]) | ((a[i] == b[i]) & gt[i-1])
        let mut gt = mk_lit(self.fresh_var(), false);
        self.add_clause(&[lit_neg(gt)]); // base = false
        let mut i = 0;
        while i < bits {
            let a_gt_b = self.tseitin_and(a[i], lit_neg(b[i]));
            let eq = lit_neg(self.tseitin_xor(a[i], b[i]));
            let eq_and_prev = self.tseitin_and(eq, gt);
            gt = self.tseitin_or(a_gt_b, eq_and_prev);
            i += 1;
        }
        gt
    }

    /// Assert `a <= const_max` cleanly via bit-blasted comparator.
    fn assert_bv_ule_const(&mut self, bits: usize, a: &[Lit], max_val: u64) {
        let mut c = [0u32; 32];
        self.bv_const(bits, max_val, &mut c);
        let gt = self.bv_ugt(bits, a, &c);
        self.add_clause(&[lit_neg(gt)]);
    }

    /// Extract concrete integer from SAT model for a BitVec slice.
    fn read_bv_model(&self, bits: usize, bv: &[Lit]) -> u32 {
        let mut out = 0u32;
        let mut i = 0;
        while i < bits {
            if self.eval_lit(bv[i]) == 1 {
                out |= 1u32 << i;
            }
            i += 1;
        }
        out
    }
}

// Zero-initialized .bss static buffers (0 bytes in .wasm binary, zero stack bloat)
static mut LRAT_ORIG_LITS: [i32; MAX_LIT_POOL] = [0; MAX_LIT_POOL];
static mut LRAT_ORIG_SLICES: [MaybeUninit<&'static [i32]>; MAX_CLAUSES] =
    [MaybeUninit::uninit(); MAX_CLAUSES];
static mut LRAT_PROOF_BYTES: [u8; MAX_PROOF_BYTES] = [0; MAX_PROOF_BYTES];
static mut LRAT_LIT_MARKS: [u16; 2 * (MAX_VARS + 1)] = [0; 2 * (MAX_VARS + 1)];
static mut LRAT_CLAUSE_DIR: [u32; MAX_CLAUSES + 2] = [0; MAX_CLAUSES + 2];

static mut SOLVER: CdclSolver = CdclSolver::new();
static mut RESULT: SmtResult = SmtResult::zero();

/// Accumulate stats from one checked property into RESULT.
fn accum_stats(r: &mut SmtResult, s: &CdclSolver) {
    r.num_vars += s.num_vars as u32;
    r.num_clauses += s.orig_clauses as u32;
    r.decisions += s.decisions;
    r.propagations += s.propagations;
    r.conflicts += s.conflicts;
    r.learned_clauses += s.learned;
    r.lrat_steps += s.proof_count as u32;
    r.properties_checked += 1;
}

/// Core QF_BV hardware capability verification engine across all 5 PCBM invariants:
///   flags bit 0 (0x01): clamp_payload_len (1=safe, 0=Mutant01)
///   flags bit 1 (0x02): mmio_firewall_ok  (1=safe, 0=Mutant02)
///   flags bit 2 (0x04): dma_ring_valid    (1=safe, 0=Mutant03)
///   flags bit 3 (0x08): has_ranking_wit   (1=safe, 0=Mutant04)
///   flags bit 4 (0x10): clamp_pixel_coord (1=safe, 0=Mutant05)
///
/// Returns 0 if ALL 5 invariants are proved UNSAT + verified by `stage0-lrat-check`;
/// returns 1 if SAT (concrete breaking counterexample found);
/// returns 2 on solver or proof verification error.
#[unsafe(no_mangle)]
pub extern "C" fn smt_solve_pcbm(
    arena_size_bytes: u32,
    max_pkt_clamp: u32,
    fb_width_px: u32,
    max_wcet_cycles: u32,
    flags: u32,
) -> u32 {
    let clamp_payload = (flags & 0x01) != 0;
    let mmio_ok = (flags & 0x02) != 0;
    let dma_ok = (flags & 0x04) != 0;
    let has_rank = (flags & 0x08) != 0;
    let clamp_pixels = (flags & 0x10) != 0;

    // Clamp parameters to valid hardware window geometry
    let arena_kb = (arena_size_bytes / 1024).clamp(16, 256); // 16 KB .. 256 KB
    // Scale down by 16-byte cache lines into exact 16-bit BV arithmetic (0..65535 * 16B = 1 MiB window)
    let arena_lines = (arena_kb * 64) as u64; // e.g., 256 KB = 16,384 cache lines
    let rx_reserve_lines = 128u64; // 2048 B tail reserve
    let max_rx_line = arena_lines.saturating_sub(rx_reserve_lines + 1);
    let clamp_lines = ((max_pkt_clamp + 15) / 16) as u64; // e.g., 1500 B -> 94 lines

    let fb_side = fb_width_px.clamp(256, 1024) as u64;
    let fb_pixels_total = fb_side * fb_side;
    let wcet_cap = max_wcet_cycles.clamp(256, 32768) as u64;

    unsafe {
        let r = &mut *core::ptr::addr_of_mut!(RESULT);
        let s = &mut *core::ptr::addr_of_mut!(SOLVER);
        *r = SmtResult::zero();
        let mut all_lrat_ok = true;

        // -------------------------------------------------------------------
        // PROPERTY 1: TOTAL_BOUNDED_WCET (16-bit BitVector refutation)
        // Query: exists loop_iters in [0, 2^16-1] s.t. loop_iters > wcet_cap
        // -------------------------------------------------------------------
        s.reset();
        let mut loop_bv = [0u32; 16];
        s.bv_var(16, &mut loop_bv);
        if has_rank {
            // Ranking witness guarantees loop_iters <= wcet_cap
            s.assert_bv_ule_const(16, &loop_bv, wcet_cap);
        }
        let mut cap_bv = [0u32; 16];
        s.bv_const(16, wcet_cap, &mut cap_bv);
        let violates_wcet = s.bv_ugt(16, &loop_bv, &cap_bv);
        s.add_clause(&[violates_wcet]);

        let st = s.solve(4096);
        accum_stats(r, s);
        if st == 1 {
            r.status = 1;
            r.violated_rule = 5;
            r.cex_loop_iters = s.read_bv_model(16, &loop_bv);
            r.cex_limit_lo = wcet_cap as u32;
            return 1;
        }
        if st != 0 || !s.independent_lrat_verify() {
            r.status = 2;
            return 2;
        }

        // -------------------------------------------------------------------
        // PROPERTY 2: ARENA_MEMORY_BOUNDS (16-bit BV Adder + Carry Overflow)
        // Query: exists (rx_line, pkt_lines) s.t.
        //        rx_line <= max_rx_line && (rx_line + eff_lines > arena_lines || carry_out)
        // -------------------------------------------------------------------
        s.reset();
        let mut rx_bv = [0u32; 16];
        let mut pkt_bv = [0u32; 16];
        s.bv_var(16, &mut rx_bv);
        s.bv_var(16, &mut pkt_bv);
        // Hardware ring index masked into [0, max_rx_line]
        s.assert_bv_ule_const(16, &rx_bv, max_rx_line);

        let mut eff_bv = [0u32; 16];
        if clamp_payload {
            // eff_len = min(pkt_len, clamp_lines) via exact BV ITE circuit!
            let mut clamp_c = [0u32; 16];
            s.bv_const(16, clamp_lines, &mut clamp_c);
            let too_big = s.bv_ugt(16, &pkt_bv, &clamp_c);
            let mut i = 0;
            while i < 16 {
                eff_bv[i] = s.tseitin_ite(too_big, clamp_c[i], pkt_bv[i]);
                i += 1;
            }
        } else {
            let mut i = 0;
            while i < 16 {
                eff_bv[i] = pkt_bv[i];
                i += 1;
            }
        }

        let mut end_bv = [0u32; 16];
        let carry_out = s.bv_add(16, &rx_bv, &eff_bv, &mut end_bv);
        let mut lim_bv = [0u32; 16];
        s.bv_const(16, arena_lines, &mut lim_bv);
        let oob = s.bv_ugt(16, &end_bv, &lim_bv);
        let bad_arena = s.tseitin_or(carry_out, oob);
        s.add_clause(&[bad_arena]);

        let st = s.solve(8192);
        accum_stats(r, s);
        if st == 1 {
            let rx_l = s.read_bv_model(16, &rx_bv);
            let pk_l = s.read_bv_model(16, &pkt_bv);
            r.status = 1;
            r.violated_rule = 1;
            r.cex_rx_offset = rx_l * 16;
            r.cex_pkt_len = pk_l * 16;
            let bad_pa = 0x8010_0000u64 + (rx_l as u64 + pk_l as u64) * 16;
            let lim_pa = 0x8010_0000u64 + arena_lines * 16;
            r.cex_bad_addr_lo = bad_pa as u32;
            r.cex_bad_addr_hi = (bad_pa >> 32) as u32;
            r.cex_limit_lo = lim_pa as u32;
            r.cex_limit_hi = (lim_pa >> 32) as u32;
            return 1;
        }
        if st != 0 || !s.independent_lrat_verify() {
            r.status = 2;
            return 2;
        }

        // -------------------------------------------------------------------
        // PROPERTY 3: FRAMEBUFFER_MMIO_ISOLATION (11-bit Coord Projection BV)
        // Query: exists (x, y) in [0, 2047]^2 s.t. (y * fb_side + x) >= fb_side^2
        // -------------------------------------------------------------------
        s.reset();
        let mut x_bv = [0u32; 11];
        let mut y_bv = [0u32; 11];
        s.bv_var(11, &mut x_bv);
        s.bv_var(11, &mut y_bv);
        if clamp_pixels {
            // Mask/clamp both x and y strictly inside [0, fb_side - 1]
            s.assert_bv_ule_const(11, &x_bv, fb_side - 1);
            s.assert_bv_ule_const(11, &y_bv, fb_side - 1);
        }
        // Violation: x >= fb_side OR y >= fb_side -> pixel index exceeds framebuffer aperture!
        let mut side_m1 = [0u32; 11];
        s.bv_const(11, fb_side - 1, &mut side_m1);
        let x_oob = s.bv_ugt(11, &x_bv, &side_m1);
        let y_oob = s.bv_ugt(11, &y_bv, &side_m1);
        let fb_bad = s.tseitin_or(x_oob, y_oob);
        s.add_clause(&[fb_bad]);

        let st = s.solve(4096);
        accum_stats(r, s);
        if st == 1 {
            let cx = s.read_bv_model(11, &x_bv);
            let cy = s.read_bv_model(11, &y_bv);
            r.status = 1;
            r.violated_rule = 2;
            r.cex_coord_x = cx;
            r.cex_coord_y = cy;
            let bad_fb = 0x9000_0000u64 + ((cy as u64) * fb_side + (cx as u64)) * 4;
            let lim_fb = 0x9000_0000u64 + fb_pixels_total * 4;
            r.cex_bad_addr_lo = bad_fb as u32;
            r.cex_bad_addr_hi = (bad_fb >> 32) as u32;
            r.cex_limit_lo = lim_fb as u32;
            r.cex_limit_hi = (lim_fb >> 32) as u32;
            return 1;
        }
        if st != 0 || !s.independent_lrat_verify() {
            r.status = 2;
            return 2;
        }

        // -------------------------------------------------------------------
        // PROPERTY 4: CAPABILITY_MMIO_FIREWALL (16-bit MMIO Aperture BV)
        // Allowed Doorbell window: [0x1000, 0x100F]; PMIC forbidden: [0x0000, 0x0FFF]
        // -------------------------------------------------------------------
        s.reset();
        let mut mmio_off = [0u32; 16];
        s.bv_var(16, &mut mmio_off);
        if mmio_ok {
            // Proved register write lands inside NIC Doorbell [0x1000, 0x100C]
            let mut lo = [0u32; 16];
            let mut hi = [0u32; 16];
            s.bv_const(16, 0x0FFF, &mut lo);
            s.bv_const(16, 0x100C, &mut hi);
            let ge_lo = s.bv_ugt(16, &mmio_off, &lo);
            let gt_hi = s.bv_ugt(16, &mmio_off, &hi);
            s.add_clause(&[ge_lo]);
            s.add_clause(&[lit_neg(gt_hi)]);
        } else {
            // Mutant02 injects rogue write to SoC PMIC boot register 0xA000_0018
            let mut pmic = [0u32; 16];
            s.bv_const(16, 0x0018, &mut pmic);
            let mut i = 0;
            while i < 16 {
                let eq = lit_neg(s.tseitin_xor(mmio_off[i], pmic[i]));
                s.add_clause(&[eq]);
                i += 1;
            }
        }
        // Assert violation: mmio_off < 0x1000 || mmio_off > 0x100C
        let mut door_lo = [0u32; 16];
        let mut door_hi = [0u32; 16];
        s.bv_const(16, 0x1000, &mut door_lo);
        s.bv_const(16, 0x100C, &mut door_hi);
        let below = s.bv_ugt(16, &door_lo, &mmio_off);
        let above = s.bv_ugt(16, &mmio_off, &door_hi);
        let bad_mmio = s.tseitin_or(below, above);
        s.add_clause(&[bad_mmio]);

        let st = s.solve(4096);
        accum_stats(r, s);
        if st == 1 {
            let off = s.read_bv_model(16, &mmio_off);
            r.status = 1;
            r.violated_rule = 3;
            let bad_pa = 0xA000_0000u64 + off as u64;
            r.cex_bad_addr_lo = bad_pa as u32;
            r.cex_bad_addr_hi = (bad_pa >> 32) as u32;
            r.cex_limit_lo = 0xA000_1000;
            r.cex_limit_hi = 0;
            return 1;
        }
        if st != 0 || !s.independent_lrat_verify() {
            r.status = 2;
            return 2;
        }

        // -------------------------------------------------------------------
        // PROPERTY 5: IOMMU_DMA_RING_CONTAINMENT (16-bit Page-Tag BV)
        // TX Ring page tag: 0x8021; Stage-0 Monitor RAM page tag: 0x8000
        // -------------------------------------------------------------------
        s.reset();
        let mut dma_tag = [0u32; 16];
        s.bv_var(16, &mut dma_tag);
        let mut want_tag = [0u32; 16];
        s.bv_const(16, if dma_ok { 0x8021 } else { 0x8000 }, &mut want_tag);
        let mut i = 0;
        while i < 16 {
            let eq = lit_neg(s.tseitin_xor(dma_tag[i], want_tag[i]));
            s.add_clause(&[eq]);
            i += 1;
        }
        // Assert violation: dma_tag != 0x8021
        let mut tx_tag = [0u32; 16];
        s.bv_const(16, 0x8021, &mut tx_tag);
        let gt_tx = s.bv_ugt(16, &dma_tag, &tx_tag);
        let lt_tx = s.bv_ugt(16, &tx_tag, &dma_tag);
        let bad_dma = s.tseitin_or(gt_tx, lt_tx);
        s.add_clause(&[bad_dma]);

        let st = s.solve(4096);
        accum_stats(r, s);
        if st == 1 {
            let tag = s.read_bv_model(16, &dma_tag);
            r.status = 1;
            r.violated_rule = 4;
            let bad_pa = (tag as u64) << 16;
            r.cex_bad_addr_lo = bad_pa as u32;
            r.cex_bad_addr_hi = (bad_pa >> 32) as u32;
            r.cex_limit_lo = 0x8021_0000;
            r.cex_limit_hi = 0;
            return 1;
        }
        if st != 0 || !s.independent_lrat_verify() {
            all_lrat_ok = false;
        }

        // Re-run Property 2 (Arena Adder) once into preview buffer so UI inspects the richest CNF+LRAT trace
        s.reset();
        let mut rx_p = [0u32; 16];
        let mut pk_p = [0u32; 16];
        s.bv_var(16, &mut rx_p);
        s.bv_var(16, &mut pk_p);
        s.assert_bv_ule_const(16, &rx_p, max_rx_line);
        let mut cl_c = [0u32; 16];
        s.bv_const(16, clamp_lines, &mut cl_c);
        let tb = s.bv_ugt(16, &pk_p, &cl_c);
        let mut ef = [0u32; 16];
        let mut k = 0;
        while k < 16 {
            ef[k] = s.tseitin_ite(tb, cl_c[k], pk_p[k]);
            k += 1;
        }
        let mut en = [0u32; 16];
        let co = s.bv_add(16, &rx_p, &ef, &mut en);
        let mut li = [0u32; 16];
        s.bv_const(16, arena_lines, &mut li);
        let oo = s.bv_ugt(16, &en, &li);
        let ba = s.tseitin_or(co, oo);
        s.add_clause(&[ba]);
        let st_preview = s.solve(8192);
        all_lrat_ok = all_lrat_ok && st_preview == 0 && s.independent_lrat_verify();

        r.status = if all_lrat_ok { 0 } else { 2 };
        r.lrat_verified = if all_lrat_ok { 1 } else { 0 };
        r.status
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn smt_result_ptr() -> u32 {
    core::ptr::addr_of!(RESULT) as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn smt_preview_ptr() -> u32 {
    unsafe { core::ptr::addr_of!(SOLVER.preview) as u32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn smt_preview_len() -> u32 {
    unsafe { SOLVER.preview_len as u32 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn proves_safe_pcbm_with_stage0_lrat_check_and_kills_all_5_mutants() {
        let _g = TEST_LOCK.lock().unwrap();

        // All 5 safety guards enabled (0x1F) -> UNSAT + verified by stage0-lrat-check
        let st = smt_solve_pcbm(262_144, 1500, 1024, 4096, 0x1F);
        assert_eq!(st, 0, "Safe PCBM must prove UNSAT");
        unsafe {
            let r = *core::ptr::addr_of!(RESULT);
            assert_eq!(r.lrat_verified, 1, "Shared stage0-lrat-check verifier must pass");
            assert!(r.num_clauses > 500, "Real CNF bit-blasting expected");
            assert!(r.lrat_steps >= 5, "Real LRAT proof steps expected");
            assert!((*core::ptr::addr_of!(SOLVER)).proof_byte_len > 0);
        }

        // Mutant 1: drop payload clamp -> SAT (rule 1 = ARENA)
        assert_eq!(smt_solve_pcbm(262_144, 1500, 1024, 4096, 0x1E), 1);
        unsafe { assert_eq!((*core::ptr::addr_of!(RESULT)).violated_rule, 1); }

        // Mutant 2: rogue MMIO poke -> SAT (rule 3 = CAP_MMIO)
        assert_eq!(smt_solve_pcbm(262_144, 1500, 1024, 4096, 0x1D), 1);
        unsafe { assert_eq!((*core::ptr::addr_of!(RESULT)).violated_rule, 3); }

        // Mutant 3: DMA ring alias -> SAT (rule 4 = DMA_RING)
        assert_eq!(smt_solve_pcbm(262_144, 1500, 1024, 4096, 0x1B), 1);
        unsafe { assert_eq!((*core::ptr::addr_of!(RESULT)).violated_rule, 4); }

        // Mutant 4: unbounded back-edge -> SAT (rule 5 = WCET)
        assert_eq!(smt_solve_pcbm(262_144, 1500, 1024, 4096, 0x17), 1);
        unsafe { assert_eq!((*core::ptr::addr_of!(RESULT)).violated_rule, 5); }

        // Mutant 5: viewport coordinate wrap -> SAT (rule 2 = FB_MMIO)
        assert_eq!(smt_solve_pcbm(262_144, 1500, 1024, 4096, 0x0F), 1);
        unsafe { assert_eq!((*core::ptr::addr_of!(RESULT)).violated_rule, 2); }
    }

    #[test]
    fn verifies_boundary_slider_configs_and_rejects_tampered_binary_lrat() {
        let _g = TEST_LOCK.lock().unwrap();

        // Boundary safe configurations across UI slider ranges
        for &(arena, pkt, fb, wcet) in &[
            (32_768u32, 256u32, 256u32, 512u32),
            (131_072, 1536, 512, 2048),
            (262_144, 2048, 1024, 16384),
        ] {
            assert_eq!(
                smt_solve_pcbm(arena, pkt, fb, wcet, 0x1F),
                0,
                "config ({arena}, {pkt}, {fb}, {wcet}) must prove UNSAT + stage0-lrat-check"
            );
            unsafe {
                assert_eq!((*core::ptr::addr_of!(RESULT)).lrat_verified, 1);
            }
        }

        // Dynamic overflow: 3072 B clamp exceeds 2048 B tail reserve -> SAT (ARENA)
        assert_eq!(smt_solve_pcbm(262_144, 3072, 1024, 4096, 0x1F), 1);
        unsafe {
            assert_eq!((*core::ptr::addr_of!(RESULT)).violated_rule, 1);
        }

        // Soundness tamper check: corrupting the emitted binary LRAT proof stream
        // MUST cause `stage0-lrat-check` to reject!
        assert_eq!(smt_solve_pcbm(262_144, 1500, 1024, 4096, 0x1F), 0);
        unsafe {
            let s = &*core::ptr::addr_of!(SOLVER);
            assert!(s.independent_lrat_verify(), "untampered proof must pass");
            let buf = &mut *core::ptr::addr_of_mut!(LRAT_PROOF_BYTES);
            buf[0] ^= 0xFF;
            assert!(
                !s.independent_lrat_verify(),
                "corrupted binary LRAT tag must be rejected by stage0-lrat-check"
            );
        }
    }
}
