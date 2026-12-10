//! High-performance CDCL SAT solver with true 2-Watched Literals (`2WL`) BCP
//! (with blocker literals), 1-UIP conflict analysis + recursive clause minimization,
//! non-chronological backjumping, VSIDS binary max-heap, phase saving, Luby restarts,
//! learned-clause DB reduction, and exact native LRAT proof recording.

use stage0_lrat_check::StepKind;

/// Internal literal encoding: `(var << 1) | neg_bit` where `var` is 0-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lit(pub u32);

impl Lit {
    #[inline]
    pub const fn new(var: usize, neg: bool) -> Self {
        Self(((var as u32) << 1) | (neg as u32))
    }

    #[inline]
    pub const fn from_dimacs(lit: i32) -> Self {
        debug_assert!(lit != 0);
        let var = lit.unsigned_abs() - 1;
        Self((var << 1) | ((lit < 0) as u32))
    }

    #[inline]
    pub const fn to_dimacs(self) -> i32 {
        let v = ((self.0 >> 1) + 1) as i32;
        if (self.0 & 1) != 0 { -v } else { v }
    }

    #[inline]
    pub const fn var(self) -> usize {
        (self.0 >> 1) as usize
    }

    #[inline]
    pub const fn is_neg(self) -> bool {
        (self.0 & 1) != 0
    }

    #[inline]
    pub const fn neg(self) -> Self {
        Self(self.0 ^ 1)
    }
}

const NO_REASON: u32 = u32::MAX;
const NOT_IN_HEAP: usize = usize::MAX;

#[derive(Debug, Clone, Copy)]
struct Watch {
    clause: u32,
    blocker: Lit,
}

#[derive(Debug, Clone)]
struct Clause {
    id: u32,
    start: usize,
    len: u32,
    learned: bool,
    lbd: u32,
    activity: f32,
    deleted: bool,
}

/// Owned LRAT step exported from [`CdclSolver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedLratStep {
    Add {
        id: u32,
        lits: Vec<i32>,
        hints: Vec<u32>,
    },
    Delete {
        ids: Vec<u32>,
    },
}

impl OwnedLratStep {
    #[inline]
    pub fn as_step_kind(&self) -> StepKind<'_> {
        match self {
            OwnedLratStep::Add { id, lits, hints } => StepKind::Add {
                id: *id,
                lits,
                hints,
            },
            OwnedLratStep::Delete { ids } => StepKind::Delete { ids },
        }
    }
}

#[derive(Debug, Clone)]
enum RawProofStep {
    Add {
        internal_id: u32,
        lits: Vec<i32>,
        hint_internal_ids: Vec<u32>,
    },
    Delete {
        internal_ids: Vec<u32>,
    },
}

/// Raw LRAT proof exported upon UNSAT, with contiguous original clause IDs `1..=M`
/// and strictly monotonic derived step IDs `M+1..`.
#[derive(Debug, Clone)]
pub struct RawLratProof {
    pub num_vars: u32,
    pub orig_clauses: Vec<Vec<i32>>,
    pub steps: Vec<OwnedLratStep>,
}

/// Solver telemetry counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CdclStats {
    pub decisions: u64,
    pub propagations: u64,
    pub conflicts: u64,
    pub learned_clauses: u64,
    pub deleted_clauses: u64,
    pub restarts: u64,
}

/// Result of calling [`CdclSolver::solve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SatStatus {
    Sat,
    Unsat,
}

/// Binary max-heap keyed by VSIDS variable activity.
#[derive(Debug, Default)]
struct VarHeap {
    heap: Vec<usize>,
    pos: Vec<usize>,
}

impl VarHeap {
    fn ensure_vars(&mut self, num_vars: usize, activity: &[f64]) {
        let old = self.pos.len();
        if num_vars > old {
            self.pos.resize(num_vars, NOT_IN_HEAP);
            for v in old..num_vars {
                self.insert(v, activity);
            }
        }
    }

    #[inline]
    fn insert(&mut self, v: usize, activity: &[f64]) {
        if self.pos[v] == NOT_IN_HEAP {
            let idx = self.heap.len();
            self.heap.push(v);
            self.pos[v] = idx;
            self.sift_up(idx, activity);
        }
    }

    #[inline]
    fn on_activity_increase(&mut self, v: usize, activity: &[f64]) {
        let idx = self.pos[v];
        if idx != NOT_IN_HEAP {
            self.sift_up(idx, activity);
        }
    }

    fn pop_max(&mut self, activity: &[f64]) -> Option<usize> {
        let top = *self.heap.first()?;
        self.pos[top] = NOT_IN_HEAP;
        let last = self.heap.pop().unwrap();
        if !self.heap.is_empty() {
            self.heap[0] = last;
            self.pos[last] = 0;
            self.sift_down(0, activity);
        }
        Some(top)
    }

    fn sift_up(&mut self, mut idx: usize, activity: &[f64]) {
        let v = self.heap[idx];
        let act = activity[v];
        while idx > 0 {
            let parent = (idx - 1) >> 1;
            let pv = self.heap[parent];
            if activity[pv] >= act {
                break;
            }
            self.heap[idx] = pv;
            self.pos[pv] = idx;
            idx = parent;
        }
        self.heap[idx] = v;
        self.pos[v] = idx;
    }

    fn sift_down(&mut self, mut idx: usize, activity: &[f64]) {
        let len = self.heap.len();
        let v = self.heap[idx];
        let act = activity[v];
        loop {
            let left = (idx << 1) + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let best = if right < len && activity[self.heap[right]] > activity[self.heap[left]] {
                right
            } else {
                left
            };
            let bv = self.heap[best];
            if act >= activity[bv] {
                break;
            }
            self.heap[idx] = bv;
            self.pos[bv] = idx;
            idx = best;
        }
        self.heap[idx] = v;
        self.pos[v] = idx;
    }
}

/// 0-based Luby sequence: 1, 1, 2, 1, 1, 2, 4, 1, 1, 2, 1, 1, 2, 4, 8, ...
#[inline]
fn luby(mut x: u64) -> u64 {
    let mut size = 1u64;
    let mut seq = 0u32;
    while size < x + 1 {
        seq += 1;
        size = 2 * size + 1;
    }
    while size - 1 != x {
        size = (size - 1) >> 1;
        seq -= 1;
        x %= size;
    }
    1u64 << seq
}

/// Incremental CDCL SAT solver with native exact LRAT proof recording.
pub struct CdclSolver {
    num_vars: usize,
    lit_pool: Vec<Lit>,
    clauses: Vec<Clause>,
    watches: Vec<Vec<Watch>>,

    // Assignment state: 0 = UNDEF, 1 = TRUE, -1 = FALSE
    assigns: Vec<i8>,
    level: Vec<u32>,
    reason: Vec<u32>,
    trail: Vec<Lit>,
    trail_lim: Vec<usize>,
    trail_pos: Vec<u32>,
    qhead: usize,

    // Decision heuristics (VSIDS + phase saving + Luby restarts)
    activity: Vec<f64>,
    var_inc: f64,
    saved_phase: Vec<bool>,
    heap: VarHeap,
    clause_inc: f32,
    luby_index: u64,
    next_reduce_threshold: usize,
    active_learned: usize,

    // Conflict analysis scratch buffers
    seen: Vec<bool>,
    in_resolved: Vec<bool>,
    min_mark: Vec<u8>,
    level_stamp: Vec<u32>,
    level_epoch: u32,

    // LRAT proof recording
    next_clause_id: u32,
    orig_clauses_record: Vec<(u32, Vec<i32>)>,
    raw_proof: Vec<RawProofStep>,

    unsat: bool,
    stats: CdclStats,
}

impl Default for CdclSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl CdclSolver {
    pub fn new() -> Self {
        Self {
            num_vars: 0,
            lit_pool: Vec::new(),
            clauses: Vec::new(),
            watches: Vec::new(),
            assigns: Vec::new(),
            level: Vec::new(),
            reason: Vec::new(),
            trail: Vec::new(),
            trail_lim: Vec::new(),
            trail_pos: Vec::new(),
            qhead: 0,
            activity: Vec::new(),
            var_inc: 1.0,
            saved_phase: Vec::new(),
            heap: VarHeap::default(),
            clause_inc: 1.0,
            luby_index: 0,
            next_reduce_threshold: 2_000,
            active_learned: 0,
            seen: Vec::new(),
            in_resolved: Vec::new(),
            min_mark: Vec::new(),
            level_stamp: Vec::new(),
            level_epoch: 0,
            next_clause_id: 1,
            orig_clauses_record: Vec::new(),
            raw_proof: Vec::new(),
            unsat: false,
            stats: CdclStats::default(),
        }
    }

    /// Ensures at least `n` variables (`0..n`, DIMACS `1..=n`) exist.
    pub fn ensure_vars(&mut self, n: usize) {
        if n <= self.num_vars {
            return;
        }
        self.num_vars = n;
        self.assigns.resize(n, 0);
        self.level.resize(n, 0);
        self.reason.resize(n, NO_REASON);
        self.trail_pos.resize(n, 0);
        self.activity.resize(n, 0.0);
        self.saved_phase.resize(n, false);
        self.watches.resize_with(n * 2, Vec::new);
        self.seen.resize(n, false);
        self.in_resolved.resize(n, false);
        self.min_mark.resize(n, 0);
        self.level_stamp.resize(n + 1, 0);
        self.heap.ensure_vars(n, &self.activity);
    }

    #[inline]
    pub fn num_vars(&self) -> usize {
        self.num_vars
    }

    #[inline]
    pub fn num_orig_clauses(&self) -> usize {
        self.orig_clauses_record.len()
    }

    #[inline]
    pub fn stats(&self) -> CdclStats {
        self.stats
    }

    #[inline]
    pub fn is_unsat(&self) -> bool {
        self.unsat
    }

    /// Reads the truth assignment of 1-based DIMACS variable `var` after `Sat`.
    #[inline]
    pub fn var_value_dimacs(&self, var: u32) -> bool {
        let idx = (var - 1) as usize;
        idx < self.assigns.len() && self.assigns[idx] == 1
    }

    #[inline]
    fn decision_level(&self) -> u32 {
        self.trail_lim.len() as u32
    }

    #[inline]
    fn lit_val(&self, lit: Lit) -> i8 {
        let a = self.assigns[lit.var()];
        if lit.is_neg() { -a } else { a }
    }

    #[inline]
    fn enqueue(&mut self, lit: Lit, reason: u32) {
        let v = lit.var();
        debug_assert_eq!(self.assigns[v], 0);
        self.assigns[v] = if lit.is_neg() { -1 } else { 1 };
        self.level[v] = self.decision_level();
        self.reason[v] = reason;
        self.trail_pos[v] = self.trail.len() as u32;
        self.trail.push(lit);
    }

    /// Backtracks to `target_level`, saving phases and reinserting variables into VSIDS heap.
    pub fn backtrack(&mut self, target_level: u32) {
        let target = target_level as usize;
        if self.trail_lim.len() <= target {
            return;
        }
        let cut = self.trail_lim[target];
        while self.trail.len() > cut {
            let lit = self.trail.pop().unwrap();
            let v = lit.var();
            self.saved_phase[v] = !lit.is_neg();
            self.assigns[v] = 0;
            self.reason[v] = NO_REASON;
            self.heap.insert(v, &self.activity);
        }
        self.trail_lim.truncate(target);
        self.qhead = self.trail.len();
    }

    fn alloc_clause(&mut self, lits: &[Lit], learned: bool, lbd: u32) -> (u32, u32) {
        let cid = self.next_clause_id;
        self.next_clause_id += 1;
        let start = self.lit_pool.len();
        self.lit_pool.extend_from_slice(lits);
        let idx = self.clauses.len() as u32;
        self.clauses.push(Clause {
            id: cid,
            start,
            len: lits.len() as u32,
            learned,
            lbd,
            activity: 0.0,
            deleted: false,
        });
        (idx, cid)
    }

    #[inline]
    fn attach_watch(&mut self, clause_idx: u32) {
        let start = self.clauses[clause_idx as usize].start;
        let l0 = self.lit_pool[start];
        let l1 = self.lit_pool[start + 1];
        self.watches[l0.0 as usize].push(Watch {
            clause: clause_idx,
            blocker: l1,
        });
        self.watches[l1.0 as usize].push(Watch {
            clause: clause_idx,
            blocker: l0,
        });
    }

    /// Adds an original DIMACS clause (1-based signed literals) and returns its internal clause ID.
    ///
    /// Automatically resets to decision level 0 so incremental theory lemmas can be added
    /// between calls to [`Self::solve`].
    pub fn add_clause_dimacs(&mut self, dimacs_lits: &[i32]) -> u32 {
        self.backtrack(0);

        let mut max_var = self.num_vars;
        for &d in dimacs_lits {
            debug_assert!(d != 0);
            max_var = max_var.max(d.unsigned_abs() as usize);
        }
        self.ensure_vars(max_var);

        if self.unsat {
            // Already proved UNSAT; record ID cleanly without disturbing proof.
            let cid = self.next_clause_id;
            self.next_clause_id += 1;
            self.orig_clauses_record.push((cid, dimacs_lits.to_vec()));
            return cid;
        }

        // Deduplicate & detect tautology while preserving exact raw literals for LRAT.
        let mut work: Vec<Lit> = Vec::with_capacity(dimacs_lits.len());
        let mut tautology = false;
        for &d in dimacs_lits {
            let l = Lit::from_dimacs(d);
            if work.contains(&l.neg()) {
                tautology = true;
                break;
            }
            if !work.contains(&l) {
                work.push(l);
            }
        }

        if tautology {
            let cid = self.next_clause_id;
            self.next_clause_id += 1;
            self.orig_clauses_record.push((cid, dimacs_lits.to_vec()));
            return cid;
        }

        let (cidx, cid) = self.alloc_clause(&work, false, 0);
        self.orig_clauses_record.push((cid, dimacs_lits.to_vec()));

        if work.is_empty() {
            self.analyze_root_conflict(cidx);
            return cid;
        }

        if work.len() == 1 {
            let u = work[0];
            match self.lit_val(u) {
                1 => {}
                -1 => self.analyze_root_conflict(cidx),
                _ => {
                    self.enqueue(u, cidx);
                    self.propagate_root();
                }
            }
            return cid;
        }

        // Check status at level 0 while preserving all literals for exact LRAT hints.
        let start = self.clauses[cidx as usize].start;
        let len = work.len();
        let mut undef_count = 0usize;
        let mut first_undef = 0usize;
        let mut second_undef = 0usize;
        for i in 0..len {
            match self.lit_val(self.lit_pool[start + i]) {
                1 => {
                    // Permanently satisfied at level 0; no watches needed.
                    return cid;
                }
                0 => {
                    if undef_count == 0 {
                        first_undef = i;
                    } else if undef_count == 1 {
                        second_undef = i;
                    }
                    undef_count += 1;
                }
                _ => {}
            }
        }

        match undef_count {
            0 => {
                // All literals are already FALSE at level 0 -> immediate root conflict!
                self.analyze_root_conflict(cidx);
            }
            1 => {
                self.lit_pool.swap(start, start + first_undef);
                let unit_lit = self.lit_pool[start];
                self.enqueue(unit_lit, cidx);
                self.propagate_root();
            }
            _ => {
                // Place two UNDEF literals into watched positions [0] and [1].
                self.lit_pool.swap(start, start + first_undef);
                let second_pos = if second_undef == 0 {
                    first_undef
                } else {
                    second_undef
                };
                self.lit_pool.swap(start + 1, start + second_pos);
                self.attach_watch(cidx);
            }
        }
        cid
    }

    fn propagate_root(&mut self) {
        if let Some(confl) = self.propagate() {
            self.analyze_root_conflict(confl);
        }
    }

    /// True 2-Watched Literals (`2WL`) Boolean Constraint Propagation with blocker literals.
    fn propagate(&mut self) -> Option<u32> {
        let mut conflict: Option<u32> = None;

        while self.qhead < self.trail.len() {
            let prop_lit = self.trail[self.qhead];
            self.qhead += 1;
            self.stats.propagations += 1;

            // Clauses watching `false_lit = !prop_lit` just lost a watched literal.
            let false_lit = prop_lit.neg();
            let watch_idx = false_lit.0 as usize;
            let mut ws = std::mem::take(&mut self.watches[watch_idx]);

            let mut i = 0usize;
            let mut j = 0usize;
            let ws_len = ws.len();

            while i < ws_len {
                let w = ws[i];
                i += 1;

                // Fast blocker check: skip clause completely without reading lit_pool!
                if self.lit_val(w.blocker) == 1 {
                    ws[j] = w;
                    j += 1;
                    continue;
                }

                let cidx = w.clause as usize;
                let start = self.clauses[cidx].start;
                let len = self.clauses[cidx].len as usize;

                // Ensure `false_lit` sits at position 1.
                if self.lit_pool[start] == false_lit {
                    self.lit_pool.swap(start, start + 1);
                }
                let first = self.lit_pool[start];
                let new_watch = Watch {
                    clause: w.clause,
                    blocker: first,
                };

                if self.lit_val(first) == 1 {
                    ws[j] = new_watch;
                    j += 1;
                    continue;
                }

                // Scan for a non-FALSE replacement literal in `2..len`.
                let mut found_replacement = false;
                for k in 2..len {
                    let cand = self.lit_pool[start + k];
                    if self.lit_val(cand) != -1 {
                        self.lit_pool.swap(start + 1, start + k);
                        self.watches[cand.0 as usize].push(Watch {
                            clause: w.clause,
                            blocker: first,
                        });
                        found_replacement = true;
                        break;
                    }
                }
                if found_replacement {
                    continue;
                }

                // No replacement found: keep watch on `false_lit`.
                ws[j] = new_watch;
                j += 1;

                if self.lit_val(first) == -1 {
                    // Conflict! Preserve remaining untouched watches and abort BCP.
                    conflict = Some(w.clause);
                    self.qhead = self.trail.len();
                    while i < ws_len {
                        ws[j] = ws[i];
                        j += 1;
                        i += 1;
                    }
                    break;
                } else {
                    // Unit propagation!
                    self.enqueue(first, w.clause);
                }
            }

            ws.truncate(j);
            self.watches[watch_idx] = ws;

            if conflict.is_some() {
                break;
            }
        }

        conflict
    }

    #[inline]
    fn bump_var_activity(&mut self, v: usize) {
        self.activity[v] += self.var_inc;
        if self.activity[v] > 1e100 {
            for a in &mut self.activity {
                *a *= 1e-100;
            }
            self.var_inc *= 1e-100;
        }
        self.heap.on_activity_increase(v, &self.activity);
    }

    #[inline]
    fn decay_var_activity(&mut self) {
        self.var_inc /= 0.95;
    }

    #[inline]
    fn bump_clause_activity(&mut self, cidx: usize) {
        if !self.clauses[cidx].learned {
            return;
        }
        self.clauses[cidx].activity += self.clause_inc;
        if self.clauses[cidx].activity > 1e20 {
            for c in &mut self.clauses {
                if c.learned {
                    c.activity *= 1e-20;
                }
            }
            self.clause_inc *= 1e-20;
        }
    }

    #[inline]
    fn decay_clause_activity(&mut self) {
        self.clause_inc /= 0.999;
    }

    fn compute_lbd(&mut self, lits: &[Lit]) -> u32 {
        self.level_epoch = self.level_epoch.wrapping_add(1);
        if self.level_epoch == 0 {
            self.level_stamp.fill(0);
            self.level_epoch = 1;
        }
        let mut lbd = 0u32;
        for &l in lits {
            let lv = self.level[l.var()] as usize;
            if self.level_stamp[lv] != self.level_epoch {
                self.level_stamp[lv] = self.level_epoch;
                lbd += 1;
            }
        }
        lbd
    }

    /// Recursively checks whether variable `v` (assigned at level > 0) is implied by
    /// `learned` (`min_mark == 1`), already-proved redundant vars (`min_mark == 2`), and level-0 vars.
    fn check_redundant_dfs(
        &mut self,
        v: usize,
        temp_resolved: &mut Vec<usize>,
        temp_l0: &mut Vec<usize>,
        clear_min: &mut Vec<usize>,
    ) -> bool {
        let r = self.reason[v];
        if r == NO_REASON {
            self.min_mark[v] = 3;
            clear_min.push(v);
            return false;
        }
        let start = self.clauses[r as usize].start;
        let len = self.clauses[r as usize].len as usize;
        for k in 0..len {
            let qv = self.lit_pool[start + k].var();
            if qv == v {
                continue;
            }
            if self.level[qv] == 0 {
                temp_l0.push(qv);
                continue;
            }
            match self.min_mark[qv] {
                1 | 2 => continue,
                3 => return false,
                _ => {
                    if self.reason[qv] == NO_REASON {
                        self.min_mark[qv] = 3;
                        clear_min.push(qv);
                        return false;
                    }
                    if !self.check_redundant_dfs(qv, temp_resolved, temp_l0, clear_min) {
                        self.min_mark[qv] = 3;
                        clear_min.push(qv);
                        return false;
                    }
                    self.min_mark[qv] = 2;
                    temp_resolved.push(qv);
                }
            }
        }
        true
    }

    /// Closes `level0_vars` transitively along level-0 reason chains into `resolved_vars`.
    fn close_level0_reasons(
        &mut self,
        level0_vars: &mut Vec<usize>,
        resolved_vars: &mut Vec<usize>,
    ) {
        while let Some(v) = level0_vars.pop() {
            if self.in_resolved[v] {
                continue;
            }
            self.in_resolved[v] = true;
            resolved_vars.push(v);
            let r = self.reason[v];
            debug_assert!(r != NO_REASON, "level-0 variable must have a reason clause");
            let start = self.clauses[r as usize].start;
            let len = self.clauses[r as usize].len as usize;
            for k in 0..len {
                let qv = self.lit_pool[start + k].var();
                if qv != v && !self.in_resolved[qv] {
                    debug_assert_eq!(self.level[qv], 0);
                    level0_vars.push(qv);
                }
            }
        }
    }

    /// Analyzes a root-level (level 0) conflict and emits the exact LRAT empty-clause step `□`.
    fn analyze_root_conflict(&mut self, conflict_cidx: u32) {
        let mut level0_vars: Vec<usize> = Vec::new();
        let mut resolved_vars: Vec<usize> = Vec::new();

        let start = self.clauses[conflict_cidx as usize].start;
        let len = self.clauses[conflict_cidx as usize].len as usize;
        for k in 0..len {
            let v = self.lit_pool[start + k].var();
            level0_vars.push(v);
        }

        self.close_level0_reasons(&mut level0_vars, &mut resolved_vars);

        // Sort resolved variables by strictly increasing trail position so hints are exact RUP order.
        resolved_vars.sort_unstable_by_key(|&v| self.trail_pos[v]);
        let mut hints: Vec<u32> = Vec::with_capacity(resolved_vars.len() + 1);
        for &v in &resolved_vars {
            self.in_resolved[v] = false;
            hints.push(self.clauses[self.reason[v] as usize].id);
        }
        hints.push(self.clauses[conflict_cidx as usize].id);

        let empty_id = self.next_clause_id;
        self.next_clause_id += 1;
        self.raw_proof.push(RawProofStep::Add {
            internal_id: empty_id,
            lits: Vec::new(),
            hint_internal_ids: hints,
        });
        self.unsat = true;
    }

    /// Performs 1-UIP conflict analysis with recursive clause minimization and records
    /// the exact forward-trail-ordered LRAT RUP hints.
    ///
    /// Returns `(learned_lits, backjump_level, lbd, hint_internal_ids)`.
    fn analyze(&mut self, mut confl_cidx: u32) -> (Vec<Lit>, u32, u32, Vec<u32>) {
        let cur_level = self.decision_level();
        debug_assert!(cur_level > 0);

        let mut learned: Vec<Lit> = vec![Lit(0)]; // slot 0 reserved for 1-UIP
        let mut seen_list: Vec<usize> = Vec::new();
        let mut resolved_vars: Vec<usize> = Vec::new();
        let mut level0_vars: Vec<usize> = Vec::new();

        let orig_conflict_cidx = confl_cidx;
        let mut path_c: u32 = 0;
        let mut p_var: Option<usize> = None;
        let mut trail_idx = self.trail.len();

        // Step 1: 1-UIP resolution backwards along current decision level.
        loop {
            self.bump_clause_activity(confl_cidx as usize);
            let start = self.clauses[confl_cidx as usize].start;
            let len = self.clauses[confl_cidx as usize].len as usize;

            for k in 0..len {
                let q = self.lit_pool[start + k];
                let qv = q.var();
                if Some(qv) == p_var {
                    continue;
                }
                if !self.seen[qv] {
                    self.seen[qv] = true;
                    seen_list.push(qv);
                    self.bump_var_activity(qv);
                    let lv = self.level[qv];
                    if lv == cur_level {
                        path_c += 1;
                    } else if lv > 0 {
                        learned.push(q);
                    } else {
                        level0_vars.push(qv);
                    }
                }
            }

            // Walk backwards to most recently assigned seen literal at `cur_level`.
            loop {
                trail_idx -= 1;
                let tv = self.trail[trail_idx].var();
                if self.seen[tv] {
                    break;
                }
            }
            let next_p = self.trail[trail_idx];
            let next_v = next_p.var();
            path_c -= 1;
            if path_c == 0 {
                learned[0] = next_p.neg();
                break;
            }
            p_var = Some(next_v);
            self.in_resolved[next_v] = true;
            resolved_vars.push(next_v);
            confl_cidx = self.reason[next_v];
            debug_assert!(confl_cidx != NO_REASON);
        }

        // Step 2: Recursive clause minimization with exact hint tracking.
        let mut clear_min: Vec<usize> = Vec::with_capacity(learned.len() * 2);
        for &l in &learned {
            let v = l.var();
            self.min_mark[v] = 1;
            clear_min.push(v);
        }

        let mut write_idx = 1usize;
        let mut temp_resolved: Vec<usize> = Vec::new();
        let mut temp_l0: Vec<usize> = Vec::new();
        for read_idx in 1..learned.len() {
            let lit = learned[read_idx];
            let v = lit.var();
            temp_resolved.clear();
            temp_l0.clear();
            if self.reason[v] != NO_REASON
                && self.check_redundant_dfs(v, &mut temp_resolved, &mut temp_l0, &mut clear_min)
            {
                // Literal is redundant: remove from `learned` and record all used reasons!
                self.min_mark[v] = 2;
                if !self.in_resolved[v] {
                    self.in_resolved[v] = true;
                    resolved_vars.push(v);
                }
                for &u in &temp_resolved {
                    clear_min.push(u);
                    if !self.in_resolved[u] {
                        self.in_resolved[u] = true;
                        resolved_vars.push(u);
                    }
                }
                level0_vars.extend_from_slice(&temp_l0);
            } else {
                // Roll back tentative marks from failed minimization attempt.
                for &u in &temp_resolved {
                    self.min_mark[u] = 0;
                }
                learned[write_idx] = lit;
                write_idx += 1;
            }
        }
        learned.truncate(write_idx);

        for &v in &clear_min {
            self.min_mark[v] = 0;
        }
        for &v in &seen_list {
            self.seen[v] = false;
        }

        // Step 3: Close all encountered level-0 reasons transitively.
        self.close_level0_reasons(&mut level0_vars, &mut resolved_vars);

        // Step 4: Sort resolved variables by strictly ascending trail position for exact LRAT hints.
        resolved_vars.sort_unstable_by_key(|&v| self.trail_pos[v]);
        let mut hints: Vec<u32> = Vec::with_capacity(resolved_vars.len() + 1);
        for &v in &resolved_vars {
            self.in_resolved[v] = false;
            hints.push(self.clauses[self.reason[v] as usize].id);
        }
        hints.push(self.clauses[orig_conflict_cidx as usize].id);

        // Step 5: Compute backjump level and place highest other-level literal at `learned[1]`.
        let bt_level = if learned.len() == 1 {
            0
        } else {
            let mut best = 1usize;
            let mut best_lv = self.level[learned[1].var()];
            for i in 2..learned.len() {
                let lv = self.level[learned[i].var()];
                if lv > best_lv {
                    best_lv = lv;
                    best = i;
                }
            }
            learned.swap(1, best);
            best_lv
        };

        let lbd = self.compute_lbd(&learned);
        (learned, bt_level, lbd, hints)
    }

    /// Garbage-collects low-quality learned clauses at decision level 0 and emits LRAT `Delete`.
    fn reduce_db(&mut self) {
        debug_assert_eq!(self.decision_level(), 0);

        // Mark all clauses currently locked as level-0 reasons.
        let mut locked = vec![false; self.clauses.len()];
        for &lit in &self.trail {
            let r = self.reason[lit.var()];
            if r != NO_REASON {
                locked[r as usize] = true;
            }
        }

        let mut candidates: Vec<usize> = Vec::new();
        for (idx, c) in self.clauses.iter().enumerate() {
            if c.learned && !c.deleted && !locked[idx] && c.len > 2 && c.lbd > 2 {
                candidates.push(idx);
            }
        }
        if candidates.len() < 64 {
            self.next_reduce_threshold += 500;
            return;
        }

        // Delete the worst half (highest LBD, then lowest clause activity).
        candidates.sort_unstable_by(|&a, &b| {
            self.clauses[b]
                .lbd
                .cmp(&self.clauses[a].lbd)
                .then_with(|| {
                    self.clauses[a]
                        .activity
                        .total_cmp(&self.clauses[b].activity)
                })
        });

        let to_delete = candidates.len() / 2;
        let mut del_ids: Vec<u32> = Vec::with_capacity(to_delete);
        for &idx in &candidates[..to_delete] {
            self.clauses[idx].deleted = true;
            del_ids.push(self.clauses[idx].id);
        }
        self.active_learned = self.active_learned.saturating_sub(to_delete);
        self.stats.deleted_clauses += to_delete as u64;

        // Sweep deleted clauses from watch lists in one linear pass.
        let clauses = &self.clauses;
        for ws in &mut self.watches {
            ws.retain(|w| !clauses[w.clause as usize].deleted);
        }

        if !del_ids.is_empty() {
            self.raw_proof.push(RawProofStep::Delete {
                internal_ids: del_ids,
            });
        }
        self.next_reduce_threshold = (self.active_learned + 1_000).max(self.next_reduce_threshold + 500);
    }

    fn pick_branch_lit(&mut self) -> Option<Lit> {
        while let Some(v) = self.heap.pop_max(&self.activity) {
            if self.assigns[v] == 0 {
                // Phase saving: reuse last polarity assigned to `v`.
                let neg = !self.saved_phase[v];
                return Some(Lit::new(v, neg));
            }
        }
        None
    }

    /// Runs the CDCL search loop until either `Sat` or `Unsat` (with exact LRAT proof).
    pub fn solve(&mut self) -> SatStatus {
        if self.unsat {
            return SatStatus::Unsat;
        }

        let restart_base: u64 = 100;
        let mut conflicts_since_restart: u64 = 0;
        let mut restart_limit = luby(self.luby_index) * restart_base;

        loop {
            if let Some(confl) = self.propagate() {
                self.stats.conflicts += 1;
                conflicts_since_restart += 1;

                if self.decision_level() == 0 {
                    self.analyze_root_conflict(confl);
                    return SatStatus::Unsat;
                }

                let (learned, bt_level, lbd, hints) = self.analyze(confl);
                self.backtrack(bt_level);

                let dimacs_lits: Vec<i32> = learned.iter().map(|l| l.to_dimacs()).collect();
                let (cidx, cid) = self.alloc_clause(&learned, true, lbd);
                self.raw_proof.push(RawProofStep::Add {
                    internal_id: cid,
                    lits: dimacs_lits,
                    hint_internal_ids: hints,
                });
                self.stats.learned_clauses += 1;
                self.active_learned += 1;

                if learned.len() > 1 {
                    self.attach_watch(cidx);
                }
                self.enqueue(learned[0], cidx);

                self.decay_var_activity();
                self.decay_clause_activity();
            } else {
                // Luby restart check
                if conflicts_since_restart >= restart_limit {
                    self.backtrack(0);
                    self.stats.restarts += 1;
                    self.luby_index += 1;
                    conflicts_since_restart = 0;
                    restart_limit = luby(self.luby_index) * restart_base;

                    if self.active_learned >= self.next_reduce_threshold {
                        self.reduce_db();
                    }
                    continue;
                }

                match self.pick_branch_lit() {
                    Some(dec_lit) => {
                        self.stats.decisions += 1;
                        self.trail_lim.push(self.trail.len());
                        self.enqueue(dec_lit, NO_REASON);
                    }
                    None => {
                        return SatStatus::Sat;
                    }
                }
            }
        }
    }

    /// Exports the contiguous, remapped LRAT proof certificate after [`SatStatus::Unsat`].
    ///
    /// Remaps interleaved incremental original/learned clause IDs into standard LRAT form:
    /// original clauses `1..=M`, followed by strictly monotonic derived steps `M+1..`.
    pub fn export_lrat_proof(&self) -> RawLratProof {
        assert!(self.unsat, "cannot export LRAT proof before UNSAT is derived");

        let max_internal = self.next_clause_id as usize;
        let mut id_map = vec![0u32; max_internal];
        let mut next_id = 1u32;

        let mut orig_clauses = Vec::with_capacity(self.orig_clauses_record.len());
        for (internal_id, lits) in &self.orig_clauses_record {
            id_map[*internal_id as usize] = next_id;
            next_id += 1;
            orig_clauses.push(lits.clone());
        }

        let mut steps = Vec::with_capacity(self.raw_proof.len());
        for raw in &self.raw_proof {
            match raw {
                RawProofStep::Add {
                    internal_id,
                    lits,
                    hint_internal_ids,
                } => {
                    let new_id = next_id;
                    next_id += 1;
                    id_map[*internal_id as usize] = new_id;
                    let hints = hint_internal_ids
                        .iter()
                        .map(|&h| {
                            let mapped = id_map[h as usize];
                            debug_assert!(mapped > 0, "unmapped hint internal id {h}");
                            mapped
                        })
                        .collect();
                    steps.push(OwnedLratStep::Add {
                        id: new_id,
                        lits: lits.clone(),
                        hints,
                    });
                }
                RawProofStep::Delete { internal_ids } => {
                    let ids = internal_ids
                        .iter()
                        .map(|&d| {
                            let mapped = id_map[d as usize];
                            debug_assert!(mapped > 0, "unmapped delete internal id {d}");
                            mapped
                        })
                        .collect();
                    steps.push(OwnedLratStep::Delete { ids });
                }
            }
        }

        RawLratProof {
            num_vars: self.num_vars as u32,
            orig_clauses,
            steps,
        }
    }
}
