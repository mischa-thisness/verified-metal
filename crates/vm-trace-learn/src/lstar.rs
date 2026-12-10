//! Genuine Angluin $L^*$ Active Mealy Machine Learner with Rivest-Schapire
//! counterexample decomposition and W-Method + randomized bounded equivalence checking.
//!
//! Zero external crates (`std` only).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

/// Black-box deterministic Mealy machine oracle interface.
pub trait MealyOracle<I, O> {
    /// Resets the hardware/peripheral oracle to its deterministic initial state $q_0$.
    fn reset(&mut self);

    /// Applies a single input symbol and returns the immediate Mealy transition output.
    fn step(&mut self, input: I) -> O;

    /// Executes a complete membership query word from $q_0$, returning one output per input.
    fn query(&mut self, word: &[I]) -> Vec<O>
    where
        I: Clone,
    {
        self.reset();
        let mut outputs = Vec::with_capacity(word.len());
        for sym in word {
            outputs.push(self.step(sym.clone()));
        }
        outputs
    }
}

/// Learned deterministic Mealy machine $\mathcal{H} = (Q, q_0, \Sigma, \Omega, \delta, \lambda)$.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MealyMachine<I, O> {
    alphabet: Vec<I>,
    /// Canonical access prefix $s \in S$ reaching each state `0..num_states`.
    states: Vec<Vec<I>>,
    initial_state: usize,
    /// Transition table indexed by `[state_id][input_idx] -> (next_state, output)`.
    transitions: Vec<Vec<(usize, O)>>,
}

impl<I, O> MealyMachine<I, O>
where
    I: Clone + Ord,
    O: Clone + Ord,
{
    /// Returns the number of states $|Q|$.
    #[inline]
    pub fn num_states(&self) -> usize {
        self.states.len()
    }

    /// Returns the initial state index $q_0$.
    #[inline]
    pub fn initial_state(&self) -> usize {
        self.initial_state
    }

    /// Returns the input alphabet $\Sigma$.
    #[inline]
    pub fn alphabet(&self) -> &[I] {
        &self.alphabet
    }

    /// Returns the canonical access word $s \in \Sigma^*$ reaching `state`.
    #[inline]
    pub fn access_prefix(&self, state: usize) -> &[I] {
        &self.states[state]
    }

    /// Returns all outgoing transitions `(next_state, output)` from `state` aligned with `alphabet()`.
    #[inline]
    pub fn transitions_from(&self, state: usize) -> &[(usize, O)] {
        &self.transitions[state]
    }

    /// Performs a single transition step from `state` on `input`.
    pub fn step(&self, state: usize, input: &I) -> Option<(usize, O)> {
        let idx = self.alphabet.iter().position(|a| a == input)?;
        self.transitions
            .get(state)
            .and_then(|row| row.get(idx))
            .cloned()
    }

    /// Runs `word` starting from $q_0$ and returns the output sequence.
    pub fn run(&self, word: &[I]) -> Vec<O> {
        let mut cur = self.initial_state;
        let mut out = Vec::with_capacity(word.len());
        for sym in word {
            let (next, o) = self
                .step(cur, sym)
                .expect("input symbol must belong to MealyMachine alphabet");
            out.push(o);
            cur = next;
        }
        out
    }

    /// Returns the state index reached by running `word` from $q_0$.
    pub fn reach_state(&self, word: &[I]) -> usize {
        let mut cur = self.initial_state;
        for sym in word {
            let (next, _) = self
                .step(cur, sym)
                .expect("input symbol must belong to MealyMachine alphabet");
            cur = next;
        }
        cur
    }

    /// Independently verifies minimality via Moore partition refinement.
    ///
    /// Returns `true` iff every pair of distinct states in $Q$ is behaviorally distinguishable.
    pub fn is_minimal(&self) -> bool {
        let n = self.states.len();
        if n <= 1 {
            return true;
        }
        let mut classes = vec![0usize; n];
        let mut num_classes = 1usize;

        loop {
            let mut sig_to_class: BTreeMap<(usize, Vec<(O, usize)>), usize> = BTreeMap::new();
            let mut next_classes = vec![0usize; n];
            let mut next_count = 0usize;

            for s in 0..n {
                let row: Vec<(O, usize)> = self.transitions[s]
                    .iter()
                    .map(|(ns, o)| (o.clone(), classes[*ns]))
                    .collect();
                let key = (classes[s], row);
                let cid = match sig_to_class.get(&key) {
                    Some(&id) => id,
                    None => {
                        let id = next_count;
                        sig_to_class.insert(key, id);
                        next_count += 1;
                        id
                    }
                };
                next_classes[s] = cid;
            }

            classes = next_classes;
            if next_count == num_classes {
                break;
            }
            num_classes = next_count;
        }

        num_classes == n
    }
}

/// Angluin $L^*$ Observation Table $(S, E, T)$ for Mealy machines.
///
/// - $S \subseteq \Sigma^*$ is prefix-closed (state access prefixes).
/// - $E \subseteq \Sigma^+$ is suffix-closed (non-empty distinguishing suffixes).
/// - $T(u, e) = \lambda^*(u \cdot e) \in \Omega$ is the final output observed on word $u \cdot e$.
#[derive(Clone, Debug)]
pub struct ObservationTable<I, O> {
    alphabet: Vec<I>,
    prefixes: Vec<Vec<I>>,
    suffixes: Vec<Vec<I>>,
    cache: BTreeMap<Vec<I>, O>,
    membership_queries: usize,
}

impl<I, O> ObservationTable<I, O>
where
    I: Clone + Ord,
    O: Clone + Ord,
{
    /// Creates a new observation table with $S = \{\varepsilon\}$ and $E = \{[a] \mid a \in \Sigma\}$.
    pub fn new(alphabet: Vec<I>) -> Self {
        assert!(!alphabet.is_empty(), "L* input alphabet must be non-empty");
        let suffixes: Vec<Vec<I>> = alphabet.iter().map(|a| vec![a.clone()]).collect();
        Self {
            alphabet,
            prefixes: vec![Vec::new()],
            suffixes,
            cache: BTreeMap::new(),
            membership_queries: 0,
        }
    }

    /// Returns the prefix-closed access set $S$.
    #[inline]
    pub fn prefixes(&self) -> &[Vec<I>] {
        &self.prefixes
    }

    /// Returns the suffix-closed distinguishing set $E$.
    #[inline]
    pub fn suffixes(&self) -> &[Vec<I>] {
        &self.suffixes
    }

    /// Returns the total number of membership queries sent to the oracle.
    #[inline]
    pub fn membership_queries(&self) -> usize {
        self.membership_queries
    }

    /// Queries the final output $\lambda^*(w)$ of non-empty word `word`, caching all prefix outputs.
    pub fn query_last<M: MealyOracle<I, O> + ?Sized>(&mut self, oracle: &mut M, word: &[I]) -> O {
        assert!(
            !word.is_empty(),
            "Mealy membership query word must be non-empty"
        );
        if let Some(cached) = self.cache.get(word) {
            return cached.clone();
        }
        self.membership_queries += 1;
        let outputs = oracle.query(word);
        assert_eq!(
            outputs.len(),
            word.len(),
            "MealyOracle::query must return exactly one output per input"
        );
        for k in 1..=word.len() {
            self.cache
                .entry(word[..k].to_vec())
                .or_insert_with(|| outputs[k - 1].clone());
        }
        outputs[word.len() - 1].clone()
    }

    /// Evaluates $T(u, e) = \lambda^*(u \cdot e)$.
    pub fn cell<M: MealyOracle<I, O> + ?Sized>(
        &mut self,
        oracle: &mut M,
        prefix: &[I],
        suffix: &[I],
    ) -> O {
        let mut word = Vec::with_capacity(prefix.len() + suffix.len());
        word.extend_from_slice(prefix);
        word.extend_from_slice(suffix);
        self.query_last(oracle, &word)
    }

    /// Evaluates $\text{row}(u) = [T(u, e) \mid e \in E]$.
    pub fn row<M: MealyOracle<I, O> + ?Sized>(&mut self, oracle: &mut M, prefix: &[I]) -> Vec<O> {
        let suffixes = self.suffixes.clone();
        let mut r = Vec::with_capacity(suffixes.len());
        for e in &suffixes {
            r.push(self.cell(oracle, prefix, e));
        }
        r
    }

    /// Inserts `prefix` and all of its prefixes into $S$ (maintaining prefix-closedness).
    pub fn add_prefix(&mut self, prefix: Vec<I>) -> bool {
        let mut added = false;
        for k in 0..=prefix.len() {
            let p = prefix[..k].to_vec();
            if !self.prefixes.contains(&p) {
                self.prefixes.push(p);
                added = true;
            }
        }
        added
    }

    /// Inserts `suffix` and all of its non-empty suffixes into $E$ (maintaining suffix-closedness).
    pub fn add_suffix(&mut self, suffix: Vec<I>) -> bool {
        let mut added = false;
        for start in (0..suffix.len()).rev() {
            let s = suffix[start..].to_vec();
            if !s.is_empty() && !self.suffixes.contains(&s) {
                self.suffixes.push(s);
                added = true;
            }
        }
        added
    }

    /// Checks closedness: returns `Some(s · a)` if no $s' \in S$ matches $\text{row}(s \cdot a)$.
    pub fn find_unclosed<M: MealyOracle<I, O> + ?Sized>(
        &mut self,
        oracle: &mut M,
    ) -> Option<Vec<I>> {
        let prefixes = self.prefixes.clone();
        let alphabet = self.alphabet.clone();

        let mut known_rows: BTreeSet<Vec<O>> = BTreeSet::new();
        for s in &prefixes {
            known_rows.insert(self.row(oracle, s));
        }

        for s in &prefixes {
            for a in &alphabet {
                let mut ext = Vec::with_capacity(s.len() + 1);
                ext.extend_from_slice(s);
                ext.push(a.clone());
                let ext_row = self.row(oracle, &ext);
                if !known_rows.contains(&ext_row) {
                    return Some(ext);
                }
            }
        }
        None
    }

    /// Checks consistency: if $\text{row}(s_1) == \text{row}(s_2)$ for $s_1, s_2 \in S$,
    /// then $\text{row}(s_1 \cdot a) == \text{row}(s_2 \cdot a)$ for all $a \in \Sigma$.
    /// Returns a distinguishing suffix $a \cdot e$ if inconsistent.
    pub fn find_inconsistency<M: MealyOracle<I, O> + ?Sized>(
        &mut self,
        oracle: &mut M,
    ) -> Option<Vec<I>> {
        let prefixes = self.prefixes.clone();
        let alphabet = self.alphabet.clone();
        let suffixes = self.suffixes.clone();

        let mut rows: Vec<Vec<O>> = Vec::with_capacity(prefixes.len());
        for s in &prefixes {
            rows.push(self.row(oracle, s));
        }

        for i in 0..prefixes.len() {
            for j in (i + 1)..prefixes.len() {
                if rows[i] != rows[j] {
                    continue;
                }
                for a in &alphabet {
                    let mut ext1 = Vec::with_capacity(prefixes[i].len() + 1);
                    ext1.extend_from_slice(&prefixes[i]);
                    ext1.push(a.clone());

                    let mut ext2 = Vec::with_capacity(prefixes[j].len() + 1);
                    ext2.extend_from_slice(&prefixes[j]);
                    ext2.push(a.clone());

                    for e in &suffixes {
                        let o1 = self.cell(oracle, &ext1, e);
                        let o2 = self.cell(oracle, &ext2, e);
                        if o1 != o2 {
                            let mut witness = Vec::with_capacity(1 + e.len());
                            witness.push(a.clone());
                            witness.extend_from_slice(e);
                            return Some(witness);
                        }
                    }
                }
            }
        }
        None
    }

    /// Iteratively repairs closedness and consistency until the table is both closed and consistent.
    pub fn make_closed_and_consistent<M: MealyOracle<I, O> + ?Sized>(&mut self, oracle: &mut M) {
        loop {
            if let Some(unclosed) = self.find_unclosed(oracle) {
                self.add_prefix(unclosed);
                continue;
            }
            if let Some(witness_suffix) = self.find_inconsistency(oracle) {
                self.add_suffix(witness_suffix);
                continue;
            }
            break;
        }
    }

    /// Constructs the deterministic hypothesis `MealyMachine` from a closed & consistent table.
    pub fn build_hypothesis<M: MealyOracle<I, O> + ?Sized>(
        &mut self,
        oracle: &mut M,
    ) -> MealyMachine<I, O> {
        let prefixes = self.prefixes.clone();
        let alphabet = self.alphabet.clone();

        let mut row_to_state: BTreeMap<Vec<O>, usize> = BTreeMap::new();
        let mut states: Vec<Vec<I>> = Vec::new();

        for s in &prefixes {
            let r = self.row(oracle, s);
            if !row_to_state.contains_key(&r) {
                let id = states.len();
                row_to_state.insert(r, id);
                states.push(s.clone());
            }
        }

        let init_row = self.row(oracle, &[]);
        let initial_state = *row_to_state
            .get(&init_row)
            .expect("empty prefix must exist in S");

        let mut transitions: Vec<Vec<(usize, O)>> = Vec::with_capacity(states.len());
        for s in &states {
            let mut row_trans = Vec::with_capacity(alphabet.len());
            for a in &alphabet {
                let out = self.cell(oracle, s, std::slice::from_ref(a));
                let mut ext = Vec::with_capacity(s.len() + 1);
                ext.extend_from_slice(s);
                ext.push(a.clone());
                let ext_row = self.row(oracle, &ext);
                let next_state = *row_to_state
                    .get(&ext_row)
                    .expect("closed table must contain matching row in S");
                row_trans.push((next_state, out));
            }
            transitions.push(row_trans);
        }

        MealyMachine {
            alphabet,
            states,
            initial_state,
            transitions,
        }
    }

    /// Rivest-Schapire counterexample suffix decomposition into $E$.
    ///
    /// Given a counterexample word `cex` where `hypothesis.run(cex) != oracle.query(cex)`,
    /// isolates the minimal prefix `w = cex[..k]` where the last outputs differ and uses
    /// $O(\log k)$ binary search over hypothesis state access prefixes to extract a
    /// distinguishing suffix `v` that strictly increases the number of equivalence classes.
    pub fn process_counterexample<M: MealyOracle<I, O> + ?Sized>(
        &mut self,
        oracle: &mut M,
        hypothesis: &MealyMachine<I, O>,
        cex: &[I],
    ) -> bool {
        let hyp_out = hypothesis.run(cex);
        // Query oracle on full cex (populates prefix cache in 1 membership query if uncached)
        let _ = self.query_last(oracle, cex);

        // Locate earliest index where hypothesis output diverges from oracle output
        let mut diverge_len = None;
        for k in 1..=cex.len() {
            let actual = self.query_last(oracle, &cex[..k]);
            if actual != hyp_out[k - 1] {
                diverge_len = Some(k);
                break;
            }
        }
        let Some(k) = diverge_len else {
            return false;
        };

        let w = &cex[..k];
        // For i in 0..k:
        //   u_i = access_prefix(delta_H(q0, w[..i]))
        //   y(i) = lambda*(u_i · w[i..k])
        // We know y(0) = lambda*(w) != lambda_H*(w) = y(k-1).
        let y_0 = self.query_last(oracle, w);

        let mut lo = 0usize;
        let mut hi = k - 1;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            let state_mid = hypothesis.reach_state(&w[..mid]);
            let access_mid = hypothesis.access_prefix(state_mid);
            let y_mid = self.cell(oracle, access_mid, &w[mid..k]);
            if y_mid == y_0 {
                lo = mid;
            } else {
                hi = mid;
            }
        }

        // hi == lo + 1 and y(lo) != y(hi) => suffix w[hi..k] distinguishes u_lo·w[lo] from u_hi
        let distinguishing_suffix = w[hi..k].to_vec();
        if !distinguishing_suffix.is_empty() && self.add_suffix(distinguishing_suffix) {
            return true;
        }

        // Fallback to classic Angluin prefix addition if suffix was already present
        self.add_prefix(w.to_vec())
    }
}

/// Configuration parameters for [`LStarLearner`].
#[derive(Clone, Debug)]
pub struct LStarConfig {
    /// Maximum middle-word length $d$ for the deterministic Chow W-Method conformance oracle.
    pub w_method_depth: usize,
    /// Number of randomized bounded walks executed per equivalence query round.
    pub random_equiv_walks: usize,
    /// Maximum length of each randomized walk.
    pub max_random_walk_len: usize,
    /// Deterministic PRNG seed for reproducible randomized equivalence checking.
    pub seed: u64,
    /// Safety cap on total $L^*$ hypothesis refinement rounds.
    pub max_rounds: usize,
}

impl Default for LStarConfig {
    fn default() -> Self {
        Self {
            w_method_depth: 2,
            random_equiv_walks: 500,
            max_random_walk_len: 24,
            seed: 0x564D_5431_4C53_5441,
            max_rounds: 64,
        }
    }
}

/// Telemetry collected during an active Angluin $L^*$ learning session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LStarTelemetry {
    pub membership_queries: usize,
    pub equivalence_queries: usize,
    pub counterexamples_processed: usize,
    pub learned_states: usize,
    pub rounds: usize,
    pub table_prefixes: usize,
    pub table_suffixes: usize,
    pub w_method_tests: usize,
    pub random_equiv_tests: usize,
}

/// Result returned by [`LStarLearner::learn`].
#[derive(Clone, Debug)]
pub struct LStarResult<I, O> {
    pub machine: MealyMachine<I, O>,
    pub telemetry: LStarTelemetry,
}

/// Deterministic XorShift64* PRNG (zero external crates).
#[derive(Clone, Copy, Debug)]
struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[inline]
    fn next_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// Active Angluin $L^*$ Mealy automaton learner.
#[derive(Clone, Debug)]
pub struct LStarLearner {
    config: LStarConfig,
}

impl LStarLearner {
    /// Creates an active learner with the given configuration.
    pub fn new(config: LStarConfig) -> Self {
        Self { config }
    }

    /// Creates an active learner with default W-Method + randomized equivalence settings.
    pub fn with_defaults() -> Self {
        Self::new(LStarConfig::default())
    }

    /// Learns the exact minimal deterministic Mealy automaton for `oracle` over `alphabet`.
    pub fn learn<I, O, M>(&self, oracle: &mut M, alphabet: Vec<I>) -> LStarResult<I, O>
    where
        I: Clone + Ord + Debug,
        O: Clone + Ord + Debug,
        M: MealyOracle<I, O> + ?Sized,
    {
        let mut table = ObservationTable::new(alphabet.clone());
        let mut rng = XorShift64::new(self.config.seed);

        let mut rounds = 0usize;
        let mut equivalence_queries = 0usize;
        let mut counterexamples_processed = 0usize;
        let mut w_method_tests = 0usize;
        let mut random_equiv_tests = 0usize;

        loop {
            rounds += 1;
            table.make_closed_and_consistent(oracle);
            let hypothesis = table.build_hypothesis(oracle);

            equivalence_queries += 1;
            let cex = self.find_counterexample(
                oracle,
                &hypothesis,
                table.suffixes(),
                &mut rng,
                &mut w_method_tests,
                &mut random_equiv_tests,
            );

            match cex {
                Some(counterexample) if rounds < self.config.max_rounds => {
                    let progressed = table.process_counterexample(oracle, &hypothesis, &counterexample);
                    counterexamples_processed += 1;
                    if !progressed {
                        let telemetry = LStarTelemetry {
                            membership_queries: table.membership_queries(),
                            equivalence_queries,
                            counterexamples_processed,
                            learned_states: hypothesis.num_states(),
                            rounds,
                            table_prefixes: table.prefixes().len(),
                            table_suffixes: table.suffixes().len(),
                            w_method_tests,
                            random_equiv_tests,
                        };
                        return LStarResult {
                            machine: hypothesis,
                            telemetry,
                        };
                    }
                }
                _ => {
                    let telemetry = LStarTelemetry {
                        membership_queries: table.membership_queries(),
                        equivalence_queries,
                        counterexamples_processed,
                        learned_states: hypothesis.num_states(),
                        rounds,
                        table_prefixes: table.prefixes().len(),
                        table_suffixes: table.suffixes().len(),
                        w_method_tests,
                        random_equiv_tests,
                    };
                    return LStarResult {
                        machine: hypothesis,
                        telemetry,
                    };
                }
            }
        }
    }

    fn find_counterexample<I, O, M>(
        &self,
        oracle: &mut M,
        hypothesis: &MealyMachine<I, O>,
        separating_set: &[Vec<I>],
        rng: &mut XorShift64,
        w_method_tests: &mut usize,
        random_equiv_tests: &mut usize,
    ) -> Option<Vec<I>>
    where
        I: Clone + Ord,
        O: Clone + Ord,
        M: MealyOracle<I, O> + ?Sized,
    {
        let alphabet = hypothesis.alphabet();
        let num_states = hypothesis.num_states();

        // Phase 1: Deterministic Chow W-Method across P x Sigma^{<= d} x W
        for depth in 0..=self.config.w_method_depth {
            let mut middle_indices = vec![0usize; depth];
            loop {
                for state in 0..num_states {
                    let access = hypothesis.access_prefix(state);
                    for suffix in separating_set {
                        let mut word = Vec::with_capacity(access.len() + depth + suffix.len());
                        word.extend_from_slice(access);
                        for &mi in &middle_indices {
                            word.push(alphabet[mi].clone());
                        }
                        word.extend_from_slice(suffix);

                        *w_method_tests += 1;
                        if let Some(cex) = check_word_against_oracle(oracle, hypothesis, &word) {
                            return Some(cex);
                        }
                    }
                }
                if !increment_odometer(&mut middle_indices, alphabet.len()) {
                    break;
                }
            }
        }

        // Phase 2: Randomized bounded equivalence walks
        let max_len = self.config.max_random_walk_len.max(1);
        for _ in 0..self.config.random_equiv_walks {
            let mut word = Vec::with_capacity(max_len + 8);
            // Half of walks start from a learned state access prefix; half start from reset
            if rng.next_u64() & 1 == 0 {
                let st = rng.next_usize(num_states);
                word.extend_from_slice(hypothesis.access_prefix(st));
            }
            let walk_len = 1 + rng.next_usize(max_len);
            for _ in 0..walk_len {
                let sym_idx = rng.next_usize(alphabet.len());
                word.push(alphabet[sym_idx].clone());
            }
            if !separating_set.is_empty() && (rng.next_u64() & 1 == 0) {
                let suf = &separating_set[rng.next_usize(separating_set.len())];
                word.extend_from_slice(suf);
            }

            *random_equiv_tests += 1;
            if let Some(cex) = check_word_against_oracle(oracle, hypothesis, &word) {
                return Some(cex);
            }
        }

        None
    }
}

fn increment_odometer(digits: &mut [usize], radix: usize) -> bool {
    for d in digits.iter_mut().rev() {
        *d += 1;
        if *d < radix {
            return true;
        }
        *d = 0;
    }
    false
}

fn check_word_against_oracle<I, O, M>(
    oracle: &mut M,
    hypothesis: &MealyMachine<I, O>,
    word: &[I],
) -> Option<Vec<I>>
where
    I: Clone + Ord,
    O: Clone + Ord,
    M: MealyOracle<I, O> + ?Sized,
{
    if word.is_empty() {
        return None;
    }
    let hyp_out = hypothesis.run(word);
    let actual_out = oracle.query(word);
    for i in 0..word.len() {
        if hyp_out[i] != actual_out[i] {
            return Some(word[..=i].to_vec());
        }
    }
    None
}

/// Independent counterexample witness returned by [`verify_equivalence`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counterexample<I, O> {
    pub word: Vec<I>,
    pub expected_outputs: Vec<O>,
    pub hypothesis_outputs: Vec<O>,
    pub diverge_index: usize,
}

/// Summary report returned when [`verify_equivalence`] finds zero mismatches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivalenceReport {
    pub traces_checked: usize,
    pub total_steps_checked: usize,
    pub mismatches: usize,
}

/// Independently tests a learned `MealyMachine` against a black-box `MealyOracle` over
/// `num_traces` randomized walks of length `1..=max_len`.
pub fn verify_equivalence<I, O, M>(
    oracle: &mut M,
    hypothesis: &MealyMachine<I, O>,
    num_traces: usize,
    max_len: usize,
    seed: u64,
) -> Result<EquivalenceReport, Counterexample<I, O>>
where
    I: Clone + Ord,
    O: Clone + Ord,
    M: MealyOracle<I, O> + ?Sized,
{
    let alphabet = hypothesis.alphabet();
    let num_states = hypothesis.num_states();
    let mut rng = XorShift64::new(seed);
    let max_walk = max_len.max(1);
    let mut total_steps = 0usize;

    for t in 0..num_traces {
        let mut word = Vec::with_capacity(max_walk + 8);
        if t % 2 == 1 && num_states > 0 {
            let st = rng.next_usize(num_states);
            word.extend_from_slice(hypothesis.access_prefix(st));
        }
        let len = 1 + rng.next_usize(max_walk);
        for _ in 0..len {
            let idx = rng.next_usize(alphabet.len());
            word.push(alphabet[idx].clone());
        }

        let expected = oracle.query(&word);
        let actual = hypothesis.run(&word);
        total_steps += word.len();

        for i in 0..word.len() {
            if expected[i] != actual[i] {
                return Err(Counterexample {
                    word,
                    expected_outputs: expected,
                    hypothesis_outputs: actual,
                    diverge_index: i,
                });
            }
        }
    }

    Ok(EquivalenceReport {
        traces_checked: num_traces,
        total_steps_checked: total_steps,
        mismatches: 0,
    })
}
