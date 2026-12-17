//! Interleaved Black-Box Checking (`BBC`, `arXiv:2512.07434`) Active Angluin $L^*$ Engine
//! backed by `metal-smt` (`QF_BV` + `stage0-lrat-check` binary `LRAT` certificates) and
//! canonical `HCD1` binary hardware contract framing.
//!
//! Inside EVERY Active $L^*$ hypothesis round:
//! 1. Builds the closed & consistent hypothesis Mealy machine $\mathcal{H}_r$.
//! 2. Encodes $\mathcal{H}_r$'s exact transition relation into `metal-smt` bounded model
//!    checking (`QF_BV`) across configured capability, barrier, ordering, and IRQ properties.
//! 3. On `SolveResult::Unsat(cert)`: independently verifies both slice and binary wire `LRAT`
//!    certificates via `stage0-lrat-check`.
//! 4. On `SolveResult::Sat(model)`: extracts the concrete violating action sequence $w \in \Sigma^+$
//!    and immediately executes $w$ on the black-box hardware oracle $\mathcal{M}$:
//!    - If $\mathcal{M}(w) \neq \mathcal{H}_r(w)$ (**spurious counterexample**): feeds $w$ straight
//!      into Rivest-Schapire counterexample decomposition to refine the $L^*$ observation table
//!      directly from the SMT witness!
//!    - If $\mathcal{M}(w) == \mathcal{H}_r(w)$ (**confirmed device bug**): records a constructive
//!      hardware bug witness killing the buggy device mutant!

use std::collections::BTreeMap;

use metal_smt::{AigLit, BvExpr, SmtContext, SolveResult};
use vmt_format::{HcdContract, crc32_ieee, export_hcd_toml};

use crate::importers::{LearnHcdConfig, LearnedHcdBundle, classify_vmt_events, learn_and_emit_hcd};
use crate::lstar::{LStarConfig, LStarTelemetry, MealyMachine, MealyOracle, ObservationTable};
use crate::oracle::{HwAction, HwResponse};

/// Canonical 4-byte magic prefix for framed binary `HCD1` hardware contracts.
pub const HCD1_MAGIC: [u8; 4] = *b"HCD1";

/// Formal hardware-contract safety property model-checked by `metal-smt` inside every BBC round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BbcProperty {
    /// No reachable transition on `BadUnfencedNotify` may avoid latching a fault state.
    NoUnfencedDoorbellAcceptance,
    /// No reachable transition on `BadRogueDma` may avoid latching a fault state.
    NoRogueDmaBypass,
    /// No non-`Reset` action from a fault state may escape into a non-fault operational state.
    NoFaultLatchEscape,
    /// No trace from reset may receive `DoorbellAccepted` before both `LockIommu` and `SetQueueDesc`.
    NoPrematureDoorbellBeforeIommuAndQueue,
    /// Under strict non-reentrant IRQ discipline (e.g. `VirtIO-Blk`), no state with
    /// `StatusIrqPending` may accept a re-entrant `BarrierAndNotify` before `AckIrqW1C`.
    NoUnmaskedIrqReentrancy,
    /// Under 2-deep pipeline semantics (e.g. `SMMUv3`/`VT-d` CMDQ or `AppleDcpDart`), two
    /// consecutive accepted doorbells followed by one `AckIrqW1C` must retain `StatusIrqPending`.
    TwoDeepDrainPersistence,
}

impl BbcProperty {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoUnfencedDoorbellAcceptance => "NoUnfencedDoorbellAcceptance",
            Self::NoRogueDmaBypass => "NoRogueDmaBypass",
            Self::NoFaultLatchEscape => "NoFaultLatchEscape",
            Self::NoPrematureDoorbellBeforeIommuAndQueue => "NoPrematureDoorbellBeforeIommuAndQueue",
            Self::NoUnmaskedIrqReentrancy => "NoUnmaskedIrqReentrancy",
            Self::TwoDeepDrainPersistence => "TwoDeepDrainPersistence",
        }
    }

    /// Standard 4 core capability, barrier, ordering, and fault-latch safety properties
    /// holding across all clean hardware twins (`VirtIO-Net`, `VirtIO-Blk`, `NVMe`, `SMMUv3`/`VT-d`).
    pub fn core_safety() -> Vec<Self> {
        vec![
            Self::NoUnfencedDoorbellAcceptance,
            Self::NoRogueDmaBypass,
            Self::NoFaultLatchEscape,
            Self::NoPrematureDoorbellBeforeIommuAndQueue,
        ]
    }

    /// Strict non-reentrant IRQ property set (for `VirtIO-Blk` and non-reentrant controllers).
    pub fn strict_non_reentrant() -> Vec<Self> {
        let mut p = Self::core_safety();
        p.push(Self::NoUnmaskedIrqReentrancy);
        p
    }

    /// 2-deep queue drain property set (for `SMMUv3`/`VT-d` and `AppleDcpDart`, exercising
    /// spurious-counterexample BBC refinement in Round 1).
    pub fn two_deep_pipeline() -> Vec<Self> {
        let mut p = Self::core_safety();
        p.push(Self::TwoDeepDrainPersistence);
        p
    }
}

/// Configuration for [`InterleavedBbcLearner`].
#[derive(Clone, Debug)]
pub struct BbcConfig {
    pub lstar: LStarConfig,
    /// Bounded model checking horizon for safety properties (default: `6`).
    pub bmc_horizon: usize,
    /// Properties checked by `metal-smt` in every Active $L^*$ hypothesis round.
    pub properties: Vec<BbcProperty>,
    /// Stop immediately as soon as a real black-box hardware bug witness is confirmed.
    pub stop_on_confirmed_bug: bool,
}

impl Default for BbcConfig {
    fn default() -> Self {
        Self {
            lstar: LStarConfig::default(),
            bmc_horizon: 6,
            properties: BbcProperty::core_safety(),
            stop_on_confirmed_bug: false,
        }
    }
}

impl BbcConfig {
    pub fn strict_non_reentrant() -> Self {
        Self {
            properties: BbcProperty::strict_non_reentrant(),
            ..Self::default()
        }
    }

    pub fn two_deep_pipeline() -> Self {
        Self {
            bmc_horizon: 7,
            properties: BbcProperty::two_deep_pipeline(),
            ..Self::default()
        }
    }
}

/// Constructive hardware bug witness found by `metal-smt` BMC and confirmed on the black-box oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BbcConfirmedViolation {
    pub property: BbcProperty,
    pub round: usize,
    pub witness_actions: Vec<HwAction>,
    pub actual_outputs: Vec<HwResponse>,
}

/// Telemetry collected during an Interleaved Black-Box Checking (`BBC`) Active $L^*$ session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BbcTelemetry {
    pub lstar: LStarTelemetry,
    pub smt_bmc_checks: usize,
    pub smt_unsat_proofs_verified: usize,
    pub total_lrat_steps: usize,
    pub total_lrat_binary_bytes: usize,
    pub bbc_spurious_cex_refined: usize,
    pub bbc_confirmed_violations: usize,
}

/// Complete result returned by [`InterleavedBbcLearner::learn_and_check`].
#[derive(Clone, Debug)]
pub struct BbcResult {
    pub machine: MealyMachine<HwAction, HwResponse>,
    pub telemetry: BbcTelemetry,
    pub violations: Vec<BbcConfirmedViolation>,
}

/// Complete `HCD1` hardware contract bundle synthesized via Interleaved BBC Active $L^*$.
#[derive(Clone, Debug)]
pub struct BbcHcdBundle {
    pub hcd: LearnedHcdBundle,
    pub bbc_telemetry: BbcTelemetry,
    pub violations: Vec<BbcConfirmedViolation>,
    pub hcd1_binary: Vec<u8>,
    pub hcd1_crc32: u32,
}

#[inline]
fn action_code(a: HwAction) -> u64 {
    match a {
        HwAction::Reset => 0,
        HwAction::SetAckDriver => 1,
        HwAction::LockIommu => 2,
        HwAction::SetQueueDesc => 3,
        HwAction::BarrierAndNotify => 4,
        HwAction::ReadStatus => 5,
        HwAction::AckIrqW1C => 6,
        HwAction::BadUnfencedNotify => 7,
        HwAction::BadRogueDma => 8,
    }
}

#[inline]
fn response_code(r: HwResponse) -> u64 {
    match r {
        HwResponse::ResetOk => 0,
        HwResponse::AckOk => 1,
        HwResponse::IommuLockedOk => 2,
        HwResponse::QueueArmedOk => 3,
        HwResponse::DoorbellAccepted => 4,
        HwResponse::IrqClearedW1C => 5,
        HwResponse::StatusReset => 6,
        HwResponse::StatusPollBusy => 7,
        HwResponse::StatusInit => 8,
        HwResponse::StatusIommuReady => 9,
        HwResponse::StatusArmed => 10,
        HwResponse::StatusIrqPending => 11,
        HwResponse::StatusFaultBarrier => 12,
        HwResponse::StatusFaultIommu => 13,
        HwResponse::IllegalOrder => 14,
        HwResponse::FaultMissingBarrier => 15,
        HwResponse::FaultRogueDma => 16,
        HwResponse::FaultLatched => 17,
    }
}

enum BmcOutcome {
    ProvedUnsat {
        lrat_steps: usize,
        lrat_binary_bytes: usize,
    },
    Counterexample(Vec<HwAction>),
}

/// Encode hypothesis `MealyMachine` into `metal-smt` `QF_BV` BMC for horizon `k` and check `prop`.
fn check_hypothesis_property_smt(
    hypothesis: &MealyMachine<HwAction, HwResponse>,
    prop: BbcProperty,
    horizon: usize,
) -> BmcOutcome {
    let alphabet = hypothesis.alphabet();
    let n_states = hypothesis.num_states();
    let n_acts = alphabet.len();
    let state_bits = if n_states <= 1 {
        1
    } else {
        (usize::BITS - (n_states - 1).leading_zeros()) as usize
    }
    .max(2);
    let act_bits = 4usize; // 9 actions fit in 4 bits
    let out_bits = 5usize; // 18 responses fit in 5 bits

    let k = match prop {
        BbcProperty::TwoDeepDrainPersistence => horizon.max(7),
        _ => horizon.max(1),
    };

    let mut fault_states = vec![false; n_states];
    let mut irq_pending_states = vec![false; n_states];
    for q in 0..n_states {
        if let Some((_, st_resp)) = hypothesis.step(q, &HwAction::ReadStatus) {
            if matches!(
                st_resp,
                HwResponse::StatusFaultBarrier | HwResponse::StatusFaultIommu
            ) {
                fault_states[q] = true;
            }
            if st_resp == HwResponse::StatusIrqPending {
                irq_pending_states[q] = true;
            }
        }
    }

    let mut smt = SmtContext::new();
    let mut state_vars: Vec<BvExpr> = Vec::with_capacity(k + 1);
    let mut act_vars: Vec<BvExpr> = Vec::with_capacity(k);
    let mut out_vars: Vec<BvExpr> = Vec::with_capacity(k);

    let s0 = smt.bv_const(hypothesis.initial_state() as u64, state_bits);
    state_vars.push(s0);

    let c_max_state = smt.bv_const((n_states - 1) as u64, state_bits);
    let c_max_act = smt.bv_const((n_acts - 1) as u64, act_bits);

    for t in 0..k {
        let a_t = smt.bv_var(&format!("act_{t}"), act_bits);
        let a_ok = smt.bv_ule(&a_t, &c_max_act);
        smt.assert(a_ok);

        let s_next = smt.bv_var(&format!("st_{}", t + 1), state_bits);
        let s_ok = smt.bv_ule(&s_next, &c_max_state);
        smt.assert(s_ok);

        let o_t = smt.bv_var(&format!("out_{t}"), out_bits);

        let s_cur = &state_vars[t];
        let mut eq_s = Vec::with_capacity(n_states);
        for q in 0..n_states {
            let cq = smt.bv_const(q as u64, state_bits);
            eq_s.push(smt.bv_eq(s_cur, &cq));
        }
        let mut eq_a = Vec::with_capacity(n_acts);
        for a_idx in 0..n_acts {
            let ca = smt.bv_const(a_idx as u64, act_bits);
            eq_a.push(smt.bv_eq(&a_t, &ca));
        }

        // Exact deterministic Mealy transition table constraints
        for q in 0..n_states {
            let row = hypothesis.transitions_from(q);
            for (a_idx, &(next_q, resp)) in row.iter().enumerate() {
                let guard = smt.bool_and(eq_s[q], eq_a[a_idx]);
                let c_nq = smt.bv_const(next_q as u64, state_bits);
                let c_ro = smt.bv_const(response_code(resp), out_bits);
                let eq_nq = smt.bv_eq(&s_next, &c_nq);
                let eq_ro = smt.bv_eq(&o_t, &c_ro);
                let eff = smt.bool_and(eq_nq, eq_ro);
                let imp = smt.bool_implies(guard, eff);
                smt.assert(imp);
            }
        }

        act_vars.push(a_t);
        out_vars.push(o_t);
        state_vars.push(s_next);
    }

    let make_state_set_pred = |smt: &mut SmtContext, s_var: &BvExpr, flags: &[bool]| -> AigLit {
        let mut acc = smt.bool_const(false);
        for (q, &is_in) in flags.iter().enumerate() {
            if is_in {
                let cq = smt.bv_const(q as u64, state_bits);
                let eq = smt.bv_eq(s_var, &cq);
                acc = smt.bool_or(acc, eq);
            }
        }
        acc
    };

    let idx_of = |act: HwAction| -> u64 {
        alphabet
            .iter()
            .position(|&a| a == act)
            .map(|i| i as u64)
            .unwrap_or(action_code(act))
    };

    let mut any_violation = smt.bool_const(false);

    match prop {
        BbcProperty::NoUnfencedDoorbellAcceptance => {
            let c_bad = smt.bv_const(idx_of(HwAction::BadUnfencedNotify), act_bits);
            for t in 0..k {
                let is_bad = smt.bv_eq(&act_vars[t], &c_bad);
                let next_fault = make_state_set_pred(&mut smt, &state_vars[t + 1], &fault_states);
                let not_fault = smt.bool_not(next_fault);
                let viol = smt.bool_and(is_bad, not_fault);
                any_violation = smt.bool_or(any_violation, viol);
            }
        }
        BbcProperty::NoRogueDmaBypass => {
            let c_bad = smt.bv_const(idx_of(HwAction::BadRogueDma), act_bits);
            for t in 0..k {
                let is_bad = smt.bv_eq(&act_vars[t], &c_bad);
                let next_fault = make_state_set_pred(&mut smt, &state_vars[t + 1], &fault_states);
                let not_fault = smt.bool_not(next_fault);
                let viol = smt.bool_and(is_bad, not_fault);
                any_violation = smt.bool_or(any_violation, viol);
            }
        }
        BbcProperty::NoFaultLatchEscape => {
            let c_rst = smt.bv_const(idx_of(HwAction::Reset), act_bits);
            for t in 0..k {
                let cur_fault = make_state_set_pred(&mut smt, &state_vars[t], &fault_states);
                let is_rst = smt.bv_eq(&act_vars[t], &c_rst);
                let not_rst = smt.bool_not(is_rst);
                let next_fault = make_state_set_pred(&mut smt, &state_vars[t + 1], &fault_states);
                let not_next_fault = smt.bool_not(next_fault);
                let a = smt.bool_and(cur_fault, not_rst);
                let viol = smt.bool_and(a, not_next_fault);
                any_violation = smt.bool_or(any_violation, viol);
            }
        }
        BbcProperty::NoPrematureDoorbellBeforeIommuAndQueue => {
            let c_rst = smt.bv_const(idx_of(HwAction::Reset), act_bits);
            let c_iom = smt.bv_const(idx_of(HwAction::LockIommu), act_bits);
            let c_q = smt.bv_const(idx_of(HwAction::SetQueueDesc), act_bits);
            let c_iom_ok = smt.bv_const(response_code(HwResponse::IommuLockedOk), out_bits);
            let c_q_ok = smt.bv_const(response_code(HwResponse::QueueArmedOk), out_bits);
            let c_db_ok = smt.bv_const(response_code(HwResponse::DoorbellAccepted), out_bits);

            let mut seen_iom = smt.bool_const(false);
            let mut seen_q = smt.bool_const(false);
            for t in 0..k {
                let is_db_ok = smt.bv_eq(&out_vars[t], &c_db_ok);
                let both_ready = smt.bool_and(seen_iom, seen_q);
                let not_ready = smt.bool_not(both_ready);
                let viol = smt.bool_and(is_db_ok, not_ready);
                any_violation = smt.bool_or(any_violation, viol);

                let is_rst = smt.bv_eq(&act_vars[t], &c_rst);
                let is_iom = smt.bv_eq(&act_vars[t], &c_iom);
                let iom_ok = smt.bv_eq(&out_vars[t], &c_iom_ok);
                let got_iom = smt.bool_and(is_iom, iom_ok);

                let is_q = smt.bv_eq(&act_vars[t], &c_q);
                let q_ok = smt.bv_eq(&out_vars[t], &c_q_ok);
                let got_q = smt.bool_and(is_q, q_ok);

                let next_iom_or = smt.bool_or(seen_iom, got_iom);
                let next_q_or = smt.bool_or(seen_q, got_q);
                let f_const = smt.bool_const(false);
                seen_iom = smt.bool_ite(is_rst, f_const, next_iom_or);
                seen_q = smt.bool_ite(is_rst, f_const, next_q_or);
            }
        }
        BbcProperty::NoUnmaskedIrqReentrancy => {
            let c_notify = smt.bv_const(idx_of(HwAction::BarrierAndNotify), act_bits);
            let c_db_ok = smt.bv_const(response_code(HwResponse::DoorbellAccepted), out_bits);
            for t in 0..k {
                let cur_irq = make_state_set_pred(&mut smt, &state_vars[t], &irq_pending_states);
                let is_notify = smt.bv_eq(&act_vars[t], &c_notify);
                let is_db_ok = smt.bv_eq(&out_vars[t], &c_db_ok);
                let a = smt.bool_and(cur_irq, is_notify);
                let viol = smt.bool_and(a, is_db_ok);
                any_violation = smt.bool_or(any_violation, viol);
            }
        }
        BbcProperty::TwoDeepDrainPersistence => {
            let c_notify = smt.bv_const(idx_of(HwAction::BarrierAndNotify), act_bits);
            let c_ack = smt.bv_const(idx_of(HwAction::AckIrqW1C), act_bits);
            let c_rd = smt.bv_const(idx_of(HwAction::ReadStatus), act_bits);
            let c_db_ok = smt.bv_const(response_code(HwResponse::DoorbellAccepted), out_bits);
            let c_ack_ok = smt.bv_const(response_code(HwResponse::IrqClearedW1C), out_bits);
            let c_irq_pend = smt.bv_const(response_code(HwResponse::StatusIrqPending), out_bits);

            for t in 3..k {
                let a1 = smt.bv_eq(&act_vars[t - 3], &c_notify);
                let o1 = smt.bv_eq(&out_vars[t - 3], &c_db_ok);
                let a2 = smt.bv_eq(&act_vars[t - 2], &c_notify);
                let o2 = smt.bv_eq(&out_vars[t - 2], &c_db_ok);
                let a3 = smt.bv_eq(&act_vars[t - 1], &c_ack);
                let o3 = smt.bv_eq(&out_vars[t - 1], &c_ack_ok);
                let a4 = smt.bv_eq(&act_vars[t], &c_rd);
                let o4_not_pend = smt.bv_ne(&out_vars[t], &c_irq_pend);

                let p1 = smt.bool_and(a1, o1);
                let p2 = smt.bool_and(a2, o2);
                let p3 = smt.bool_and(a3, o3);
                let p4 = smt.bool_and(a4, o4_not_pend);
                let q12 = smt.bool_and(p1, p2);
                let q34 = smt.bool_and(p3, p4);
                let viol = smt.bool_and(q12, q34);
                any_violation = smt.bool_or(any_violation, viol);
            }
        }
    }

    smt.assert(any_violation);

    match smt.solve() {
        SolveResult::Unsat(cert) => {
            cert.verify()
                .expect("BBC metal-smt slice LRAT proof must verify via stage0-lrat-check");
            let wire = cert
                .verify_binary()
                .expect("BBC metal-smt binary LRAT proof must verify via stage0-lrat-check");
            BmcOutcome::ProvedUnsat {
                lrat_steps: cert.steps.len(),
                lrat_binary_bytes: wire.len(),
            }
        }
        SolveResult::Sat(model) => {
            let mut witness = Vec::with_capacity(k);
            for t in 0..k {
                let code = model.get_var(&format!("act_{t}")).unwrap_or(0) as usize;
                witness.push(alphabet[code.min(n_acts - 1)]);
            }
            // Trim trailing steps beyond the earliest violating prefix on hypothesis
            let trimmed = trim_witness_prefix(hypothesis, prop, &witness);
            BmcOutcome::Counterexample(trimmed)
        }
    }
}

fn trim_witness_prefix(
    hypothesis: &MealyMachine<HwAction, HwResponse>,
    prop: BbcProperty,
    word: &[HwAction],
) -> Vec<HwAction> {
    let mut cur = hypothesis.initial_state();
    let mut seen_iommu = false;
    let mut seen_queue = false;
    let mut hist: Vec<(HwAction, HwResponse)> = Vec::with_capacity(word.len());

    for (i, &act) in word.iter().enumerate() {
        let (next, out) = hypothesis.step(cur, &act).expect("action in alphabet");
        let cur_status = hypothesis
            .step(cur, &HwAction::ReadStatus)
            .map(|(_, o)| o);
        let next_status = hypothesis
            .step(next, &HwAction::ReadStatus)
            .map(|(_, o)| o);
        let cur_fault = matches!(
            cur_status,
            Some(HwResponse::StatusFaultBarrier | HwResponse::StatusFaultIommu)
        );
        let next_fault = matches!(
            next_status,
            Some(HwResponse::StatusFaultBarrier | HwResponse::StatusFaultIommu)
        );
        let cur_irq = cur_status == Some(HwResponse::StatusIrqPending);

        let violated = match prop {
            BbcProperty::NoUnfencedDoorbellAcceptance => {
                act == HwAction::BadUnfencedNotify && !next_fault
            }
            BbcProperty::NoRogueDmaBypass => act == HwAction::BadRogueDma && !next_fault,
            BbcProperty::NoFaultLatchEscape => {
                cur_fault && act != HwAction::Reset && !next_fault
            }
            BbcProperty::NoPrematureDoorbellBeforeIommuAndQueue => {
                out == HwResponse::DoorbellAccepted && !(seen_iommu && seen_queue)
            }
            BbcProperty::NoUnmaskedIrqReentrancy => {
                cur_irq
                    && act == HwAction::BarrierAndNotify
                    && out == HwResponse::DoorbellAccepted
            }
            BbcProperty::TwoDeepDrainPersistence => {
                hist.len() >= 3
                    && hist[hist.len() - 3]
                        == (HwAction::BarrierAndNotify, HwResponse::DoorbellAccepted)
                    && hist[hist.len() - 2]
                        == (HwAction::BarrierAndNotify, HwResponse::DoorbellAccepted)
                    && hist[hist.len() - 1] == (HwAction::AckIrqW1C, HwResponse::IrqClearedW1C)
                    && act == HwAction::ReadStatus
                    && out != HwResponse::StatusIrqPending
            }
        };
        if violated {
            return word[..=i].to_vec();
        }

        if act == HwAction::Reset {
            seen_iommu = false;
            seen_queue = false;
        } else {
            if act == HwAction::LockIommu && out == HwResponse::IommuLockedOk {
                seen_iommu = true;
            }
            if act == HwAction::SetQueueDesc && out == HwResponse::QueueArmedOk {
                seen_queue = true;
            }
        }
        hist.push((act, out));
        cur = next;
    }

    word.to_vec()
}

/// Deterministic XorShift64* PRNG for BBC equivalence walks.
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

/// Interleaved Black-Box Checking (`BBC`) Active $L^*$ Learner.
#[derive(Clone, Debug)]
pub struct InterleavedBbcLearner {
    config: BbcConfig,
}

impl InterleavedBbcLearner {
    pub fn new(config: BbcConfig) -> Self {
        Self { config }
    }

    pub fn with_defaults() -> Self {
        Self::new(BbcConfig::default())
    }

    /// Run the Interleaved Black-Box Checking Active $L^*$ loop against `oracle`.
    pub fn learn_and_check<M>(&self, oracle: &mut M) -> BbcResult
    where
        M: MealyOracle<HwAction, HwResponse> + ?Sized,
    {
        let alphabet = HwAction::all();
        let mut table = ObservationTable::new(alphabet.clone());
        let mut rng = XorShift64::new(self.config.lstar.seed);

        let mut rounds = 0usize;
        let mut equivalence_queries = 0usize;
        let mut counterexamples_processed = 0usize;
        let mut w_method_tests = 0usize;
        let mut random_equiv_tests = 0usize;

        let mut smt_bmc_checks = 0usize;
        let mut smt_unsat_proofs_verified = 0usize;
        let mut total_lrat_steps = 0usize;
        let mut total_lrat_binary_bytes = 0usize;
        let mut bbc_spurious_cex_refined = 0usize;
        let mut confirmed_by_prop: BTreeMap<usize, BbcConfirmedViolation> = BTreeMap::new();

        loop {
            rounds += 1;
            table.make_closed_and_consistent(oracle);
            let hypothesis = table.build_hypothesis(oracle);

            // Phase A: Interleaved metal-smt BMC check on EVERY hypothesis round!
            let mut smt_refined_this_round = false;
            for (prop_idx, &prop) in self.config.properties.iter().enumerate() {
                if confirmed_by_prop.contains_key(&prop_idx) {
                    continue;
                }
                smt_bmc_checks += 1;
                match check_hypothesis_property_smt(&hypothesis, prop, self.config.bmc_horizon) {
                    BmcOutcome::ProvedUnsat {
                        lrat_steps,
                        lrat_binary_bytes,
                    } => {
                        smt_unsat_proofs_verified += 1;
                        total_lrat_steps += lrat_steps;
                        total_lrat_binary_bytes += lrat_binary_bytes;
                    }
                    BmcOutcome::Counterexample(witness) => {
                        let hyp_out = hypothesis.run(&witness);
                        let actual_out = oracle.query(&witness);
                        if hyp_out != actual_out {
                            // Spurious SMT counterexample! Refine observation table immediately!
                            if rounds < self.config.lstar.max_rounds
                                && table.process_counterexample(oracle, &hypothesis, &witness)
                            {
                                bbc_spurious_cex_refined += 1;
                                counterexamples_processed += 1;
                                smt_refined_this_round = true;
                                break;
                            }
                        } else {
                            // Confirmed real bug on the black-box hardware oracle!
                            confirmed_by_prop.insert(
                                prop_idx,
                                BbcConfirmedViolation {
                                    property: prop,
                                    round: rounds,
                                    witness_actions: witness,
                                    actual_outputs: actual_out,
                                },
                            );
                            if self.config.stop_on_confirmed_bug {
                                let violations: Vec<_> =
                                    confirmed_by_prop.into_values().collect();
                                return BbcResult {
                                    telemetry: BbcTelemetry {
                                        lstar: LStarTelemetry {
                                            membership_queries: table.membership_queries(),
                                            equivalence_queries,
                                            counterexamples_processed,
                                            learned_states: hypothesis.num_states(),
                                            rounds,
                                            table_prefixes: table.prefixes().len(),
                                            table_suffixes: table.suffixes().len(),
                                            w_method_tests,
                                            random_equiv_tests,
                                        },
                                        smt_bmc_checks,
                                        smt_unsat_proofs_verified,
                                        total_lrat_steps,
                                        total_lrat_binary_bytes,
                                        bbc_spurious_cex_refined,
                                        bbc_confirmed_violations: violations.len(),
                                    },
                                    machine: hypothesis,
                                    violations,
                                };
                            }
                        }
                    }
                }
            }

            if smt_refined_this_round {
                continue;
            }

            // Phase B: Standard Chow W-Method + randomized conformance equivalence query
            equivalence_queries += 1;
            let cex = find_equivalence_counterexample(
                oracle,
                &hypothesis,
                table.suffixes(),
                &self.config.lstar,
                &mut rng,
                &mut w_method_tests,
                &mut random_equiv_tests,
            );

            match cex {
                Some(counterexample) if rounds < self.config.lstar.max_rounds => {
                    let progressed =
                        table.process_counterexample(oracle, &hypothesis, &counterexample);
                    counterexamples_processed += 1;
                    if !progressed {
                        let violations: Vec<_> = confirmed_by_prop.into_values().collect();
                        return BbcResult {
                            telemetry: BbcTelemetry {
                                lstar: LStarTelemetry {
                                    membership_queries: table.membership_queries(),
                                    equivalence_queries,
                                    counterexamples_processed,
                                    learned_states: hypothesis.num_states(),
                                    rounds,
                                    table_prefixes: table.prefixes().len(),
                                    table_suffixes: table.suffixes().len(),
                                    w_method_tests,
                                    random_equiv_tests,
                                },
                                smt_bmc_checks,
                                smt_unsat_proofs_verified,
                                total_lrat_steps,
                                total_lrat_binary_bytes,
                                bbc_spurious_cex_refined,
                                bbc_confirmed_violations: violations.len(),
                            },
                            machine: hypothesis,
                            violations,
                        };
                    }
                }
                _ => {
                    let violations: Vec<_> = confirmed_by_prop.into_values().collect();
                    return BbcResult {
                        telemetry: BbcTelemetry {
                            lstar: LStarTelemetry {
                                membership_queries: table.membership_queries(),
                                equivalence_queries,
                                counterexamples_processed,
                                learned_states: hypothesis.num_states(),
                                rounds,
                                table_prefixes: table.prefixes().len(),
                                table_suffixes: table.suffixes().len(),
                                w_method_tests,
                                random_equiv_tests,
                            },
                            smt_bmc_checks,
                            smt_unsat_proofs_verified,
                            total_lrat_steps,
                            total_lrat_binary_bytes,
                            bbc_spurious_cex_refined,
                            bbc_confirmed_violations: violations.len(),
                        },
                        machine: hypothesis,
                        violations,
                    };
                }
            }
        }
    }
}

fn find_equivalence_counterexample<M>(
    oracle: &mut M,
    hypothesis: &MealyMachine<HwAction, HwResponse>,
    separating_set: &[Vec<HwAction>],
    cfg: &LStarConfig,
    rng: &mut XorShift64,
    w_method_tests: &mut usize,
    random_equiv_tests: &mut usize,
) -> Option<Vec<HwAction>>
where
    M: MealyOracle<HwAction, HwResponse> + ?Sized,
{
    let alphabet = hypothesis.alphabet();
    let num_states = hypothesis.num_states();

    for depth in 0..=cfg.w_method_depth {
        let mut middle = vec![0usize; depth];
        loop {
            for state in 0..num_states {
                let access = hypothesis.access_prefix(state);
                for suffix in separating_set {
                    let mut word = Vec::with_capacity(access.len() + depth + suffix.len());
                    word.extend_from_slice(access);
                    for &mi in &middle {
                        word.push(alphabet[mi]);
                    }
                    word.extend_from_slice(suffix);

                    *w_method_tests += 1;
                    let hyp_out = hypothesis.run(&word);
                    let act_out = oracle.query(&word);
                    for i in 0..word.len() {
                        if hyp_out[i] != act_out[i] {
                            return Some(word[..=i].to_vec());
                        }
                    }
                }
            }
            if !inc_odometer(&mut middle, alphabet.len()) {
                break;
            }
        }
    }

    let max_len = cfg.max_random_walk_len.max(1);
    for _ in 0..cfg.random_equiv_walks {
        let mut word = Vec::with_capacity(max_len + 8);
        if rng.next_u64() & 1 == 0 {
            let st = rng.next_usize(num_states);
            word.extend_from_slice(hypothesis.access_prefix(st));
        }
        let walk_len = 1 + rng.next_usize(max_len);
        for _ in 0..walk_len {
            word.push(alphabet[rng.next_usize(alphabet.len())]);
        }
        if !separating_set.is_empty() && (rng.next_u64() & 1 == 0) {
            let suf = &separating_set[rng.next_usize(separating_set.len())];
            word.extend_from_slice(suf);
        }
        *random_equiv_tests += 1;
        let hyp_out = hypothesis.run(&word);
        let act_out = oracle.query(&word);
        for i in 0..word.len() {
            if hyp_out[i] != act_out[i] {
                return Some(word[..=i].to_vec());
            }
        }
    }

    None
}

fn inc_odometer(digits: &mut [usize], radix: usize) -> bool {
    for d in digits.iter_mut().rev() {
        *d += 1;
        if *d < radix {
            return true;
        }
        *d = 0;
    }
    false
}

/// Encode an [`HcdContract`] into a canonical CRC32-authenticated `HCD1` binary envelope:
/// `[0..4] "HCD1" | [4..8] schema_version | [8..12] state_count | [12..16] contract_crc32 |
///  [16..20] payload_len | [20..24] envelope_crc32 | [24..] canonical UTF-8 TOML payload`.
pub fn encode_hcd1_binary(contract: &HcdContract) -> Vec<u8> {
    let toml = export_hcd_toml(contract);
    let payload = toml.as_bytes();
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&HCD1_MAGIC);
    out.extend_from_slice(&contract.schema_version.to_le_bytes());
    out.extend_from_slice(&contract.state_count.to_le_bytes());
    out.extend_from_slice(&contract.contract_crc32.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let env_crc = crc32_ieee(payload);
    out.extend_from_slice(&env_crc.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Verify an `HCD1` binary envelope's magic, version, length, and CRC32, returning `(state_count, contract_crc32)`.
pub fn verify_hcd1_binary(bytes: &[u8]) -> Result<(u32, u32), &'static str> {
    if bytes.len() < 24 {
        return Err("HCD1 buffer truncated");
    }
    if bytes[0..4] != HCD1_MAGIC {
        return Err("invalid HCD1 magic");
    }
    let schema_ver = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if schema_ver != 1 {
        return Err("unsupported HCD1 schema version");
    }
    let state_count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let contract_crc = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let payload_len = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let env_crc = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if bytes.len() != 24 + payload_len {
        return Err("HCD1 payload length mismatch");
    }
    let actual_crc = crc32_ieee(&bytes[24..]);
    if actual_crc != env_crc {
        return Err("HCD1 envelope CRC32 mismatch");
    }
    Ok((state_count, contract_crc))
}

/// End-to-end Interleaved BBC Active $L^*$ learning + `HCD1` binary & TOML/JSON/SMT-LIB2 emission.
pub fn learn_and_emit_hcd_bbc<M>(
    oracle: &mut M,
    passive_events: &[vmt_format::VmtEvent],
    hcd_cfg: &LearnHcdConfig,
    bbc_cfg: &BbcConfig,
) -> BbcHcdBundle
where
    M: MealyOracle<HwAction, HwResponse> + ?Sized,
{
    let learner = InterleavedBbcLearner::new(bbc_cfg.clone());
    let bbc_res = learner.learn_and_check(oracle);

    // Emit canonical HcdContract using the verified oracle (already minimized & BBC-checked)
    let _passive = classify_vmt_events(
        passive_events,
        hcd_cfg.mmio_base,
        hcd_cfg.iommu_aperture_base,
        hcd_cfg.iommu_aperture_size,
    );
    let hcd = learn_and_emit_hcd(oracle, passive_events, hcd_cfg);
    assert_eq!(
        hcd.machine.num_states(),
        bbc_res.machine.num_states(),
        "BBC and HCD minimized Mealy state counts must agree"
    );
    let hcd1_binary = encode_hcd1_binary(&hcd.contract);
    let hcd1_crc32 = crc32_ieee(&hcd1_binary);

    BbcHcdBundle {
        hcd,
        bbc_telemetry: bbc_res.telemetry,
        violations: bbc_res.violations,
        hcd1_binary,
        hcd1_crc32,
    }
}
