//! `vm-trace-learn` — Active Angluin $L^*$ Mealy Automaton Learner, Realistic Hardware
//! Peripheral Oracles, and Real QEMU / Apple `m1n1` Trace Log Importers for Verified Metal
//! (`Trace2FSM` Phase M2/M3).
//!
//! Zero external Rust crates (`std` + local `vmt-format` only).

pub mod importers;
pub mod lstar;
pub mod oracle;

pub use crate::importers::{
    LearnHcdConfig, LearnedHcdBundle, PassiveTraceAnalysis, classify_vmt_events,
    import_m1n1_hypervisor_log, import_qemu_mmio_log, learn_and_emit_hcd,
};
pub use crate::lstar::{
    Counterexample, EquivalenceReport, LStarConfig, LStarLearner, LStarResult, LStarTelemetry,
    MealyMachine, MealyOracle, ObservationTable, verify_equivalence,
};
pub use crate::oracle::{
    AppleDcpDartOracle, HwAction, HwResponse, NvmeQueueOracle, PeripheralProfile, VirtioNetOracle,
};
