//! `vm-trace-learn` — Active Angluin $L^*$ + Interleaved Black-Box Checking (`BBC`,
//! `arXiv:2512.07434`) Mealy Automaton Learner backed by `metal-smt` `QF_BV` + `LRAT`,
//! Realistic Hardware Peripheral Twins, and Real QEMU / Apple `m1n1` Trace Log Importers.
//!
//! Zero external third-party crates (`std` + local `metal-smt` + `vmt-format` only).

pub mod bbc;
pub mod importers;
pub mod lstar;
pub mod oracle;
pub mod qtest_bbc;

pub use crate::bbc::{
    BbcConfig, BbcConfirmedViolation, BbcHcdBundle, BbcProperty, BbcResult, BbcTelemetry,
    HCD1_MAGIC, InterleavedBbcLearner, encode_hcd1_binary, learn_and_emit_hcd_bbc,
    verify_hcd1_binary,
};
pub use crate::importers::{
    LearnHcdConfig, LearnedHcdBundle, PassiveTraceAnalysis, classify_vmt_events,
    import_m1n1_hypervisor_log, import_qemu_mmio_log, learn_and_emit_hcd,
};
pub use crate::lstar::{
    Counterexample, EquivalenceReport, LStarConfig, LStarLearner, LStarResult, LStarTelemetry,
    MealyMachine, MealyOracle, ObservationTable, verify_equivalence,
};
pub use crate::oracle::{
    AppleDcpDartOracle, BuggyDeviceMutant, BuggyMutantKind, HwAction, HwResponse, NvmeQueueOracle,
    PeripheralProfile, Smmuv3VtdOracle, VirtioBlkOracle, VirtioNetOracle,
};
pub use crate::qtest_bbc::{
    DiscoveredQtestDevice, MockQtestTransport, QemuQtestProcess, QtestDeviceKind, QtestError,
    QtestHardwareOracle, QtestIrqEvent, QtestReply, QtestTransport, QtestTransportStats,
    Stage0GuardMode, discover_qtest_device, parse_qtest_line, pci_cfg_read8, pci_cfg_read32,
    pci_cfg_write32,
};
