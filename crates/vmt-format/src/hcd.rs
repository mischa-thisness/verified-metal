//! Canonical `.hcd` (Hardware Contract Descriptor) data model and deterministic
//! TOML, JSON, and `QF_ABV` SMT-LIB2 assertion exporters.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::crc32::crc32_ieee;
use crate::vmt::TargetArch;

/// Canonical `.hcd` schema version.
pub const HCD_SCHEMA_VERSION: u32 = 1;

/// Classified MMIO/IOMMU register archetype (matching `vm-trace-wasm`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HcdRegisterClass {
    Unknown = 0,
    ConfigCtrl = 1,
    StatusPoll = 2,
    W1cIrq = 3,
    DmaRingBase = 4,
    Doorbell = 5,
    DataFifo = 6,
    IommuCtrl = 7,
}

impl HcdRegisterClass {
    /// Returns the canonical uppercase identifier for this register archetype.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "UNKNOWN",
            Self::ConfigCtrl => "CONFIG_CTRL",
            Self::StatusPoll => "STATUS_POLL",
            Self::W1cIrq => "W1C_IRQ",
            Self::DmaRingBase => "DMA_RING_BASE",
            Self::Doorbell => "DOORBELL",
            Self::DataFifo => "DATA_FIFO",
            Self::IommuCtrl => "IOMMU_CTRL",
        }
    }

    /// Parses a canonical register archetype identifier.
    #[inline]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw {
            "UNKNOWN" => Some(Self::Unknown),
            "CONFIG_CTRL" => Some(Self::ConfigCtrl),
            "STATUS_POLL" => Some(Self::StatusPoll),
            "W1C_IRQ" => Some(Self::W1cIrq),
            "DMA_RING_BASE" => Some(Self::DmaRingBase),
            "DOORBELL" => Some(Self::Doorbell),
            "DATA_FIFO" => Some(Self::DataFifo),
            "IOMMU_CTRL" => Some(Self::IommuCtrl),
            _ => None,
        }
    }
}

/// A single learned/classified hardware register in an `.hcd` contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcdRegister {
    pub name: String,
    pub phys_addr: u64,
    pub offset: u64,
    pub width_bytes: u8,
    pub class: HcdRegisterClass,
    pub readable: bool,
    pub writable: bool,
    pub requires_pre_barrier: bool,
    pub requires_iommu_lock: bool,
    pub confidence_pct: u8,
}

/// A learned Mealy FSM state in an `.hcd` contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcdState {
    pub id: u32,
    pub label: String,
    pub access_sequence: Vec<String>,
    pub is_initial: bool,
    pub is_fault: bool,
}

/// A learned Mealy FSM transition `(from_state, input_symbol) -> (to_state, output_symbol)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcdTransition {
    pub from_state: u32,
    pub from_label: String,
    pub input_symbol: String,
    pub output_symbol: String,
    pub to_state: u32,
    pub to_label: String,
    pub is_fault: bool,
    pub requires_barrier: bool,
    pub requires_iommu_lock: bool,
}

/// Formal hardware safety invariant category emitted into `.hcd` and `QF_ABV` SMT-LIB2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HcdInvariantKind {
    MmioApertureBound,
    IommuDmaContainment,
    BarrierBeforeDoorbell,
    W1cIrqAcknowledge,
    FaultTransitionGuard,
    BoundedStatusPoll,
}

impl HcdInvariantKind {
    /// Returns the canonical invariant kind name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MmioApertureBound => "MMIO_APERTURE_BOUND",
            Self::IommuDmaContainment => "IOMMU_DMA_CONTAINMENT",
            Self::BarrierBeforeDoorbell => "BARRIER_BEFORE_DOORBELL",
            Self::W1cIrqAcknowledge => "W1C_IRQ_ACKNOWLEDGE",
            Self::FaultTransitionGuard => "FAULT_TRANSITION_GUARD",
            Self::BoundedStatusPoll => "BOUNDED_STATUS_POLL",
        }
    }

    /// Parses a canonical invariant kind identifier.
    #[inline]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw {
            "MMIO_APERTURE_BOUND" => Some(Self::MmioApertureBound),
            "IOMMU_DMA_CONTAINMENT" => Some(Self::IommuDmaContainment),
            "BARRIER_BEFORE_DOORBELL" => Some(Self::BarrierBeforeDoorbell),
            "W1C_IRQ_ACKNOWLEDGE" => Some(Self::W1cIrqAcknowledge),
            "FAULT_TRANSITION_GUARD" => Some(Self::FaultTransitionGuard),
            "BOUNDED_STATUS_POLL" => Some(Self::BoundedStatusPoll),
            _ => None,
        }
    }
}

/// A formal hardware contract invariant carried inside an `.hcd` descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcdInvariant {
    pub id: String,
    pub kind: HcdInvariantKind,
    pub description: String,
    pub smt_assertion: String,
}

/// Complete canonical `.hcd` (Hardware Contract Descriptor) for a learned peripheral.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcdContract {
    pub schema_version: u32,
    pub device_id: String,
    pub compatible: String,
    pub target_arch: TargetArch,
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub iommu_aperture_base: u64,
    pub iommu_aperture_size: u64,
    pub stage0_monitor_base: u64,
    pub stage0_monitor_size: u64,
    pub initial_state: u32,
    pub state_count: u32,
    pub states: Vec<HcdState>,
    pub registers: Vec<HcdRegister>,
    pub transitions: Vec<HcdTransition>,
    pub invariants: Vec<HcdInvariant>,
    pub contract_crc32: u32,
}

impl HcdContract {
    /// Recomputes and updates `self.contract_crc32` deterministically from the canonical
    /// TOML body (with `contract_crc32` normalized to 0 before hashing).
    pub fn recompute_crc32(&mut self) -> u32 {
        let prev = self.contract_crc32;
        self.contract_crc32 = 0;
        let canonical = export_hcd_toml(self);
        let crc = crc32_ieee(canonical.as_bytes());
        let _ = prev;
        self.contract_crc32 = crc;
        crc
    }
}

fn push_escaped_quoted(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Deterministically exports an [`HcdContract`] to canonical TOML text.
pub fn export_hcd_toml(contract: &HcdContract) -> String {
    let mut out = String::new();
    out.push_str("# Verified Metal Hardware Contract Descriptor (.hcd)\n");
    out.push_str("[contract]\n");
    let _ = writeln!(out, "schema_version = {}", contract.schema_version);
    out.push_str("device_id = ");
    push_escaped_quoted(&mut out, &contract.device_id);
    out.push('\n');
    out.push_str("compatible = ");
    push_escaped_quoted(&mut out, &contract.compatible);
    out.push('\n');
    let _ = writeln!(out, "target_arch = \"{}\"", contract.target_arch.as_str());
    let _ = writeln!(out, "initial_state = {}", contract.initial_state);
    let _ = writeln!(out, "state_count = {}", contract.state_count);
    let _ = writeln!(out, "contract_crc32 = \"0x{:08x}\"", contract.contract_crc32);

    out.push_str("\n[apertures]\n");
    let _ = writeln!(out, "mmio_base = \"0x{:016x}\"", contract.mmio_base);
    let _ = writeln!(out, "mmio_size = \"0x{:016x}\"", contract.mmio_size);
    let _ = writeln!(
        out,
        "iommu_aperture_base = \"0x{:016x}\"",
        contract.iommu_aperture_base
    );
    let _ = writeln!(
        out,
        "iommu_aperture_size = \"0x{:016x}\"",
        contract.iommu_aperture_size
    );
    let _ = writeln!(
        out,
        "stage0_monitor_base = \"0x{:016x}\"",
        contract.stage0_monitor_base
    );
    let _ = writeln!(
        out,
        "stage0_monitor_size = \"0x{:016x}\"",
        contract.stage0_monitor_size
    );

    for st in &contract.states {
        out.push_str("\n[[states]]\n");
        let _ = writeln!(out, "id = {}", st.id);
        out.push_str("label = ");
        push_escaped_quoted(&mut out, &st.label);
        out.push('\n');
        let _ = writeln!(out, "is_initial = {}", st.is_initial);
        let _ = writeln!(out, "is_fault = {}", st.is_fault);
        out.push_str("access_sequence = [");
        for (i, sym) in st.access_sequence.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            push_escaped_quoted(&mut out, sym);
        }
        out.push_str("]\n");
    }

    for reg in &contract.registers {
        out.push_str("\n[[registers]]\n");
        out.push_str("name = ");
        push_escaped_quoted(&mut out, &reg.name);
        out.push('\n');
        let _ = writeln!(out, "phys_addr = \"0x{:016x}\"", reg.phys_addr);
        let _ = writeln!(out, "offset = \"0x{:08x}\"", reg.offset);
        let _ = writeln!(out, "width_bytes = {}", reg.width_bytes);
        let _ = writeln!(out, "class = \"{}\"", reg.class.as_str());
        let _ = writeln!(out, "readable = {}", reg.readable);
        let _ = writeln!(out, "writable = {}", reg.writable);
        let _ = writeln!(out, "requires_pre_barrier = {}", reg.requires_pre_barrier);
        let _ = writeln!(out, "requires_iommu_lock = {}", reg.requires_iommu_lock);
        let _ = writeln!(out, "confidence_pct = {}", reg.confidence_pct);
    }

    for tr in &contract.transitions {
        out.push_str("\n[[transitions]]\n");
        let _ = writeln!(out, "from_state = {}", tr.from_state);
        out.push_str("from_label = ");
        push_escaped_quoted(&mut out, &tr.from_label);
        out.push('\n');
        out.push_str("input_symbol = ");
        push_escaped_quoted(&mut out, &tr.input_symbol);
        out.push('\n');
        out.push_str("output_symbol = ");
        push_escaped_quoted(&mut out, &tr.output_symbol);
        out.push('\n');
        let _ = writeln!(out, "to_state = {}", tr.to_state);
        out.push_str("to_label = ");
        push_escaped_quoted(&mut out, &tr.to_label);
        out.push('\n');
        let _ = writeln!(out, "is_fault = {}", tr.is_fault);
        let _ = writeln!(out, "requires_barrier = {}", tr.requires_barrier);
        let _ = writeln!(out, "requires_iommu_lock = {}", tr.requires_iommu_lock);
    }

    for inv in &contract.invariants {
        out.push_str("\n[[invariants]]\n");
        out.push_str("id = ");
        push_escaped_quoted(&mut out, &inv.id);
        out.push('\n');
        let _ = writeln!(out, "kind = \"{}\"", inv.kind.as_str());
        out.push_str("description = ");
        push_escaped_quoted(&mut out, &inv.description);
        out.push('\n');
        out.push_str("smt_assertion = ");
        push_escaped_quoted(&mut out, &inv.smt_assertion);
        out.push('\n');
    }

    out
}

/// Deterministically exports an [`HcdContract`] to canonical pretty-printed JSON.
pub fn export_hcd_json(contract: &HcdContract) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", contract.schema_version);
    out.push_str("  \"device_id\": ");
    push_escaped_quoted(&mut out, &contract.device_id);
    out.push_str(",\n");
    out.push_str("  \"compatible\": ");
    push_escaped_quoted(&mut out, &contract.compatible);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"target_arch\": \"{}\",", contract.target_arch.as_str());
    let _ = writeln!(out, "  \"mmio_base\": \"0x{:016x}\",", contract.mmio_base);
    let _ = writeln!(out, "  \"mmio_size\": \"0x{:016x}\",", contract.mmio_size);
    let _ = writeln!(
        out,
        "  \"iommu_aperture_base\": \"0x{:016x}\",",
        contract.iommu_aperture_base
    );
    let _ = writeln!(
        out,
        "  \"iommu_aperture_size\": \"0x{:016x}\",",
        contract.iommu_aperture_size
    );
    let _ = writeln!(
        out,
        "  \"stage0_monitor_base\": \"0x{:016x}\",",
        contract.stage0_monitor_base
    );
    let _ = writeln!(
        out,
        "  \"stage0_monitor_size\": \"0x{:016x}\",",
        contract.stage0_monitor_size
    );
    let _ = writeln!(out, "  \"initial_state\": {},", contract.initial_state);
    let _ = writeln!(out, "  \"state_count\": {},", contract.state_count);
    let _ = writeln!(
        out,
        "  \"contract_crc32\": \"0x{:08x}\",",
        contract.contract_crc32
    );

    out.push_str("  \"states\": [\n");
    for (i, st) in contract.states.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"id\": {},", st.id);
        out.push_str("      \"label\": ");
        push_escaped_quoted(&mut out, &st.label);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"is_initial\": {},", st.is_initial);
        let _ = writeln!(out, "      \"is_fault\": {},", st.is_fault);
        out.push_str("      \"access_sequence\": [");
        for (j, sym) in st.access_sequence.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            push_escaped_quoted(&mut out, sym);
        }
        out.push_str("]\n");
        if i + 1 < contract.states.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ],\n");

    out.push_str("  \"registers\": [\n");
    for (i, reg) in contract.registers.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"name\": ");
        push_escaped_quoted(&mut out, &reg.name);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"phys_addr\": \"0x{:016x}\",", reg.phys_addr);
        let _ = writeln!(out, "      \"offset\": \"0x{:08x}\",", reg.offset);
        let _ = writeln!(out, "      \"width_bytes\": {},", reg.width_bytes);
        let _ = writeln!(out, "      \"class\": \"{}\",", reg.class.as_str());
        let _ = writeln!(out, "      \"readable\": {},", reg.readable);
        let _ = writeln!(out, "      \"writable\": {},", reg.writable);
        let _ = writeln!(
            out,
            "      \"requires_pre_barrier\": {},",
            reg.requires_pre_barrier
        );
        let _ = writeln!(
            out,
            "      \"requires_iommu_lock\": {},",
            reg.requires_iommu_lock
        );
        let _ = writeln!(out, "      \"confidence_pct\": {}", reg.confidence_pct);
        if i + 1 < contract.registers.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ],\n");

    out.push_str("  \"transitions\": [\n");
    for (i, tr) in contract.transitions.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"from_state\": {},", tr.from_state);
        out.push_str("      \"from_label\": ");
        push_escaped_quoted(&mut out, &tr.from_label);
        out.push_str(",\n");
        out.push_str("      \"input_symbol\": ");
        push_escaped_quoted(&mut out, &tr.input_symbol);
        out.push_str(",\n");
        out.push_str("      \"output_symbol\": ");
        push_escaped_quoted(&mut out, &tr.output_symbol);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"to_state\": {},", tr.to_state);
        out.push_str("      \"to_label\": ");
        push_escaped_quoted(&mut out, &tr.to_label);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"is_fault\": {},", tr.is_fault);
        let _ = writeln!(out, "      \"requires_barrier\": {},", tr.requires_barrier);
        let _ = writeln!(
            out,
            "      \"requires_iommu_lock\": {}",
            tr.requires_iommu_lock
        );
        if i + 1 < contract.transitions.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ],\n");

    out.push_str("  \"invariants\": [\n");
    for (i, inv) in contract.invariants.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"id\": ");
        push_escaped_quoted(&mut out, &inv.id);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"kind\": \"{}\",", inv.kind.as_str());
        out.push_str("      \"description\": ");
        push_escaped_quoted(&mut out, &inv.description);
        out.push_str(",\n");
        out.push_str("      \"smt_assertion\": ");
        push_escaped_quoted(&mut out, &inv.smt_assertion);
        out.push('\n');
        if i + 1 < contract.invariants.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn sanitize_smt_symbol(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.is_empty() || s.as_bytes()[0].is_ascii_digit() {
        let mut prefixed = String::with_capacity(s.len() + 2);
        prefixed.push_str("s_");
        prefixed.push_str(&s);
        prefixed
    } else {
        s
    }
}

/// Deterministic `QF_ABV` SMT-LIB2 exporter compiling an [`HcdContract`] directly into
/// bitvector-and-array formal constraints for `metal-smt` or Z3.
pub fn export_hcd_smtlib(contract: &HcdContract) -> String {
    let mut out = String::new();
    let mmio_limit = contract.mmio_base.saturating_add(contract.mmio_size);
    let iommu_limit = contract
        .iommu_aperture_base
        .saturating_add(contract.iommu_aperture_size);
    let stage0_limit = contract
        .stage0_monitor_base
        .saturating_add(contract.stage0_monitor_size);

    let _ = writeln!(
        out,
        "; Verified Metal Trace2FSM Hardware Contract (.hcd -> QF_ABV SMT-LIB2)"
    );
    let _ = writeln!(
        out,
        "; Device: {} ({}) | Arch: {} | States: {} | CRC32: 0x{:08x}",
        contract.device_id,
        contract.compatible,
        contract.target_arch.as_str(),
        contract.state_count,
        contract.contract_crc32
    );
    out.push_str("(set-logic QF_ABV)\n\n");

    // 1. Hardware capability aperture constants (64-bit bitvectors)
    let _ = writeln!(
        out,
        "(define-fun MMIO_BASE () (_ BitVec 64) #x{:016x})",
        contract.mmio_base
    );
    let _ = writeln!(
        out,
        "(define-fun MMIO_LIMIT () (_ BitVec 64) #x{:016x})",
        mmio_limit
    );
    let _ = writeln!(
        out,
        "(define-fun IOMMU_BASE () (_ BitVec 64) #x{:016x})",
        contract.iommu_aperture_base
    );
    let _ = writeln!(
        out,
        "(define-fun IOMMU_LIMIT () (_ BitVec 64) #x{:016x})",
        iommu_limit
    );
    let _ = writeln!(
        out,
        "(define-fun STAGE0_BASE () (_ BitVec 64) #x{:016x})",
        contract.stage0_monitor_base
    );
    let _ = writeln!(
        out,
        "(define-fun STAGE0_LIMIT () (_ BitVec 64) #x{:016x})\n",
        stage0_limit
    );

    // 2. Symbolic transition & hardware-memory variables (BitVec + Array sorts for QF_ABV)
    out.push_str("(declare-const cur_state (_ BitVec 32))\n");
    out.push_str("(declare-const next_state (_ BitVec 32))\n");
    out.push_str("(declare-const action_id (_ BitVec 32))\n");
    out.push_str("(declare-const mmio_addr (_ BitVec 64))\n");
    out.push_str("(declare-const mmio_width (_ BitVec 64))\n");
    out.push_str("(declare-const dma_ptr (_ BitVec 64))\n");
    out.push_str("(declare-const dma_len (_ BitVec 64))\n");
    out.push_str("(declare-const barrier_pre Bool)\n");
    out.push_str("(declare-const iommu_locked Bool)\n");
    out.push_str("(declare-const is_doorbell_write Bool)\n");
    out.push_str("(declare-const is_dma_base_write Bool)\n");
    out.push_str("(declare-const irq_pending_mask (_ BitVec 32))\n");
    out.push_str("(declare-const irq_w1c_write (_ BitVec 32))\n");
    out.push_str("(declare-const iommu_allow (Array (_ BitVec 64) Bool))\n");
    out.push_str("(declare-const reg_file (Array (_ BitVec 64) (_ BitVec 64)))\n\n");

    // 3. Core safety predicates
    out.push_str(
        "(define-fun in_mmio_aperture ((addr (_ BitVec 64)) (width (_ BitVec 64))) Bool\n  \
         (and (bvugt width #x0000000000000000)\n       \
              (bvuge addr MMIO_BASE)\n       \
              (bvule (bvadd addr width) MMIO_LIMIT)\n       \
              (bvuge (bvadd addr width) addr)))\n\n",
    );
    out.push_str(
        "(define-fun in_iommu_aperture ((ptr (_ BitVec 64)) (len (_ BitVec 64))) Bool\n  \
         (and (bvugt len #x0000000000000000)\n       \
              (bvuge ptr IOMMU_BASE)\n       \
              (bvule (bvadd ptr len) IOMMU_LIMIT)\n       \
              (bvuge (bvadd ptr len) ptr)))\n\n",
    );
    out.push_str(
        "(define-fun disjoint_from_stage0 ((ptr (_ BitVec 64)) (len (_ BitVec 64))) Bool\n  \
         (or (bvule (bvadd ptr len) STAGE0_BASE)\n      \
             (bvuge ptr STAGE0_LIMIT)))\n\n",
    );

    // 4. Learned fault-state predicate
    let fault_states: Vec<u32> = contract
        .states
        .iter()
        .filter(|s| s.is_fault)
        .map(|s| s.id)
        .collect();
    out.push_str("(define-fun is_fault_state ((s (_ BitVec 32))) Bool\n  ");
    if fault_states.is_empty() {
        out.push_str("false)\n\n");
    } else if fault_states.len() == 1 {
        let _ = writeln!(out, "(= s #x{:08x}))\n", fault_states[0]);
    } else {
        out.push_str("(or");
        for sid in &fault_states {
            let _ = write!(out, " (= s #x{:08x})", sid);
        }
        out.push_str("))\n\n");
    }

    // 5. Assign deterministic numeric IDs to unique input symbols
    let mut symbols: Vec<&str> = Vec::new();
    for tr in &contract.transitions {
        if !symbols.contains(&tr.input_symbol.as_str()) {
            symbols.push(tr.input_symbol.as_str());
        }
    }
    for (idx, sym) in symbols.iter().enumerate() {
        let _ = writeln!(
            out,
            "(define-fun ACT_{} () (_ BitVec 32) #x{:08x})",
            sanitize_smt_symbol(sym),
            idx as u32
        );
    }
    if !symbols.is_empty() {
        out.push('\n');
    }

    // 6. Learned safe vs fault Mealy transition relation predicates
    let safe_transitions: Vec<&HcdTransition> = contract
        .transitions
        .iter()
        .filter(|t| !t.is_fault)
        .collect();
    let fault_transitions: Vec<&HcdTransition> =
        contract.transitions.iter().filter(|t| t.is_fault).collect();

    out.push_str(
        "(define-fun learned_safe_step ((s (_ BitVec 32)) (a (_ BitVec 32)) (ns (_ BitVec 32))) Bool\n  ",
    );
    if safe_transitions.is_empty() {
        out.push_str("false)\n\n");
    } else if safe_transitions.len() == 1 {
        let tr = safe_transitions[0];
        let act_sym = sanitize_smt_symbol(&tr.input_symbol);
        let _ = writeln!(
            out,
            "(and (= s #x{:08x}) (= a ACT_{}) (= ns #x{:08x})))\n",
            tr.from_state, act_sym, tr.to_state
        );
    } else {
        out.push_str("(or\n");
        for tr in &safe_transitions {
            let act_sym = sanitize_smt_symbol(&tr.input_symbol);
            let _ = writeln!(
                out,
                "    (and (= s #x{:08x}) (= a ACT_{}) (= ns #x{:08x}))",
                tr.from_state, act_sym, tr.to_state
            );
        }
        out.push_str("  ))\n\n");
    }

    out.push_str(
        "(define-fun learned_fault_step ((s (_ BitVec 32)) (a (_ BitVec 32)) (ns (_ BitVec 32))) Bool\n  ",
    );
    if fault_transitions.is_empty() {
        out.push_str("false)\n\n");
    } else if fault_transitions.len() == 1 {
        let tr = fault_transitions[0];
        let act_sym = sanitize_smt_symbol(&tr.input_symbol);
        let _ = writeln!(
            out,
            "(and (= s #x{:08x}) (= a ACT_{}) (= ns #x{:08x})))\n",
            tr.from_state, act_sym, tr.to_state
        );
    } else {
        out.push_str("(or\n");
        for tr in &fault_transitions {
            let act_sym = sanitize_smt_symbol(&tr.input_symbol);
            let _ = writeln!(
                out,
                "    (and (= s #x{:08x}) (= a ACT_{}) (= ns #x{:08x}))",
                tr.from_state, act_sym, tr.to_state
            );
        }
        out.push_str("  ))\n\n");
    }

    // 7. Classified register address whitelist predicate
    out.push_str("(define-fun is_classified_reg ((addr (_ BitVec 64))) Bool\n  ");
    if contract.registers.is_empty() {
        out.push_str("(in_mmio_aperture addr #x0000000000000004))\n\n");
    } else if contract.registers.len() == 1 {
        let _ = writeln!(out, "(= addr #x{:016x}))\n", contract.registers[0].phys_addr);
    } else {
        out.push_str("(or");
        for reg in &contract.registers {
            let _ = write!(out, " (= addr #x{:016x})", reg.phys_addr);
        }
        out.push_str("))\n\n");
    }

    // 8. Core contract assertions
    out.push_str("; --- Contract Safety Invariants ---\n");
    out.push_str("(assert (bvult cur_state #x");
    let _ = writeln!(out, "{:08x}))", contract.state_count.max(1));
    out.push_str("(assert (bvult next_state #x");
    let _ = writeln!(out, "{:08x}))", contract.state_count.max(1));
    out.push_str(
        "(assert (or (learned_safe_step cur_state action_id next_state)\n            \
                     (learned_fault_step cur_state action_id next_state)))\n",
    );
    out.push_str(
        "(assert (=> (not (is_fault_state next_state))\n            \
                     (and (in_mmio_aperture mmio_addr mmio_width)\n                 \
                          (=> is_doorbell_write (and barrier_pre iommu_locked))\n                 \
                          (=> is_dma_base_write\n                     \
                              (and iommu_locked\n                          \
                                   (in_iommu_aperture dma_ptr dma_len)\n                          \
                                   (disjoint_from_stage0 dma_ptr dma_len)\n                          \
                                   (select iommu_allow dma_ptr))))))\n",
    );
    // Stage-0 monitor array non-aliasing guard (QF_ABV Array theory)
    out.push_str(
        "(assert (=> (and (bvuge dma_ptr STAGE0_BASE) (bvult dma_ptr STAGE0_LIMIT))\n            \
                     (not (select iommu_allow dma_ptr))))\n",
    );
    // Register file well-typed read consistency (QF_ABV Array store/select witness)
    out.push_str(
        "(assert (= (select (store reg_file mmio_addr #x0000000000000000) mmio_addr)\n           \
                    #x0000000000000000))\n",
    );
    // Fault transitions strictly trap into fault states
    out.push_str(
        "(assert (=> (learned_fault_step cur_state action_id next_state)\n            \
                     (is_fault_state next_state)))\n",
    );
    // W1C IRQ clear rule
    out.push_str(
        "(assert (=> (not (= irq_pending_mask #x00000000))\n            \
                     (= (bvand irq_pending_mask (bvnot irq_w1c_write)) #x00000000)))\n",
    );

    // Emit any additional custom SMT assertions carried on HcdInvariant items
    for inv in &contract.invariants {
        let trimmed = inv.smt_assertion.trim();
        if !trimmed.is_empty() {
            let _ = writeln!(out, "; Invariant {}: {}", inv.id, inv.description);
            if trimmed.starts_with("(assert") {
                out.push_str(trimmed);
                out.push('\n');
            } else {
                let _ = writeln!(out, "(assert {})", trimmed);
            }
        }
    }

    out.push_str("\n(check-sat)\n");
    out
}

/// Errors raised while deserializing or verifying a canonical `.hcd` TOML contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HcdParseError {
    /// Syntactically malformed section header, key-value assignment, escape sequence, or array.
    InvalidSyntax { line: usize, message: &'static str },
    /// Unrecognized `[section]` or `[[array_table]]` header.
    UnknownSection { line: usize, section: String },
    /// Unrecognized field key inside a known section.
    UnknownField {
        line: usize,
        section: &'static str,
        field: String,
    },
    /// Duplicate field key inside the same table or array-table element.
    DuplicateField {
        line: usize,
        section: &'static str,
        field: &'static str,
    },
    /// Required top-level table section was absent.
    MissingSection(&'static str),
    /// Required field was absent from a table or array-table element.
    MissingField {
        section: &'static str,
        field: &'static str,
    },
    /// Field value had an invalid type, integer/hex encoding, or enum variant name.
    InvalidValue {
        line: usize,
        field: &'static str,
        message: &'static str,
    },
    /// `.hcd` `schema_version` does not match [`HCD_SCHEMA_VERSION`].
    UnsupportedSchemaVersion(u32),
    /// Declared `contract_crc32` does not match the recomputed canonical IEEE 802.3 CRC-32.
    CrcMismatch { expected: u32, actual: u32 },
}

impl fmt::Display for HcdParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyntax { line, message } => {
                write!(f, ".hcd syntax error at line {}: {}", line, message)
            }
            Self::UnknownSection { line, section } => {
                write!(f, "unknown .hcd section '{}' at line {}", section, line)
            }
            Self::UnknownField {
                line,
                section,
                field,
            } => {
                write!(
                    f,
                    "unknown .hcd field '{}' in [{}] at line {}",
                    field, section, line
                )
            }
            Self::DuplicateField {
                line,
                section,
                field,
            } => {
                write!(
                    f,
                    "duplicate .hcd field '{}' in [{}] at line {}",
                    field, section, line
                )
            }
            Self::MissingSection(section) => {
                write!(f, "missing required .hcd section [{}]", section)
            }
            Self::MissingField { section, field } => {
                write!(
                    f,
                    "missing required .hcd field '{}' in [{}]",
                    field, section
                )
            }
            Self::InvalidValue {
                line,
                field,
                message,
            } => {
                write!(
                    f,
                    "invalid value for .hcd field '{}' at line {}: {}",
                    field, line, message
                )
            }
            Self::UnsupportedSchemaVersion(v) => {
                write!(
                    f,
                    "unsupported .hcd schema_version {} (expected {})",
                    v, HCD_SCHEMA_VERSION
                )
            }
            Self::CrcMismatch { expected, actual } => {
                write!(
                    f,
                    ".hcd contract_crc32 mismatch: declared={:#010x}, computed={:#010x}",
                    expected, actual
                )
            }
        }
    }
}

impl core::error::Error for HcdParseError {}

/// Strips a trailing `# ...` TOML comment while preserving `#` inside double-quoted strings.
fn strip_toml_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_quoted_string_prefix(s: &str, line: usize) -> Result<(String, &str), HcdParseError> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(HcdParseError::InvalidSyntax {
            line,
            message: "expected opening '\"' for string literal",
        });
    }
    let body = &s[1..];
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                return Ok((out, &body[idx + 1..]));
            }
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(HcdParseError::InvalidSyntax {
                        line,
                        message: "unterminated escape sequence in string literal",
                    });
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'u' | 'U' => {
                        let digits = if esc == 'u' { 4 } else { 8 };
                        let mut code: u32 = 0;
                        for _ in 0..digits {
                            let Some((_, hex_ch)) = chars.next() else {
                                return Err(HcdParseError::InvalidSyntax {
                                    line,
                                    message: "truncated unicode escape in string literal",
                                });
                            };
                            let Some(d) = hex_ch.to_digit(16) else {
                                return Err(HcdParseError::InvalidSyntax {
                                    line,
                                    message: "invalid hex digit in unicode escape",
                                });
                            };
                            code = (code << 4) | d;
                        }
                        let Some(decoded) = char::from_u32(code) else {
                            return Err(HcdParseError::InvalidSyntax {
                                line,
                                message: "invalid unicode scalar value in escape",
                            });
                        };
                        out.push(decoded);
                    }
                    _ => {
                        return Err(HcdParseError::InvalidSyntax {
                            line,
                            message: "unsupported escape sequence in string literal",
                        });
                    }
                }
            }
            c => out.push(c),
        }
    }
    Err(HcdParseError::InvalidSyntax {
        line,
        message: "unterminated string literal",
    })
}

fn parse_quoted_string(
    val: &str,
    line: usize,
    field: &'static str,
) -> Result<String, HcdParseError> {
    let trimmed = val.trim();
    if !trimmed.starts_with('"') {
        return Err(HcdParseError::InvalidValue {
            line,
            field,
            message: "expected double-quoted string",
        });
    }
    let (parsed, rest) = parse_quoted_string_prefix(trimmed, line)?;
    if !rest.trim().is_empty() {
        return Err(HcdParseError::InvalidSyntax {
            line,
            message: "unexpected trailing tokens after string literal",
        });
    }
    Ok(parsed)
}

fn parse_string_array(
    val: &str,
    line: usize,
    field: &'static str,
) -> Result<Vec<String>, HcdParseError> {
    let trimmed = val.trim();
    let Some(mut rest) = trimmed.strip_prefix('[') else {
        return Err(HcdParseError::InvalidValue {
            line,
            field,
            message: "expected '[' for string array",
        });
    };
    let mut items = Vec::new();
    rest = rest.trim_start();
    if let Some(after) = rest.strip_prefix(']') {
        if !after.trim().is_empty() {
            return Err(HcdParseError::InvalidSyntax {
                line,
                message: "unexpected trailing tokens after ']'",
            });
        }
        return Ok(items);
    }

    loop {
        let (item, after_str) = parse_quoted_string_prefix(rest, line)?;
        items.push(item);
        rest = after_str.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
            if let Some(after_end) = rest.strip_prefix(']') {
                if !after_end.trim().is_empty() {
                    return Err(HcdParseError::InvalidSyntax {
                        line,
                        message: "unexpected trailing tokens after ']'",
                    });
                }
                return Ok(items);
            }
        } else if let Some(after_end) = rest.strip_prefix(']') {
            if !after_end.trim().is_empty() {
                return Err(HcdParseError::InvalidSyntax {
                    line,
                    message: "unexpected trailing tokens after ']'",
                });
            }
            return Ok(items);
        } else {
            return Err(HcdParseError::InvalidSyntax {
                line,
                message: "expected ',' or ']' in string array",
            });
        }
    }
}

fn parse_bool_val(val: &str, line: usize, field: &'static str) -> Result<bool, HcdParseError> {
    match val.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(HcdParseError::InvalidValue {
            line,
            field,
            message: "expected boolean 'true' or 'false'",
        }),
    }
}

fn parse_u8_val(val: &str, line: usize, field: &'static str) -> Result<u8, HcdParseError> {
    val.trim()
        .parse::<u8>()
        .map_err(|_| HcdParseError::InvalidValue {
            line,
            field,
            message: "expected unsigned 8-bit decimal integer",
        })
}

fn parse_u32_val(val: &str, line: usize, field: &'static str) -> Result<u32, HcdParseError> {
    val.trim()
        .parse::<u32>()
        .map_err(|_| HcdParseError::InvalidValue {
            line,
            field,
            message: "expected unsigned 32-bit decimal integer",
        })
}

fn parse_hex_or_dec_u32(val: &str, line: usize, field: &'static str) -> Result<u32, HcdParseError> {
    let trimmed = val.trim();
    let owned: String;
    let raw = if trimmed.starts_with('"') {
        owned = parse_quoted_string(trimmed, line, field)?;
        owned.as_str()
    } else {
        trimmed
    };
    let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        raw.parse::<u32>()
    };
    parsed.map_err(|_| HcdParseError::InvalidValue {
        line,
        field,
        message: "expected 32-bit hex (\"0x...\") or decimal integer",
    })
}

fn parse_hex_or_dec_u64(val: &str, line: usize, field: &'static str) -> Result<u64, HcdParseError> {
    let trimmed = val.trim();
    let owned: String;
    let raw = if trimmed.starts_with('"') {
        owned = parse_quoted_string(trimmed, line, field)?;
        owned.as_str()
    } else {
        trimmed
    };
    let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        raw.parse::<u64>()
    };
    parsed.map_err(|_| HcdParseError::InvalidValue {
        line,
        field,
        message: "expected 64-bit hex (\"0x...\") or decimal integer",
    })
}

fn set_once<T>(
    slot: &mut Option<T>,
    value: T,
    line: usize,
    section: &'static str,
    field: &'static str,
) -> Result<(), HcdParseError> {
    if slot.is_some() {
        return Err(HcdParseError::DuplicateField {
            line,
            section,
            field,
        });
    }
    *slot = Some(value);
    Ok(())
}

fn require_field<T>(
    slot: Option<T>,
    section: &'static str,
    field: &'static str,
) -> Result<T, HcdParseError> {
    slot.ok_or(HcdParseError::MissingField { section, field })
}

#[derive(Default)]
struct ContractSectionBuilder {
    schema_version: Option<u32>,
    device_id: Option<String>,
    compatible: Option<String>,
    target_arch: Option<TargetArch>,
    initial_state: Option<u32>,
    state_count: Option<u32>,
    contract_crc32: Option<u32>,
}

#[derive(Default)]
struct AperturesSectionBuilder {
    mmio_base: Option<u64>,
    mmio_size: Option<u64>,
    iommu_aperture_base: Option<u64>,
    iommu_aperture_size: Option<u64>,
    stage0_monitor_base: Option<u64>,
    stage0_monitor_size: Option<u64>,
}

#[derive(Default)]
struct StateBuilder {
    id: Option<u32>,
    label: Option<String>,
    access_sequence: Option<Vec<String>>,
    is_initial: Option<bool>,
    is_fault: Option<bool>,
}

impl StateBuilder {
    fn finish(self) -> Result<HcdState, HcdParseError> {
        Ok(HcdState {
            id: require_field(self.id, "states", "id")?,
            label: require_field(self.label, "states", "label")?,
            access_sequence: require_field(self.access_sequence, "states", "access_sequence")?,
            is_initial: require_field(self.is_initial, "states", "is_initial")?,
            is_fault: require_field(self.is_fault, "states", "is_fault")?,
        })
    }
}

#[derive(Default)]
struct RegisterBuilder {
    name: Option<String>,
    phys_addr: Option<u64>,
    offset: Option<u64>,
    width_bytes: Option<u8>,
    class: Option<HcdRegisterClass>,
    readable: Option<bool>,
    writable: Option<bool>,
    requires_pre_barrier: Option<bool>,
    requires_iommu_lock: Option<bool>,
    confidence_pct: Option<u8>,
}

impl RegisterBuilder {
    fn finish(self) -> Result<HcdRegister, HcdParseError> {
        Ok(HcdRegister {
            name: require_field(self.name, "registers", "name")?,
            phys_addr: require_field(self.phys_addr, "registers", "phys_addr")?,
            offset: require_field(self.offset, "registers", "offset")?,
            width_bytes: require_field(self.width_bytes, "registers", "width_bytes")?,
            class: require_field(self.class, "registers", "class")?,
            readable: require_field(self.readable, "registers", "readable")?,
            writable: require_field(self.writable, "registers", "writable")?,
            requires_pre_barrier: require_field(
                self.requires_pre_barrier,
                "registers",
                "requires_pre_barrier",
            )?,
            requires_iommu_lock: require_field(
                self.requires_iommu_lock,
                "registers",
                "requires_iommu_lock",
            )?,
            confidence_pct: require_field(self.confidence_pct, "registers", "confidence_pct")?,
        })
    }
}

#[derive(Default)]
struct TransitionBuilder {
    from_state: Option<u32>,
    from_label: Option<String>,
    input_symbol: Option<String>,
    output_symbol: Option<String>,
    to_state: Option<u32>,
    to_label: Option<String>,
    is_fault: Option<bool>,
    requires_barrier: Option<bool>,
    requires_iommu_lock: Option<bool>,
}

impl TransitionBuilder {
    fn finish(self) -> Result<HcdTransition, HcdParseError> {
        Ok(HcdTransition {
            from_state: require_field(self.from_state, "transitions", "from_state")?,
            from_label: require_field(self.from_label, "transitions", "from_label")?,
            input_symbol: require_field(self.input_symbol, "transitions", "input_symbol")?,
            output_symbol: require_field(self.output_symbol, "transitions", "output_symbol")?,
            to_state: require_field(self.to_state, "transitions", "to_state")?,
            to_label: require_field(self.to_label, "transitions", "to_label")?,
            is_fault: require_field(self.is_fault, "transitions", "is_fault")?,
            requires_barrier: require_field(
                self.requires_barrier,
                "transitions",
                "requires_barrier",
            )?,
            requires_iommu_lock: require_field(
                self.requires_iommu_lock,
                "transitions",
                "requires_iommu_lock",
            )?,
        })
    }
}

#[derive(Default)]
struct InvariantBuilder {
    id: Option<String>,
    kind: Option<HcdInvariantKind>,
    description: Option<String>,
    smt_assertion: Option<String>,
}

impl InvariantBuilder {
    fn finish(self) -> Result<HcdInvariant, HcdParseError> {
        Ok(HcdInvariant {
            id: require_field(self.id, "invariants", "id")?,
            kind: require_field(self.kind, "invariants", "kind")?,
            description: require_field(self.description, "invariants", "description")?,
            smt_assertion: require_field(self.smt_assertion, "invariants", "smt_assertion")?,
        })
    }
}

enum ActiveSection {
    None,
    Contract,
    Apertures,
    State(StateBuilder),
    Register(RegisterBuilder),
    Transition(TransitionBuilder),
    Invariant(InvariantBuilder),
}

fn flush_active_section(
    active: ActiveSection,
    states: &mut Vec<HcdState>,
    registers: &mut Vec<HcdRegister>,
    transitions: &mut Vec<HcdTransition>,
    invariants: &mut Vec<HcdInvariant>,
) -> Result<(), HcdParseError> {
    match active {
        ActiveSection::None | ActiveSection::Contract | ActiveSection::Apertures => Ok(()),
        ActiveSection::State(b) => {
            states.push(b.finish()?);
            Ok(())
        }
        ActiveSection::Register(b) => {
            registers.push(b.finish()?);
            Ok(())
        }
        ActiveSection::Transition(b) => {
            transitions.push(b.finish()?);
            Ok(())
        }
        ActiveSection::Invariant(b) => {
            invariants.push(b.finish()?);
            Ok(())
        }
    }
}

/// Deserializes and integrity-verifies a canonical `.hcd` TOML document emitted by
/// [`export_hcd_toml`].
///
/// Validates all required sections (`[contract]`, `[apertures]`, `[[states]]`, `[[registers]]`,
/// `[[transitions]]`, `[[invariants]]`), enforces [`HCD_SCHEMA_VERSION`], and recomputes the
/// IEEE 802.3 CRC-32 over the canonical body, returning [`HcdParseError::CrcMismatch`] if any
/// field or checksum byte was tampered with.
pub fn parse_hcd_toml(text: &str) -> Result<HcdContract, HcdParseError> {
    let mut seen_contract = false;
    let mut seen_apertures = false;
    let mut contract_b = ContractSectionBuilder::default();
    let mut apertures_b = AperturesSectionBuilder::default();
    let mut states: Vec<HcdState> = Vec::new();
    let mut registers: Vec<HcdRegister> = Vec::new();
    let mut transitions: Vec<HcdTransition> = Vec::new();
    let mut invariants: Vec<HcdInvariant> = Vec::new();
    let mut active = ActiveSection::None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let cleaned = strip_toml_comment(raw_line).trim();
        if cleaned.is_empty() {
            continue;
        }

        if cleaned.starts_with('[') {
            flush_active_section(
                active,
                &mut states,
                &mut registers,
                &mut transitions,
                &mut invariants,
            )?;

            if let Some(inner) = cleaned.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
                let sec = inner.trim();
                active = match sec {
                    "states" => ActiveSection::State(StateBuilder::default()),
                    "registers" => ActiveSection::Register(RegisterBuilder::default()),
                    "transitions" => ActiveSection::Transition(TransitionBuilder::default()),
                    "invariants" => ActiveSection::Invariant(InvariantBuilder::default()),
                    _ => {
                        return Err(HcdParseError::UnknownSection {
                            line: line_no,
                            section: sec.to_string(),
                        });
                    }
                };
            } else if let Some(inner) = cleaned.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
            {
                let sec = inner.trim();
                active = match sec {
                    "contract" => {
                        if seen_contract {
                            return Err(HcdParseError::InvalidSyntax {
                                line: line_no,
                                message: "duplicate [contract] section",
                            });
                        }
                        seen_contract = true;
                        ActiveSection::Contract
                    }
                    "apertures" => {
                        if seen_apertures {
                            return Err(HcdParseError::InvalidSyntax {
                                line: line_no,
                                message: "duplicate [apertures] section",
                            });
                        }
                        seen_apertures = true;
                        ActiveSection::Apertures
                    }
                    _ => {
                        return Err(HcdParseError::UnknownSection {
                            line: line_no,
                            section: sec.to_string(),
                        });
                    }
                };
            } else {
                return Err(HcdParseError::InvalidSyntax {
                    line: line_no,
                    message: "malformed section header",
                });
            }
            continue;
        }

        let Some((key_raw, val_raw)) = cleaned.split_once('=') else {
            return Err(HcdParseError::InvalidSyntax {
                line: line_no,
                message: "expected 'key = value' assignment",
            });
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        if key.is_empty() || val.is_empty() {
            return Err(HcdParseError::InvalidSyntax {
                line: line_no,
                message: "empty key or value in assignment",
            });
        }

        match &mut active {
            ActiveSection::None => {
                return Err(HcdParseError::InvalidSyntax {
                    line: line_no,
                    message: "key-value assignment outside of any section",
                });
            }
            ActiveSection::Contract => match key {
                "schema_version" => set_once(
                    &mut contract_b.schema_version,
                    parse_u32_val(val, line_no, "schema_version")?,
                    line_no,
                    "contract",
                    "schema_version",
                )?,
                "device_id" => set_once(
                    &mut contract_b.device_id,
                    parse_quoted_string(val, line_no, "device_id")?,
                    line_no,
                    "contract",
                    "device_id",
                )?,
                "compatible" => set_once(
                    &mut contract_b.compatible,
                    parse_quoted_string(val, line_no, "compatible")?,
                    line_no,
                    "contract",
                    "compatible",
                )?,
                "target_arch" => {
                    let s = parse_quoted_string(val, line_no, "target_arch")?;
                    let arch = TargetArch::from_str_name(&s).ok_or(HcdParseError::InvalidValue {
                        line: line_no,
                        field: "target_arch",
                        message: "expected \"x86_64\", \"AArch64\", or \"RV64GC\"",
                    })?;
                    set_once(
                        &mut contract_b.target_arch,
                        arch,
                        line_no,
                        "contract",
                        "target_arch",
                    )?;
                }
                "initial_state" => set_once(
                    &mut contract_b.initial_state,
                    parse_u32_val(val, line_no, "initial_state")?,
                    line_no,
                    "contract",
                    "initial_state",
                )?,
                "state_count" => set_once(
                    &mut contract_b.state_count,
                    parse_u32_val(val, line_no, "state_count")?,
                    line_no,
                    "contract",
                    "state_count",
                )?,
                "contract_crc32" => set_once(
                    &mut contract_b.contract_crc32,
                    parse_hex_or_dec_u32(val, line_no, "contract_crc32")?,
                    line_no,
                    "contract",
                    "contract_crc32",
                )?,
                other => {
                    return Err(HcdParseError::UnknownField {
                        line: line_no,
                        section: "contract",
                        field: other.to_string(),
                    });
                }
            },
            ActiveSection::Apertures => match key {
                "mmio_base" => set_once(
                    &mut apertures_b.mmio_base,
                    parse_hex_or_dec_u64(val, line_no, "mmio_base")?,
                    line_no,
                    "apertures",
                    "mmio_base",
                )?,
                "mmio_size" => set_once(
                    &mut apertures_b.mmio_size,
                    parse_hex_or_dec_u64(val, line_no, "mmio_size")?,
                    line_no,
                    "apertures",
                    "mmio_size",
                )?,
                "iommu_aperture_base" => set_once(
                    &mut apertures_b.iommu_aperture_base,
                    parse_hex_or_dec_u64(val, line_no, "iommu_aperture_base")?,
                    line_no,
                    "apertures",
                    "iommu_aperture_base",
                )?,
                "iommu_aperture_size" => set_once(
                    &mut apertures_b.iommu_aperture_size,
                    parse_hex_or_dec_u64(val, line_no, "iommu_aperture_size")?,
                    line_no,
                    "apertures",
                    "iommu_aperture_size",
                )?,
                "stage0_monitor_base" => set_once(
                    &mut apertures_b.stage0_monitor_base,
                    parse_hex_or_dec_u64(val, line_no, "stage0_monitor_base")?,
                    line_no,
                    "apertures",
                    "stage0_monitor_base",
                )?,
                "stage0_monitor_size" => set_once(
                    &mut apertures_b.stage0_monitor_size,
                    parse_hex_or_dec_u64(val, line_no, "stage0_monitor_size")?,
                    line_no,
                    "apertures",
                    "stage0_monitor_size",
                )?,
                other => {
                    return Err(HcdParseError::UnknownField {
                        line: line_no,
                        section: "apertures",
                        field: other.to_string(),
                    });
                }
            },
            ActiveSection::State(b) => match key {
                "id" => set_once(
                    &mut b.id,
                    parse_u32_val(val, line_no, "id")?,
                    line_no,
                    "states",
                    "id",
                )?,
                "label" => set_once(
                    &mut b.label,
                    parse_quoted_string(val, line_no, "label")?,
                    line_no,
                    "states",
                    "label",
                )?,
                "is_initial" => set_once(
                    &mut b.is_initial,
                    parse_bool_val(val, line_no, "is_initial")?,
                    line_no,
                    "states",
                    "is_initial",
                )?,
                "is_fault" => set_once(
                    &mut b.is_fault,
                    parse_bool_val(val, line_no, "is_fault")?,
                    line_no,
                    "states",
                    "is_fault",
                )?,
                "access_sequence" => set_once(
                    &mut b.access_sequence,
                    parse_string_array(val, line_no, "access_sequence")?,
                    line_no,
                    "states",
                    "access_sequence",
                )?,
                other => {
                    return Err(HcdParseError::UnknownField {
                        line: line_no,
                        section: "states",
                        field: other.to_string(),
                    });
                }
            },
            ActiveSection::Register(b) => match key {
                "name" => set_once(
                    &mut b.name,
                    parse_quoted_string(val, line_no, "name")?,
                    line_no,
                    "registers",
                    "name",
                )?,
                "phys_addr" => set_once(
                    &mut b.phys_addr,
                    parse_hex_or_dec_u64(val, line_no, "phys_addr")?,
                    line_no,
                    "registers",
                    "phys_addr",
                )?,
                "offset" => set_once(
                    &mut b.offset,
                    parse_hex_or_dec_u64(val, line_no, "offset")?,
                    line_no,
                    "registers",
                    "offset",
                )?,
                "width_bytes" => set_once(
                    &mut b.width_bytes,
                    parse_u8_val(val, line_no, "width_bytes")?,
                    line_no,
                    "registers",
                    "width_bytes",
                )?,
                "class" => {
                    let s = parse_quoted_string(val, line_no, "class")?;
                    let cls =
                        HcdRegisterClass::from_str_name(&s).ok_or(HcdParseError::InvalidValue {
                            line: line_no,
                            field: "class",
                            message: "unknown HcdRegisterClass variant",
                        })?;
                    set_once(&mut b.class, cls, line_no, "registers", "class")?;
                }
                "readable" => set_once(
                    &mut b.readable,
                    parse_bool_val(val, line_no, "readable")?,
                    line_no,
                    "registers",
                    "readable",
                )?,
                "writable" => set_once(
                    &mut b.writable,
                    parse_bool_val(val, line_no, "writable")?,
                    line_no,
                    "registers",
                    "writable",
                )?,
                "requires_pre_barrier" => set_once(
                    &mut b.requires_pre_barrier,
                    parse_bool_val(val, line_no, "requires_pre_barrier")?,
                    line_no,
                    "registers",
                    "requires_pre_barrier",
                )?,
                "requires_iommu_lock" => set_once(
                    &mut b.requires_iommu_lock,
                    parse_bool_val(val, line_no, "requires_iommu_lock")?,
                    line_no,
                    "registers",
                    "requires_iommu_lock",
                )?,
                "confidence_pct" => set_once(
                    &mut b.confidence_pct,
                    parse_u8_val(val, line_no, "confidence_pct")?,
                    line_no,
                    "registers",
                    "confidence_pct",
                )?,
                other => {
                    return Err(HcdParseError::UnknownField {
                        line: line_no,
                        section: "registers",
                        field: other.to_string(),
                    });
                }
            },
            ActiveSection::Transition(b) => match key {
                "from_state" => set_once(
                    &mut b.from_state,
                    parse_u32_val(val, line_no, "from_state")?,
                    line_no,
                    "transitions",
                    "from_state",
                )?,
                "from_label" => set_once(
                    &mut b.from_label,
                    parse_quoted_string(val, line_no, "from_label")?,
                    line_no,
                    "transitions",
                    "from_label",
                )?,
                "input_symbol" => set_once(
                    &mut b.input_symbol,
                    parse_quoted_string(val, line_no, "input_symbol")?,
                    line_no,
                    "transitions",
                    "input_symbol",
                )?,
                "output_symbol" => set_once(
                    &mut b.output_symbol,
                    parse_quoted_string(val, line_no, "output_symbol")?,
                    line_no,
                    "transitions",
                    "output_symbol",
                )?,
                "to_state" => set_once(
                    &mut b.to_state,
                    parse_u32_val(val, line_no, "to_state")?,
                    line_no,
                    "transitions",
                    "to_state",
                )?,
                "to_label" => set_once(
                    &mut b.to_label,
                    parse_quoted_string(val, line_no, "to_label")?,
                    line_no,
                    "transitions",
                    "to_label",
                )?,
                "is_fault" => set_once(
                    &mut b.is_fault,
                    parse_bool_val(val, line_no, "is_fault")?,
                    line_no,
                    "transitions",
                    "is_fault",
                )?,
                "requires_barrier" => set_once(
                    &mut b.requires_barrier,
                    parse_bool_val(val, line_no, "requires_barrier")?,
                    line_no,
                    "transitions",
                    "requires_barrier",
                )?,
                "requires_iommu_lock" => set_once(
                    &mut b.requires_iommu_lock,
                    parse_bool_val(val, line_no, "requires_iommu_lock")?,
                    line_no,
                    "transitions",
                    "requires_iommu_lock",
                )?,
                other => {
                    return Err(HcdParseError::UnknownField {
                        line: line_no,
                        section: "transitions",
                        field: other.to_string(),
                    });
                }
            },
            ActiveSection::Invariant(b) => match key {
                "id" => set_once(
                    &mut b.id,
                    parse_quoted_string(val, line_no, "id")?,
                    line_no,
                    "invariants",
                    "id",
                )?,
                "kind" => {
                    let s = parse_quoted_string(val, line_no, "kind")?;
                    let kind =
                        HcdInvariantKind::from_str_name(&s).ok_or(HcdParseError::InvalidValue {
                            line: line_no,
                            field: "kind",
                            message: "unknown HcdInvariantKind variant",
                        })?;
                    set_once(&mut b.kind, kind, line_no, "invariants", "kind")?;
                }
                "description" => set_once(
                    &mut b.description,
                    parse_quoted_string(val, line_no, "description")?,
                    line_no,
                    "invariants",
                    "description",
                )?,
                "smt_assertion" => set_once(
                    &mut b.smt_assertion,
                    parse_quoted_string(val, line_no, "smt_assertion")?,
                    line_no,
                    "invariants",
                    "smt_assertion",
                )?,
                other => {
                    return Err(HcdParseError::UnknownField {
                        line: line_no,
                        section: "invariants",
                        field: other.to_string(),
                    });
                }
            },
        }
    }

    flush_active_section(
        active,
        &mut states,
        &mut registers,
        &mut transitions,
        &mut invariants,
    )?;

    if !seen_contract {
        return Err(HcdParseError::MissingSection("contract"));
    }
    if !seen_apertures {
        return Err(HcdParseError::MissingSection("apertures"));
    }

    let schema_version = require_field(contract_b.schema_version, "contract", "schema_version")?;
    if schema_version != HCD_SCHEMA_VERSION {
        return Err(HcdParseError::UnsupportedSchemaVersion(schema_version));
    }

    let declared_crc = require_field(contract_b.contract_crc32, "contract", "contract_crc32")?;

    let mut contract = HcdContract {
        schema_version,
        device_id: require_field(contract_b.device_id, "contract", "device_id")?,
        compatible: require_field(contract_b.compatible, "contract", "compatible")?,
        target_arch: require_field(contract_b.target_arch, "contract", "target_arch")?,
        mmio_base: require_field(apertures_b.mmio_base, "apertures", "mmio_base")?,
        mmio_size: require_field(apertures_b.mmio_size, "apertures", "mmio_size")?,
        iommu_aperture_base: require_field(
            apertures_b.iommu_aperture_base,
            "apertures",
            "iommu_aperture_base",
        )?,
        iommu_aperture_size: require_field(
            apertures_b.iommu_aperture_size,
            "apertures",
            "iommu_aperture_size",
        )?,
        stage0_monitor_base: require_field(
            apertures_b.stage0_monitor_base,
            "apertures",
            "stage0_monitor_base",
        )?,
        stage0_monitor_size: require_field(
            apertures_b.stage0_monitor_size,
            "apertures",
            "stage0_monitor_size",
        )?,
        initial_state: require_field(contract_b.initial_state, "contract", "initial_state")?,
        state_count: require_field(contract_b.state_count, "contract", "state_count")?,
        states,
        registers,
        transitions,
        invariants,
        contract_crc32: 0,
    };

    let canonical = export_hcd_toml(&contract);
    let actual_crc = crc32_ieee(canonical.as_bytes());
    if actual_crc != declared_crc {
        return Err(HcdParseError::CrcMismatch {
            expected: declared_crc,
            actual: actual_crc,
        });
    }
    contract.contract_crc32 = declared_crc;
    Ok(contract)
}
