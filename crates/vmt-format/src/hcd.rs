//! Canonical `.hcd` (Hardware Contract Descriptor) data model and deterministic
//! TOML, JSON, and `QF_ABV` SMT-LIB2 assertion exporters.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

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
