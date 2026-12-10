//! Real trace log importers (QEMU `-d trace:...` and Asahi Linux `m1n1` hypervisor logs),
//! passive symbolic MMIO/DMA register classification, and end-to-end `.hcd` + `QF_ABV`
//! contract synthesis combining passive traces with active Angluin $L^*$ Mealy learning.

use std::collections::BTreeMap;

use vmt_format::{
    FL_BARRIER_POST, FL_BARRIER_PRE, FL_IOMMU_MAP, FL_IRQ_PENDING, FL_WIDTH_8, FL_WRITE,
    HCD_SCHEMA_VERSION, HcdContract, HcdInvariant, HcdInvariantKind, HcdRegister,
    HcdRegisterClass, HcdState, HcdTransition, TargetArch, VmtEvent, export_hcd_json,
    export_hcd_smtlib, export_hcd_toml,
};

use crate::lstar::{LStarConfig, LStarLearner, LStarTelemetry, MealyMachine, MealyOracle};
use crate::oracle::{HwAction, HwResponse, PeripheralProfile};

/// Deterministic 32-bit FNV-1a hash for generating stable `pc_hash` callsite tags.
fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Parses a hexadecimal (`0x...`) or decimal `u64`, stripping common punctuation.
fn parse_u64_token(raw: &str) -> Option<u64> {
    let cleaned = raw.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | ':' | '(' | ')' | '[' | ']' | '\'' | '"' | '='
        )
    });
    if cleaned.is_empty() {
        return None;
    }
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        cleaned.parse::<u64>().ok()
    }
}

/// Parses a decimal seconds string (e.g. `"0.001234"` or `"1700000000.001234"`) into
/// exact integer nanoseconds without floating-point rounding drift.
fn parse_seconds_to_ns(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (sec_str, frac_str) = match trimmed.split_once('.') {
        Some((a, b)) => (a, b),
        None => (trimmed, ""),
    };
    let secs = sec_str.parse::<u64>().ok()?;
    let mut frac_ns: u64 = 0;
    let mut scale: u64 = 100_000_000;
    for b in frac_str.bytes().take(9) {
        if !b.is_ascii_digit() {
            return None;
        }
        frac_ns += ((b - b'0') as u64) * scale;
        scale /= 10;
    }
    secs.checked_mul(1_000_000_000)?.checked_add(frac_ns)
}

/// Resolves a relative offset vs full physical address against `base`.
#[inline]
fn resolve_phys_addr(raw: u64, base: u64) -> u64 {
    if raw < 0x0010_0000 && base != 0 {
        base.wrapping_add(raw)
    } else {
        raw
    }
}

/// Extracts key-value pair from tokens like `offset 0x70`, `addr=0x14`, `value: 0x3`.
fn find_kv_u64(tokens: &[&str], keys: &[&str]) -> Option<u64> {
    for (i, &tok) in tokens.iter().enumerate() {
        let lower = tok.to_ascii_lowercase();
        for &key in keys {
            if let Some(rest) = lower
                .strip_prefix(key)
                .and_then(|r| r.strip_prefix('=').or_else(|| r.strip_prefix(':')))
                && let Some(val) = parse_u64_token(rest)
            {
                return Some(val);
            }
            if lower.trim_end_matches(':') == key
                && let Some(&next) = tokens.get(i + 1)
                && let Some(val) = parse_u64_token(next)
            {
                return Some(val);
            }
        }
    }
    None
}

/// Parses real QEMU `-d trace:...` MMIO/VirtIO/NVMe/IOMMU logs into canonical 32-byte `.vmt` records.
///
/// Supported QEMU trace event styles:
/// - `virtio_mmio_write offset 0x70 value 0x1` / `virtio_mmio_read offset 0x70 value 0x3`
/// - `pci_nvme_mmio_write addr 0x14 data 0x460001 size 4` / `pci_nvme_mmio_read ...`
/// - `pci_nvme_mmio_doorbell_sq sqid 0 new_tail 1`
/// - `memory_region_ops_write cpu 0 mr 0x... addr 0x50 value 0x1 size 4 name 'virtio-mmio'`
/// - `memory_region_ops_read cpu 0 mr 0x... addr 0x60 value 0x1 size 4 name 'virtio-mmio'`
/// - `vtd_inv_desc` / `iommu_map` / `intel-iommu` / `smmu` IOMMU map records
/// - Optional QEMU `pid@sec.usec:` timestamp prefixes, `barrier` lines, and `irq` annotations.
pub fn import_qemu_mmio_log(text: &str, mmio_base: u64, iommu_base: u64) -> Vec<VmtEvent> {
    let mut events = Vec::new();
    let mut pending_barrier_pre = false;
    let mut pending_irq_vec: Option<u16> = None;
    let mut fallback_ts: u64 = 1_000;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }

        // Optional QEMU timestamp prefix: "12345@1700000000.001234:event_name ..."
        let mut ts_ns: Option<u64> = None;
        let mut body = line;
        if let Some((prefix, rest)) = line.split_once(':') {
            if let Some((_, sec_part)) = prefix.split_once('@')
                && let Some(parsed) = parse_seconds_to_ns(sec_part)
            {
                ts_ns = Some(parsed);
                body = rest.trim();
            } else if let Some(parsed) = parse_seconds_to_ns(prefix.trim_matches(&['[', ']'][..]))
            {
                ts_ns = Some(parsed);
                body = rest.trim();
            }
        }

        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        let event_name = tokens[0].to_ascii_lowercase();
        let lower_line = body.to_ascii_lowercase();

        // Standalone memory barrier marker
        if event_name.contains("barrier")
            || matches!(event_name.as_str(), "sfence" | "mfence" | "dsb" | "fence")
        {
            pending_barrier_pre = true;
            continue;
        }

        // Standalone IRQ raise marker (e.g. "pci_nvme_irq_msix vector 48")
        if (event_name.contains("irq") && !event_name.contains("read") && !event_name.contains("write"))
            && let Some(vec_val) = find_kv_u64(&tokens[1..], &["vector", "vec", "irq", "line"])
        {
            pending_irq_vec = Some(vec_val as u16);
            continue;
        }

        // Classify event direction & semantics
        let is_iommu_event = event_name.contains("vtd")
            || event_name.contains("iommu")
            || event_name.contains("smmu")
            || event_name.contains("dart")
            || lower_line.contains("intel-iommu")
            || lower_line.contains("smmuv3");

        let is_nvme_sq_db = event_name.contains("doorbell_sq") || event_name.contains("sq0tdbl");
        let is_write = event_name.contains("write")
            || event_name.contains("store")
            || is_nvme_sq_db
            || is_iommu_event;
        let is_read = event_name.contains("read") || event_name.contains("load");

        if !is_write && !is_read {
            continue;
        }

        let width_bytes = find_kv_u64(&tokens[1..], &["size", "width", "len"])
            .map(|w| w as u8)
            .unwrap_or(if is_iommu_event { 8 } else { 4 });

        let (phys_addr, value) = if is_nvme_sq_db {
            let sqid = find_kv_u64(&tokens[1..], &["sqid", "qid"]).unwrap_or(0);
            let tail = find_kv_u64(&tokens[1..], &["new_tail", "tail", "val", "value", "data"])
                .unwrap_or(0);
            (mmio_base.wrapping_add(0x1000 + sqid * 8), tail)
        } else if is_iommu_event {
            let addr_raw = find_kv_u64(&tokens[1..], &["addr", "offset", "reg"]).unwrap_or(iommu_base);
            let val_raw = find_kv_u64(
                &tokens[1..],
                &["value", "val", "data", "pa", "iova", "base"],
            )
            .unwrap_or(iommu_base | 0x3);
            (resolve_phys_addr(addr_raw, iommu_base), val_raw)
        } else {
            let Some(addr_raw) = find_kv_u64(&tokens[1..], &["addr", "offset", "pa", "reg"]) else {
                continue;
            };
            let val_raw =
                find_kv_u64(&tokens[1..], &["value", "val", "data", "v"]).unwrap_or(0);
            (resolve_phys_addr(addr_raw, mmio_base), val_raw)
        };

        let mut flags = VmtEvent::width_flag_from_bytes(width_bytes);
        if is_write {
            flags |= FL_WRITE;
        }
        if is_iommu_event {
            flags |= FL_IOMMU_MAP | FL_BARRIER_POST;
        }
        if pending_barrier_pre
            || lower_line.contains("barrier=pre")
            || lower_line.contains("barrier_pre")
            || lower_line.contains("sfence")
            || lower_line.contains("dsb")
        {
            flags |= FL_BARRIER_PRE;
            pending_barrier_pre = false;
        }
        if lower_line.contains("barrier=post") || lower_line.contains("barrier_post") {
            flags |= FL_BARRIER_POST;
        }

        let explicit_irq = find_kv_u64(&tokens[1..], &["irq", "irq_vec", "vector"]).map(|v| v as u16);
        let mut irq_vec = 0u16;
        if !is_write {
            if let Some(v) = explicit_irq.or(pending_irq_vec.take()) {
                flags |= FL_IRQ_PENDING;
                irq_vec = v;
            } else if lower_line.contains("irq_pending") {
                flags |= FL_IRQ_PENDING;
            }
        } else if let Some(v) = explicit_irq {
            irq_vec = v;
        }

        let pc_hash = find_kv_u64(&tokens[1..], &["pc", "pc_hash"])
            .map(|p| p as u32)
            .unwrap_or_else(|| {
                let mut sig = Vec::with_capacity(event_name.len() + 8);
                sig.extend_from_slice(event_name.as_bytes());
                sig.extend_from_slice(&phys_addr.to_le_bytes());
                fnv1a_32(&sig)
            });

        let timestamp_ns = ts_ns.unwrap_or_else(|| {
            let t = fallback_ts;
            fallback_ts += 1_000;
            t
        });

        events.push(VmtEvent {
            timestamp_ns,
            phys_addr,
            value,
            pc_hash,
            flags,
            irq_vec,
        });
    }

    events
}

/// Parses real Asahi Linux `m1n1` EL2 hypervisor trace logs into canonical 32-byte `.vmt` records.
///
/// Supported `m1n1` trace line formats:
/// - `[   0.001234] W.4 0x231c00000 = 0x00000001`
/// - `[   0.001500] R.4 0x231c00008 -> 0x00000001`
/// - `[   0.002100] DART map iova=0x80200000 pa=0x80200000 size=0x100000`
/// - `[   0.002100] DART map 0x80200000 -> 0x80200000 (0x100000)`
/// - `[   0.003000] BARRIER dsb sy`
/// - `[   0.004000] AIC2 IRQ 412`
pub fn import_m1n1_hypervisor_log(text: &str, mmio_base: u64, iommu_base: u64) -> Vec<VmtEvent> {
    let mut events = Vec::new();
    let mut pending_barrier_pre = false;
    let mut pending_irq_vec: Option<u16> = None;
    let mut fallback_ts: u64 = 1_000;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }

        // Parse optional bracketed timestamp: "[   0.001234] ..."
        let mut ts_ns: Option<u64> = None;
        let mut body = line;
        if let Some(after_open) = line.strip_prefix('[')
            && let Some((ts_part, rest)) = after_open.split_once(']')
        {
            if let Some(parsed) = parse_seconds_to_ns(ts_part) {
                ts_ns = Some(parsed);
            }
            body = rest.trim();
        }

        // Strip optional CPU prefix such as "cpu0:" or "[cpu0]"
        if let Some(after_cpu) = body.strip_prefix("cpu")
            && let Some((_, rest)) = after_cpu.split_once(':')
        {
            body = rest.trim();
        }

        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        let head_upper = tokens[0].to_ascii_uppercase();
        let lower_body = body.to_ascii_lowercase();

        // Barrier line: "BARRIER dsb sy" or "DSB sy"
        if head_upper == "BARRIER" || head_upper == "DSB" || head_upper == "DMB" {
            pending_barrier_pre = true;
            continue;
        }

        // Interrupt controller line: "AIC2 IRQ 412" / "AIC IRQ 412" / "IRQ 412"
        if (head_upper == "AIC" || head_upper == "AIC2" || head_upper == "IRQ")
            && lower_body.contains("irq")
        {
            for &tok in &tokens[1..] {
                if let Some(v) = parse_u64_token(tok) {
                    pending_irq_vec = Some(v as u16);
                    break;
                }
            }
            continue;
        }

        // DART IOMMU mapping line:
        // "DART map iova=0x80200000 pa=0x80200000 size=0x100000"
        // or "DART map 0x80200000 -> 0x80200000 (0x100000)"
        if head_upper == "DART" {
            let pa = find_kv_u64(&tokens[1..], &["pa", "phys", "iova", "addr"]).or_else(|| {
                let hex_vals: Vec<u64> = tokens[1..]
                    .iter()
                    .filter_map(|t| {
                        if t.starts_with("0x") || t.starts_with("0X") {
                            parse_u64_token(t)
                        } else {
                            None
                        }
                    })
                    .collect();
                hex_vals.get(1).copied().or_else(|| hex_vals.first().copied())
            });
            let mapped_pa = pa.unwrap_or(iommu_base);
            let timestamp_ns = ts_ns.unwrap_or_else(|| {
                let t = fallback_ts;
                fallback_ts += 1_000;
                t
            });
            events.push(VmtEvent {
                timestamp_ns,
                phys_addr: iommu_base,
                value: mapped_pa | 0x0003,
                pc_hash: fnv1a_32(b"m1n1_dart_map"),
                flags: FL_WRITE | FL_WIDTH_8 | FL_IOMMU_MAP | FL_BARRIER_POST,
                irq_vec: 0,
            });
            continue;
        }

        // Standard m1n1 MMIO access line:
        // "W.4 0x231c00000 = 0x00000001" or "R.4 0x231c00008 -> 0x00000001"
        let (is_write, width_bytes) = if let Some(w_part) = head_upper.strip_prefix("W.") {
            (true, w_part.parse::<u8>().unwrap_or(4))
        } else if let Some(r_part) = head_upper.strip_prefix("R.") {
            (false, r_part.parse::<u8>().unwrap_or(4))
        } else if head_upper == "W" {
            (true, 4)
        } else if head_upper == "R" {
            (false, 4)
        } else {
            continue;
        };

        let Some(addr_raw) = tokens.get(1).and_then(|t| parse_u64_token(t)) else {
            continue;
        };

        // Find value after '=' or '->' (or 3rd numeric token)
        let mut value_opt = None;
        for (i, &tok) in tokens.iter().enumerate().skip(2) {
            if tok == "=" || tok == "->" {
                if let Some(&vtok) = tokens.get(i + 1) {
                    value_opt = parse_u64_token(vtok);
                    break;
                }
            } else if let Some(rest) = tok.strip_prefix('=') {
                value_opt = parse_u64_token(rest);
                break;
            }
        }
        let value = value_opt
            .or_else(|| tokens.get(2).and_then(|t| parse_u64_token(t)))
            .unwrap_or(0);

        let phys_addr = resolve_phys_addr(addr_raw, mmio_base);
        let mut flags = VmtEvent::width_flag_from_bytes(width_bytes);
        if is_write {
            flags |= FL_WRITE;
        }
        if pending_barrier_pre
            || lower_body.contains("dsb")
            || lower_body.contains("barrier=pre")
        {
            flags |= FL_BARRIER_PRE;
            pending_barrier_pre = false;
        }
        if lower_body.contains("barrier=post") {
            flags |= FL_BARRIER_POST;
        }

        let explicit_irq = find_kv_u64(&tokens[2..], &["irq", "vec"]).map(|v| v as u16);
        let mut irq_vec = 0u16;
        if !is_write {
            if let Some(v) = explicit_irq.or(pending_irq_vec.take()) {
                flags |= FL_IRQ_PENDING;
                irq_vec = v;
            } else if lower_body.contains("irq_pending") {
                flags |= FL_IRQ_PENDING;
            }
        }

        let pc_hash = find_kv_u64(&tokens[2..], &["pc", "elr", "lr"])
            .map(|p| p as u32)
            .unwrap_or_else(|| {
                let mut sig = Vec::with_capacity(16);
                sig.extend_from_slice(head_upper.as_bytes());
                sig.extend_from_slice(&phys_addr.to_le_bytes());
                fnv1a_32(&sig)
            });

        let timestamp_ns = ts_ns.unwrap_or_else(|| {
            let t = fallback_ts;
            fallback_ts += 1_000;
            t
        });

        events.push(VmtEvent {
            timestamp_ns,
            phys_addr,
            value,
            pc_hash,
            flags,
            irq_vec,
        });
    }

    events
}

/// Passive trace classification summary emitted from raw `.vmt` event streams.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassiveTraceAnalysis {
    pub registers: Vec<HcdRegister>,
    pub event_count: usize,
    pub barrier_violations: usize,
    pub iommu_violations: usize,
    pub bounded_poll_loops: usize,
    pub w1c_irq_registers: usize,
}

#[derive(Default)]
struct RegTracker {
    reads: u32,
    writes: u32,
    width_bytes: u8,
    consec_reads: u32,
    max_consec_reads: u32,
    mono_inc_writes: u32,
    w1c_hits: u32,
    dma_ptr_writes: u32,
    iommu_writes: u32,
    pre_barrier_writes: u32,
    last_val: u64,
    last_irq_read_val: u64,
}

/// Symbolically classifies every observed register in a `.vmt` trace stream into
/// `.hcd` register archetypes (`CONFIG_CTRL`, `STATUS_POLL`, `W1C_IRQ`, `DMA_RING_BASE`,
/// `DOORBELL`, `IOMMU_CTRL`, `DATA_FIFO`) and audits barrier / IOMMU invariants.
pub fn classify_vmt_events(
    events: &[VmtEvent],
    mmio_base: u64,
    iommu_base: u64,
    iommu_size: u64,
) -> PassiveTraceAnalysis {
    let iommu_end = iommu_base.saturating_add(iommu_size);
    let mut trackers: BTreeMap<u64, RegTracker> = BTreeMap::new();

    for ev in events {
        let tr = trackers.entry(ev.phys_addr).or_default();
        tr.width_bytes = tr.width_bytes.max(ev.access_width_bytes());

        if ev.is_write() {
            if tr.writes > 0 && ev.value == tr.last_val.wrapping_add(1) {
                tr.mono_inc_writes += 1;
            }
            if tr.last_irq_read_val != 0 && ev.value == tr.last_irq_read_val {
                tr.w1c_hits += 1;
                tr.last_irq_read_val = 0;
            }
            if ev.is_iommu_map() {
                tr.iommu_writes += 1;
            } else if (ev.value >= iommu_base && ev.value < iommu_end)
                || (ev.value >= 0x8000_0000 && ev.value < 0x9000_0000)
            {
                tr.dma_ptr_writes += 1;
            }
            if ev.has_barrier_pre() {
                tr.pre_barrier_writes += 1;
            }
            tr.writes += 1;
            tr.consec_reads = 0;
        } else {
            tr.reads += 1;
            tr.consec_reads += 1;
            if tr.consec_reads > tr.max_consec_reads {
                tr.max_consec_reads = tr.consec_reads;
            }
            if ev.has_irq_pending() && ev.value != 0 {
                tr.last_irq_read_val = ev.value;
            }
        }
        tr.last_val = ev.value;
    }

    let mut registers = Vec::with_capacity(trackers.len());
    let mut bounded_poll_loops = 0usize;
    let mut w1c_irq_registers = 0usize;
    let mut class_map: BTreeMap<u64, HcdRegisterClass> = BTreeMap::new();

    for (&phys_addr, tr) in &trackers {
        let (class, conf, prefix) = if tr.iommu_writes > 0 {
            (HcdRegisterClass::IommuCtrl, 99u8, "IOMMU_CTRL")
        } else if tr.w1c_hits > 0 {
            w1c_irq_registers += 1;
            (HcdRegisterClass::W1cIrq, 99u8, "IRQ_W1C")
        } else if tr.dma_ptr_writes > 0 {
            (HcdRegisterClass::DmaRingBase, 98u8, "DMA_RING_BASE")
        } else if tr.mono_inc_writes > 0 {
            (HcdRegisterClass::Doorbell, 97u8, "DOORBELL")
        } else if tr.max_consec_reads >= 2 {
            bounded_poll_loops += 1;
            (HcdRegisterClass::StatusPoll, 96u8, "STATUS_POLL")
        } else if tr.writes > 0 {
            (HcdRegisterClass::ConfigCtrl, 94u8, "CONFIG_CTRL")
        } else {
            (HcdRegisterClass::StatusPoll, 86u8, "STATUS")
        };

        class_map.insert(phys_addr, class);
        let offset = phys_addr.saturating_sub(mmio_base);
        let name = format!("{}_0x{:X}", prefix, offset);
        registers.push(HcdRegister {
            name,
            phys_addr,
            offset,
            width_bytes: tr.width_bytes.max(4),
            class,
            readable: tr.reads > 0,
            writable: tr.writes > 0,
            requires_pre_barrier: class == HcdRegisterClass::Doorbell
                || tr.pre_barrier_writes > 0,
            requires_iommu_lock: matches!(
                class,
                HcdRegisterClass::DmaRingBase | HcdRegisterClass::Doorbell
            ),
            confidence_pct: conf,
        });
    }

    // Second pass: count passive barrier & IOMMU violations
    let mut barrier_violations = 0usize;
    let mut iommu_violations = 0usize;
    for ev in events {
        if !ev.is_write() {
            continue;
        }
        let cls = class_map
            .get(&ev.phys_addr)
            .copied()
            .unwrap_or(HcdRegisterClass::Unknown);
        if cls == HcdRegisterClass::Doorbell && !ev.has_barrier_pre() {
            barrier_violations += 1;
        }
        if cls == HcdRegisterClass::DmaRingBase && (ev.value < iommu_base || ev.value >= iommu_end)
        {
            iommu_violations += 1;
        }
    }

    PassiveTraceAnalysis {
        registers,
        event_count: events.len(),
        barrier_violations,
        iommu_violations,
        bounded_poll_loops,
        w1c_irq_registers,
    }
}

/// Configuration for [`learn_and_emit_hcd`].
#[derive(Clone, Debug)]
pub struct LearnHcdConfig {
    pub device_id: String,
    pub compatible: String,
    pub target_arch: TargetArch,
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub iommu_aperture_base: u64,
    pub iommu_aperture_size: u64,
    pub stage0_monitor_base: u64,
    pub stage0_monitor_size: u64,
    pub lstar: LStarConfig,
}

impl LearnHcdConfig {
    /// Creates a `LearnHcdConfig` directly from a [`PeripheralProfile`].
    pub fn from_profile(profile: &PeripheralProfile) -> Self {
        Self {
            device_id: profile.device_id.to_string(),
            compatible: profile.compatible.to_string(),
            target_arch: profile.target_arch,
            mmio_base: profile.mmio_base,
            mmio_size: profile.mmio_size,
            iommu_aperture_base: profile.iommu_aperture_base,
            iommu_aperture_size: profile.iommu_aperture_size,
            stage0_monitor_base: 0x8000_0000,
            stage0_monitor_size: 0x0001_0000,
            lstar: LStarConfig::default(),
        }
    }
}

/// Complete output bundle from [`learn_and_emit_hcd`].
#[derive(Clone, Debug)]
pub struct LearnedHcdBundle {
    pub contract: HcdContract,
    pub machine: MealyMachine<HwAction, HwResponse>,
    pub telemetry: LStarTelemetry,
    pub passive_analysis: PassiveTraceAnalysis,
    pub toml: String,
    pub json: String,
    pub smtlib: String,
}

fn infer_state_label(
    state_id: usize,
    machine: &MealyMachine<HwAction, HwResponse>,
    used_labels: &mut BTreeMap<String, usize>,
) -> (String, bool) {
    let status = machine
        .step(state_id, &HwAction::ReadStatus)
        .map(|(_, o)| o);
    let (base, is_fault) = match status {
        Some(HwResponse::StatusReset) => ("Reset".to_string(), false),
        Some(HwResponse::StatusPollBusy) => ("EnablingPoll".to_string(), false),
        Some(HwResponse::StatusInit) => ("DriverInit".to_string(), false),
        Some(HwResponse::StatusIommuReady) => ("IommuLocked".to_string(), false),
        Some(HwResponse::StatusArmed) => ("DmaArmed".to_string(), false),
        Some(HwResponse::StatusIrqPending) => ("IoIrqPending".to_string(), false),
        Some(HwResponse::StatusFaultBarrier) => ("FaultBarrier".to_string(), true),
        Some(HwResponse::StatusFaultIommu) => ("FaultIommu".to_string(), true),
        _ => (format!("State_{}", state_id), false),
    };

    let count = used_labels.entry(base.clone()).or_insert(0);
    *count += 1;
    let label = if *count == 1 {
        base
    } else {
        format!("{}_{}", base, *count)
    };
    (label, is_fault)
}

/// Combines passive `.vmt` register classification and active Angluin $L^*$ Mealy learning
/// to emit a complete, CRC32-checksummed `.hcd` contract along with TOML, JSON, and
/// `QF_ABV` SMT-LIB2 formal assertions.
pub fn learn_and_emit_hcd<M>(
    oracle: &mut M,
    passive_events: &[VmtEvent],
    config: &LearnHcdConfig,
) -> LearnedHcdBundle
where
    M: MealyOracle<HwAction, HwResponse> + ?Sized,
{
    // Step 1: Passive symbolic register classification over captured .vmt records
    let passive_analysis = classify_vmt_events(
        passive_events,
        config.mmio_base,
        config.iommu_aperture_base,
        config.iommu_aperture_size,
    );

    // Step 2: Active Angluin L* Mealy automaton learning against the black-box oracle
    let learner = LStarLearner::new(config.lstar.clone());
    let lstar_result = learner.learn(oracle, HwAction::all());
    let machine = lstar_result.machine;
    let telemetry = lstar_result.telemetry;

    // Step 3: Label learned states and identify fault trap states
    let mut used_labels: BTreeMap<String, usize> = BTreeMap::new();
    let mut states = Vec::with_capacity(machine.num_states());
    let mut state_labels = Vec::with_capacity(machine.num_states());
    let mut state_is_fault = Vec::with_capacity(machine.num_states());

    for sid in 0..machine.num_states() {
        let (label, is_fault) = infer_state_label(sid, &machine, &mut used_labels);
        state_labels.push(label.clone());
        state_is_fault.push(is_fault);
        let access_sequence = machine
            .access_prefix(sid)
            .iter()
            .map(|a| a.as_str().to_string())
            .collect();
        states.push(HcdState {
            id: sid as u32,
            label,
            access_sequence,
            is_initial: sid == machine.initial_state(),
            is_fault,
        });
    }

    // Step 4: Compile complete learned Mealy transition table into HcdTransition records
    let alphabet = machine.alphabet();
    let mut transitions = Vec::with_capacity(machine.num_states() * alphabet.len());
    for from_id in 0..machine.num_states() {
        for (a_idx, (to_id, output)) in machine.transitions_from(from_id).iter().enumerate() {
            let act = alphabet[a_idx];
            let is_fault = output.is_fault() || state_is_fault[*to_id];
            transitions.push(HcdTransition {
                from_state: from_id as u32,
                from_label: state_labels[from_id].clone(),
                input_symbol: act.as_str().to_string(),
                output_symbol: output.as_str().to_string(),
                to_state: *to_id as u32,
                to_label: state_labels[*to_id].clone(),
                is_fault,
                requires_barrier: act.requires_barrier(),
                requires_iommu_lock: act.requires_iommu_lock(),
            });
        }
    }

    // Step 5: Emit formal hardware safety invariants referencing learned fault actions
    let invariants = vec![
        HcdInvariant {
            id: "INV_MMIO_APERTURE".to_string(),
            kind: HcdInvariantKind::MmioApertureBound,
            description: format!(
                "All MMIO loads/stores must remain inside [0x{:016x}, 0x{:016x})",
                config.mmio_base,
                config.mmio_base.saturating_add(config.mmio_size)
            ),
            smt_assertion: "(=> (not (is_fault_state next_state)) (in_mmio_aperture mmio_addr mmio_width))".to_string(),
        },
        HcdInvariant {
            id: "INV_IOMMU_DMA_CONTAINMENT".to_string(),
            kind: HcdInvariantKind::IommuDmaContainment,
            description: format!(
                "DMA ring/buffer base writes require locked IOMMU inside [0x{:016x}, 0x{:016x}) and disjoint from Stage-0 monitor [0x{:016x}, 0x{:016x}); BadRogueDma traps strictly to fault state",
                config.iommu_aperture_base,
                config.iommu_aperture_base.saturating_add(config.iommu_aperture_size),
                config.stage0_monitor_base,
                config.stage0_monitor_base.saturating_add(config.stage0_monitor_size)
            ),
            smt_assertion: "(=> (= action_id ACT_BadRogueDma) (is_fault_state next_state))".to_string(),
        },
        HcdInvariant {
            id: "INV_BARRIER_BEFORE_DOORBELL".to_string(),
            kind: HcdInvariantKind::BarrierBeforeDoorbell,
            description: "Doorbell writes require a preceding memory barrier (dsb sy / sfence / fence); BadUnfencedNotify traps strictly to fault state".to_string(),
            smt_assertion: "(=> (= action_id ACT_BadUnfencedNotify) (is_fault_state next_state))".to_string(),
        },
        HcdInvariant {
            id: "INV_W1C_IRQ_ACK".to_string(),
            kind: HcdInvariantKind::W1cIrqAcknowledge,
            description: "Pending hardware interrupts are cleared via Write-1-to-Clear acknowledgment".to_string(),
            smt_assertion: "(=> (not (= irq_pending_mask #x00000000)) (= (bvand irq_pending_mask (bvnot irq_w1c_write)) #x00000000))".to_string(),
        },
        HcdInvariant {
            id: "INV_FAULT_LATCH_NON_ESCAPE".to_string(),
            kind: HcdInvariantKind::FaultTransitionGuard,
            description: "Fault states cannot escape into active I/O without an explicit Reset".to_string(),
            smt_assertion: "(=> (and (is_fault_state cur_state) (not (= action_id ACT_Reset))) (is_fault_state next_state))".to_string(),
        },
        HcdInvariant {
            id: "INV_BOUNDED_POLL".to_string(),
            kind: HcdInvariantKind::BoundedStatusPoll,
            description: "Status register polling loops are bounded and acyclic across hardware handoff".to_string(),
            smt_assertion: "(bvult cur_state #x00000100)".to_string(),
        },
    ];

    let mut contract = HcdContract {
        schema_version: HCD_SCHEMA_VERSION,
        device_id: config.device_id.clone(),
        compatible: config.compatible.clone(),
        target_arch: config.target_arch,
        mmio_base: config.mmio_base,
        mmio_size: config.mmio_size,
        iommu_aperture_base: config.iommu_aperture_base,
        iommu_aperture_size: config.iommu_aperture_size,
        stage0_monitor_base: config.stage0_monitor_base,
        stage0_monitor_size: config.stage0_monitor_size,
        initial_state: machine.initial_state() as u32,
        state_count: machine.num_states() as u32,
        states,
        registers: passive_analysis.registers.clone(),
        transitions,
        invariants,
        contract_crc32: 0,
    };
    contract.recompute_crc32();

    let toml = export_hcd_toml(&contract);
    let json = export_hcd_json(&contract);
    let smtlib = export_hcd_smtlib(&contract);

    LearnedHcdBundle {
        contract,
        machine,
        telemetry,
        passive_analysis,
        toml,
        json,
        smtlib,
    }
}
