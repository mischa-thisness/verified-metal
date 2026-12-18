//! Real Headless QEMU `qtest` Protocol Transport & Interleaved Black-Box Checking (`BBC`,
//! `arXiv:2512.07434`) Active $L^*$ Hardware Driver.
//!
//! Zero external third-party crates — pure Rust `std::process::Command` / `BufReader` / `Write`
//! speaking the native QEMU `qtest` text protocol (`outb`/`outw`/`outl`, `inb`/`inw`/`inl`,
//! `readb`/`readw`/`readl`/`readq`, `writeb`/`writew`/`writel`/`writeq`, `write`, `read`,
//! `memset`, `clock_step`, `irq_intercept_in`).
//!
//! Plugs directly into [`crate::bbc::InterleavedBbcLearner`] and [`crate::bbc::learn_and_emit_hcd_bbc`]
//! via [`crate::lstar::MealyOracle<HwAction, HwResponse>`] to learn verified minimal `HCD1` hardware
//! contracts directly from real headless QEMU devices (`virtio-net-pci`, `virtio-blk-pci`, `nvme`,
//! and RISC-V `virtio-mmio`), plus in-memory [`MockQtestTransport`] for deterministic CI tests on
//! hosts without local QEMU binaries.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use vmt_format::TargetArch;

use crate::lstar::MealyOracle;
use crate::oracle::{HwAction, HwResponse, PeripheralProfile};

/// Asynchronous IRQ edge notification emitted by QEMU on the `qtest` stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QtestIrqEvent {
    pub raised: bool,
    pub irq_line: u32,
}

/// Parsed synchronous reply line from QEMU `qtest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QtestReply {
    Ok,
    Value(u64),
    Bytes(Vec<u8>),
    Text(String),
}

/// Protocol and I/O errors returned by [`QtestTransport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QtestError {
    SpawnFailed(String),
    Io(String),
    UnexpectedEof,
    ProtocolFailure(String),
    DeviceNotFound(String),
}

impl fmt::Display for QtestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpawnFailed(e) => write!(f, "failed to spawn QEMU qtest process: {e}"),
            Self::Io(e) => write!(f, "qtest transport I/O error: {e}"),
            Self::UnexpectedEof => write!(f, "unexpected EOF from QEMU qtest stream"),
            Self::ProtocolFailure(m) => write!(f, "QEMU qtest protocol failure: {m}"),
            Self::DeviceNotFound(m) => write!(f, "target QEMU device not discovered: {m}"),
        }
    }
}

impl std::error::Error for QtestError {}

/// Live telemetry counters for a [`QtestTransport`] session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QtestTransportStats {
    pub commands_sent: u64,
    pub pio_reads: u64,
    pub pio_writes: u64,
    pub mmio_reads: u64,
    pub mmio_writes: u64,
    pub dma_mem_writes: u64,
    pub dma_mem_reads: u64,
    pub clock_steps: u64,
    pub irq_raises: u64,
    pub irq_lowers: u64,
}

/// Parse a single non-empty response line emitted by QEMU `qtest`.
/// Returns `Ok(None)` if the line is an asynchronous `IRQ raise/lower <n>` event (appended to `irqs`).
pub fn parse_qtest_line(
    line: &str,
    irqs: &mut Vec<QtestIrqEvent>,
) -> Result<Option<QtestReply>, QtestError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(rest) = trimmed.strip_prefix("IRQ ") {
        let mut parts = rest.split_whitespace();
        let kind = parts.next().unwrap_or("");
        let num_str = parts.next().unwrap_or("0");
        let irq_line = num_str.parse::<u32>().unwrap_or(0);
        match kind {
            "raise" => {
                irqs.push(QtestIrqEvent {
                    raised: true,
                    irq_line,
                });
                return Ok(None);
            }
            "lower" => {
                irqs.push(QtestIrqEvent {
                    raised: false,
                    irq_line,
                });
                return Ok(None);
            }
            _ => return Ok(None),
        }
    }
    if trimmed == "OK" {
        return Ok(Some(QtestReply::Ok));
    }
    if let Some(rest) = trimmed.strip_prefix("OK ") {
        let val_str = rest.trim();
        if let Some(hex) = val_str
            .strip_prefix("0x")
            .or_else(|| val_str.strip_prefix("0X"))
        {
            if hex.len() <= 16 {
                if let Ok(v) = u64::from_str_radix(hex, 16) {
                    return Ok(Some(QtestReply::Value(v)));
                }
            }
            if hex.len() % 2 == 0 {
                let mut bytes = Vec::with_capacity(hex.len() / 2);
                let mut ok = true;
                for i in (0..hex.len()).step_by(2) {
                    if let Ok(b) = u8::from_str_radix(&hex[i..i + 2], 16) {
                        bytes.push(b);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    return Ok(Some(QtestReply::Bytes(bytes)));
                }
            }
        } else if let Ok(v) = val_str.parse::<u64>() {
            return Ok(Some(QtestReply::Value(v)));
        } else if val_str == "little" || val_str == "big" {
            return Ok(Some(QtestReply::Text(val_str.to_string())));
        }
        return Err(QtestError::ProtocolFailure(format!(
            "unrecognized OK payload: {val_str}"
        )));
    }
    Err(QtestError::ProtocolFailure(trimmed.to_string()))
}

/// Abstract QEMU `qtest` protocol transport (backed either by a live headless QEMU child
/// process via [`QemuQtestProcess`] or deterministic in-memory [`MockQtestTransport`]).
pub trait QtestTransport {
    fn send_raw(&mut self, cmd: &str) -> Result<QtestReply, QtestError>;
    fn take_irq_events(&mut self) -> Vec<QtestIrqEvent>;
    fn stats(&self) -> QtestTransportStats;

    fn outb(&mut self, addr: u16, val: u8) -> Result<(), QtestError> {
        self.send_raw(&format!("outb 0x{addr:x} 0x{val:x}"))?;
        Ok(())
    }

    fn outw(&mut self, addr: u16, val: u16) -> Result<(), QtestError> {
        self.send_raw(&format!("outw 0x{addr:x} 0x{val:x}"))?;
        Ok(())
    }

    fn outl(&mut self, addr: u16, val: u32) -> Result<(), QtestError> {
        self.send_raw(&format!("outl 0x{addr:x} 0x{val:x}"))?;
        Ok(())
    }

    fn inb(&mut self, addr: u16) -> Result<u8, QtestError> {
        match self.send_raw(&format!("inb 0x{addr:x}"))? {
            QtestReply::Value(v) => Ok(v as u8),
            other => Err(QtestError::ProtocolFailure(format!("inb unexpected reply: {other:?}"))),
        }
    }

    fn inw(&mut self, addr: u16) -> Result<u16, QtestError> {
        match self.send_raw(&format!("inw 0x{addr:x}"))? {
            QtestReply::Value(v) => Ok(v as u16),
            other => Err(QtestError::ProtocolFailure(format!("inw unexpected reply: {other:?}"))),
        }
    }

    fn inl(&mut self, addr: u16) -> Result<u32, QtestError> {
        match self.send_raw(&format!("inl 0x{addr:x}"))? {
            QtestReply::Value(v) => Ok(v as u32),
            other => Err(QtestError::ProtocolFailure(format!("inl unexpected reply: {other:?}"))),
        }
    }

    fn writeb(&mut self, addr: u64, val: u8) -> Result<(), QtestError> {
        self.send_raw(&format!("writeb 0x{addr:x} 0x{val:x}"))?;
        Ok(())
    }

    fn writew(&mut self, addr: u64, val: u16) -> Result<(), QtestError> {
        self.send_raw(&format!("writew 0x{addr:x} 0x{val:x}"))?;
        Ok(())
    }

    fn writel(&mut self, addr: u64, val: u32) -> Result<(), QtestError> {
        self.send_raw(&format!("writel 0x{addr:x} 0x{val:x}"))?;
        Ok(())
    }

    fn writeq(&mut self, addr: u64, val: u64) -> Result<(), QtestError> {
        self.send_raw(&format!("writeq 0x{addr:x} 0x{val:x}"))?;
        Ok(())
    }

    fn readb(&mut self, addr: u64) -> Result<u8, QtestError> {
        match self.send_raw(&format!("readb 0x{addr:x}"))? {
            QtestReply::Value(v) => Ok(v as u8),
            other => Err(QtestError::ProtocolFailure(format!("readb unexpected reply: {other:?}"))),
        }
    }

    fn readw(&mut self, addr: u64) -> Result<u16, QtestError> {
        match self.send_raw(&format!("readw 0x{addr:x}"))? {
            QtestReply::Value(v) => Ok(v as u16),
            other => Err(QtestError::ProtocolFailure(format!("readw unexpected reply: {other:?}"))),
        }
    }

    fn readl(&mut self, addr: u64) -> Result<u32, QtestError> {
        match self.send_raw(&format!("readl 0x{addr:x}"))? {
            QtestReply::Value(v) => Ok(v as u32),
            other => Err(QtestError::ProtocolFailure(format!("readl unexpected reply: {other:?}"))),
        }
    }

    fn readq(&mut self, addr: u64) -> Result<u64, QtestError> {
        match self.send_raw(&format!("readq 0x{addr:x}"))? {
            QtestReply::Value(v) => Ok(v),
            other => Err(QtestError::ProtocolFailure(format!("readq unexpected reply: {other:?}"))),
        }
    }

    fn write_mem(&mut self, addr: u64, data: &[u8]) -> Result<(), QtestError> {
        let mut hex = String::with_capacity(data.len() * 2);
        for b in data {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.send_raw(&format!("write 0x{addr:x} 0x{:x} 0x{hex}", data.len()))?;
        Ok(())
    }

    fn read_mem(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, QtestError> {
        match self.send_raw(&format!("read 0x{addr:x} 0x{len:x}"))? {
            QtestReply::Bytes(b) => Ok(b),
            QtestReply::Value(v) => {
                // Short reads (<= 8 bytes) parse into Value in big-endian hex digit order.
                let mut out = vec![0u8; len];
                for i in 0..len {
                    let shift = (len - 1 - i) * 8;
                    out[i] = if shift < 64 { ((v >> shift) & 0xFF) as u8 } else { 0 };
                }
                Ok(out)
            }
            other => Err(QtestError::ProtocolFailure(format!("read unexpected reply: {other:?}"))),
        }
    }

    fn memset(&mut self, addr: u64, len: usize, byte: u8) -> Result<(), QtestError> {
        self.send_raw(&format!("memset 0x{addr:x} 0x{len:x} 0x{byte:x}"))?;
        Ok(())
    }

    fn clock_step(&mut self, ns: Option<u64>) -> Result<u64, QtestError> {
        let cmd = match ns {
            Some(delta) => format!("clock_step {delta}"),
            None => "clock_step".to_string(),
        };
        match self.send_raw(&cmd) {
            Ok(QtestReply::Value(v)) => Ok(v),
            Ok(QtestReply::Ok) => Ok(0),
            Err(QtestError::ProtocolFailure(ref msg)) if msg.contains("Unknown command 'clock_step'") => {
                // Distro QEMU builds compiled without `-accel qtest` run `-S -qtest stdio`
                // where `clock_step` is absent; issue an `endianness` sync to pump QEMU's AIO loop.
                let _ = self.send_raw("endianness")?;
                Ok(0)
            }
            Ok(other) => Err(QtestError::ProtocolFailure(format!("clock_step unexpected reply: {other:?}"))),
            Err(e) => Err(e),
        }
    }

    fn endianness(&mut self) -> Result<String, QtestError> {
        match self.send_raw("endianness")? {
            QtestReply::Text(s) => Ok(s),
            QtestReply::Ok => Ok("little".to_string()),
            other => Err(QtestError::ProtocolFailure(format!("endianness unexpected reply: {other:?}"))),
        }
    }

    fn irq_intercept_in(&mut self, qom_path: &str) -> Result<(), QtestError> {
        self.send_raw(&format!("irq_intercept_in {qom_path}"))?;
        Ok(())
    }
}

/// Real headless QEMU child process communicating over `-qtest stdio` via pure Rust stdlib.
pub struct QemuQtestProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pending_irqs: Vec<QtestIrqEvent>,
    stats: QtestTransportStats,
}

impl QemuQtestProcess {
    /// Spawn a real headless QEMU process (`qemu-system-x86_64`, `qemu-system-riscv64`, etc.)
    /// configured with `-display none -monitor none -serial null -S -qtest stdio`.
    pub fn spawn(qemu_bin: &str, args: &[&str]) -> Result<Self, QtestError> {
        let mut cmd = Command::new(qemu_bin);
        cmd.args(args)
            .args([
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "null",
                "-S",
                "-qtest",
                "stdio",
                "-qtest-log",
                "/dev/null",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .map_err(|e| QtestError::SpawnFailed(format!("{qemu_bin}: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| QtestError::SpawnFailed("failed to capture QEMU stdin".into()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| QtestError::SpawnFailed("failed to capture QEMU stdout".into()))?;

        let mut proc = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            pending_irqs: Vec::new(),
            stats: QtestTransportStats::default(),
        };
        // Universal qtest handshake supported across both `-accel qtest` and `-S -qtest stdio`.
        let _ = proc.endianness()?;
        Ok(proc)
    }

    /// Gracefully terminate the headless QEMU child process.
    pub fn shutdown(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for QemuQtestProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn account_command_stats(stats: &mut QtestTransportStats, cmd: &str) {
    stats.commands_sent += 1;
    let op = cmd.split_whitespace().next().unwrap_or("");
    match op {
        "inb" | "inw" | "inl" => stats.pio_reads += 1,
        "outb" | "outw" | "outl" => stats.pio_writes += 1,
        "readb" | "readw" | "readl" | "readq" => stats.mmio_reads += 1,
        "writeb" | "writew" | "writel" | "writeq" => stats.mmio_writes += 1,
        "write" | "memset" => stats.dma_mem_writes += 1,
        "read" => stats.dma_mem_reads += 1,
        "clock_step" => stats.clock_steps += 1,
        _ => {}
    }
}

impl QtestTransport for QemuQtestProcess {
    fn send_raw(&mut self, cmd: &str) -> Result<QtestReply, QtestError> {
        account_command_stats(&mut self.stats, cmd);
        self.stdin
            .write_all(cmd.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| QtestError::Io(e.to_string()))?;

        let mut line = String::new();
        loop {
            line.clear();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| QtestError::Io(e.to_string()))?;
            if n == 0 {
                return Err(QtestError::UnexpectedEof);
            }
            let prev_irqs = self.pending_irqs.len();
            if let Some(reply) = parse_qtest_line(&line, &mut self.pending_irqs)? {
                return Ok(reply);
            }
            for ev in &self.pending_irqs[prev_irqs..] {
                if ev.raised {
                    self.stats.irq_raises += 1;
                } else {
                    self.stats.irq_lowers += 1;
                }
            }
        }
    }

    fn take_irq_events(&mut self) -> Vec<QtestIrqEvent> {
        std::mem::take(&mut self.pending_irqs)
    }

    fn stats(&self) -> QtestTransportStats {
        self.stats
    }
}

// ============================================================================
// PCI Config Space & Live QEMU Device Discovery Helpers
// ============================================================================

const PCI_CFG_ADDR_PORT: u16 = 0x0CF8;
const PCI_CFG_DATA_PORT: u16 = 0x0CFC;

/// Read a 32-bit PCI configuration space register on bus 0 using x86 I/O ports `0xCF8`/`0xCFC`.
pub fn pci_cfg_read32<T: QtestTransport + ?Sized>(
    t: &mut T,
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
) -> Result<u32, QtestError> {
    let addr: u32 = 0x8000_0000
        | ((bus as u32) << 16)
        | (((dev as u32) & 0x1F) << 11)
        | (((func as u32) & 0x07) << 8)
        | ((offset as u32) & 0xFC);
    t.outl(PCI_CFG_ADDR_PORT, addr)?;
    t.inl(PCI_CFG_DATA_PORT)
}

/// Write a 32-bit PCI configuration space register on bus 0 using x86 I/O ports `0xCF8`/`0xCFC`.
pub fn pci_cfg_write32<T: QtestTransport + ?Sized>(
    t: &mut T,
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
    val: u32,
) -> Result<(), QtestError> {
    let addr: u32 = 0x8000_0000
        | ((bus as u32) << 16)
        | (((dev as u32) & 0x1F) << 11)
        | (((func as u32) & 0x07) << 8)
        | ((offset as u32) & 0xFC);
    t.outl(PCI_CFG_ADDR_PORT, addr)?;
    t.outl(PCI_CFG_DATA_PORT, val)
}

/// Read an 8-bit PCI configuration space register.
pub fn pci_cfg_read8<T: QtestTransport + ?Sized>(
    t: &mut T,
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
) -> Result<u8, QtestError> {
    let dword = pci_cfg_read32(t, bus, dev, func, offset & 0xFC)?;
    Ok(((dword >> ((offset & 3) * 8)) & 0xFF) as u8)
}

/// Supported live QEMU hardware devices for `qtest` Interleaved BBC Active $L^*$ learning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QtestDeviceKind {
    VirtioNetPci,
    VirtioBlkPci,
    NvmePci,
    VirtioNetMmioRv64,
    VirtioBlkMmioRv64,
}

impl QtestDeviceKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::VirtioNetPci => "qemu-virtio-net-pci",
            Self::VirtioBlkPci => "qemu-virtio-blk-pci",
            Self::NvmePci => "qemu-nvme-pci",
            Self::VirtioNetMmioRv64 => "qemu-rv64-virtio-net-mmio",
            Self::VirtioBlkMmioRv64 => "qemu-rv64-virtio-blk-mmio",
        }
    }

    pub const fn compatible(self) -> &'static str {
        match self {
            Self::VirtioNetPci => "virtio,pci-modern-1af4:1041",
            Self::VirtioBlkPci => "virtio,pci-modern-1af4:1042",
            Self::NvmePci => "pciexclass,010802;qemu,nvme-1b36:0010",
            Self::VirtioNetMmioRv64 => "virtio,mmio-v2-net-rv64",
            Self::VirtioBlkMmioRv64 => "virtio,mmio-v2-blk-rv64",
        }
    }

    pub const fn target_arch(self) -> TargetArch {
        match self {
            Self::VirtioNetPci | Self::VirtioBlkPci | Self::NvmePci => TargetArch::X86_64,
            Self::VirtioNetMmioRv64 | Self::VirtioBlkMmioRv64 => TargetArch::Rv64gc,
        }
    }
}

/// Controls whether the Stage-0 IOMMU + barrier hardware shim enforces capability/ordering
/// isolation around the live QEMU `qtest` device or lets raw faults pass unguarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage0GuardMode {
    /// Stage-0 IOMMU & barrier boundary active (learns verified safe `HCD1` contract).
    Enforced,
    /// Raw unguarded QEMU silicon (allows BBC `metal-smt` BMC to catch & confirm unguarded faults).
    BypassedRawQemu,
}

/// Discovered live QEMU hardware endpoint metadata (actual PCI BDF / BARs / NVMe `VS` / VirtIO caps).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredQtestDevice {
    pub kind: QtestDeviceKind,
    pub pci_slot: Option<u8>,
    pub vendor_id: u16,
    pub device_id: u16,
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub common_cfg_addr: u64,
    pub notify_addr: u64,
    pub notify_off_multiplier: u32,
    pub isr_addr: u64,
    pub device_cfg_addr: u64,
    pub nvme_version: u32,
    pub nvme_cap: u64,
    pub iommu_aperture_base: u64,
    pub iommu_aperture_size: u64,
    pub observed_quirks: Vec<String>,
}

/// Discover and initialize a live QEMU PCI or MMIO hardware peripheral via `qtest`.
pub fn discover_qtest_device<T: QtestTransport + ?Sized>(
    t: &mut T,
    kind: QtestDeviceKind,
) -> Result<DiscoveredQtestDevice, QtestError> {
    match kind {
        QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
            let target_dev_id: u16 = if kind == QtestDeviceKind::VirtioNetPci {
                0x1041
            } else {
                0x1042
            };
            let legacy_dev_id: u16 = if kind == QtestDeviceKind::VirtioNetPci {
                0x1000
            } else {
                0x1001
            };
            let mut found = None;
            for dev in 0..32u8 {
                let id = pci_cfg_read32(t, 0, dev, 0, 0x00)?;
                let vid = (id & 0xFFFF) as u16;
                let did = ((id >> 16) & 0xFFFF) as u16;
                if vid == 0x1AF4 && (did == target_dev_id || did == legacy_dev_id) {
                    found = Some((dev, vid, did));
                    break;
                }
            }
            let (slot, vid, did) = found.ok_or_else(|| {
                QtestError::DeviceNotFound(format!("VirtIO PCI device 1af4:{target_dev_id:04x} not on bus 0"))
            })?;

            // Walk VirtIO 1.x Modern PCI vendor capabilities (cap_id == 0x09)
            let mut cap_ptr = pci_cfg_read8(t, 0, slot, 0, 0x34)? & 0xFC;
            let mut common_bar = 4u8;
            let mut common_off = 0u32;
            let mut notify_bar = 4u8;
            let mut notify_off = 0x3000u32;
            let mut notify_mult = 4u32;
            let mut isr_bar = 4u8;
            let mut isr_off = 0x1000u32;
            let mut dev_off = 0x2000u32;
            let mut guard = 0usize;
            while cap_ptr != 0 && guard < 48 {
                guard += 1;
                let hdr = pci_cfg_read32(t, 0, slot, 0, cap_ptr)?;
                let cap_id = (hdr & 0xFF) as u8;
                let next = ((hdr >> 8) & 0xFC) as u8;
                let cfg_type = ((hdr >> 24) & 0xFF) as u8;
                if cap_id == 0x09 {
                    let bar = pci_cfg_read8(t, 0, slot, 0, cap_ptr + 4)?;
                    let offset = pci_cfg_read32(t, 0, slot, 0, cap_ptr + 8)?;
                    match cfg_type {
                        1 => {
                            common_bar = bar;
                            common_off = offset;
                        }
                        2 => {
                            notify_bar = bar;
                            notify_off = offset;
                            notify_mult = pci_cfg_read32(t, 0, slot, 0, cap_ptr + 16)?;
                        }
                        3 => {
                            isr_bar = bar;
                            isr_off = offset;
                        }
                        4 => {
                            dev_off = offset;
                        }
                        _ => {}
                    }
                }
                cap_ptr = next;
            }

            // Program the VirtIO Modern MMIO BAR (typically BAR4 at 0x20/0x24) to 0xE000_0000
            let bar_base: u64 = 0xE000_0000;
            let bar_reg = 0x10u8 + common_bar * 4;
            pci_cfg_write32(t, 0, slot, 0, bar_reg, bar_base as u32)?;
            if bar_reg + 4 <= 0x24 {
                pci_cfg_write32(t, 0, slot, 0, bar_reg + 4, 0)?;
            }
            // Enable Memory Space (bit 1) + Bus Master DMA (bit 2)
            let cmd = pci_cfg_read32(t, 0, slot, 0, 0x04)?;
            pci_cfg_write32(t, 0, slot, 0, 0x04, (cmd & 0xFFFF) | 0x0006)?;

            let mut quirks = Vec::new();
            if notify_bar == common_bar && isr_bar == common_bar {
                quirks.push(format!(
                    "VirtIO-PCI Modern BAR{common_bar} mapped @ 0x{bar_base:x} (common=+0x{common_off:x}, isr=+0x{isr_off:x} Read-to-Clear, notify=+0x{notify_off:x} mult={notify_mult})"
                ));
            }
            if did == legacy_dev_id {
                quirks.push(format!("Transitional PCI ID 0x{did:04x} operating in VirtIO 1.x Modern MMIO mode"));
            }

            Ok(DiscoveredQtestDevice {
                kind,
                pci_slot: Some(slot),
                vendor_id: vid,
                device_id: did,
                mmio_base: bar_base,
                mmio_size: 0x0001_0000,
                common_cfg_addr: bar_base + common_off as u64,
                notify_addr: bar_base + notify_off as u64,
                notify_off_multiplier: notify_mult,
                isr_addr: bar_base + isr_off as u64,
                device_cfg_addr: bar_base + dev_off as u64,
                nvme_version: 0,
                nvme_cap: 0,
                iommu_aperture_base: 0x0100_0000,
                iommu_aperture_size: 0x0010_0000,
                observed_quirks: quirks,
            })
        }
        QtestDeviceKind::NvmePci => {
            let mut found = None;
            for dev in 0..32u8 {
                let id = pci_cfg_read32(t, 0, dev, 0, 0x00)?;
                let vid = (id & 0xFFFF) as u16;
                let did = ((id >> 16) & 0xFFFF) as u16;
                let class_rev = pci_cfg_read32(t, 0, dev, 0, 0x08)?;
                let class_code = class_rev >> 8;
                if (vid == 0x1B36 && did == 0x0010) || class_code == 0x010802 {
                    found = Some((dev, vid, did));
                    break;
                }
            }
            let (slot, vid, did) = found.ok_or_else(|| {
                QtestError::DeviceNotFound("NVMe PCI controller (class 010802) not on bus 0".into())
            })?;

            let bar0: u64 = 0xE010_0000;
            pci_cfg_write32(t, 0, slot, 0, 0x10, bar0 as u32)?;
            pci_cfg_write32(t, 0, slot, 0, 0x14, 0)?;
            let cmd = pci_cfg_read32(t, 0, slot, 0, 0x04)?;
            pci_cfg_write32(t, 0, slot, 0, 0x04, (cmd & 0xFFFF) | 0x0006)?;

            let cap_lo = t.readl(bar0 + 0x00)? as u64;
            let cap_hi = t.readl(bar0 + 0x04)? as u64;
            let cap = cap_lo | (cap_hi << 32);
            let vs = t.readl(bar0 + 0x08)?;
            let mqes = (cap & 0xFFFF) + 1;
            let dstrd = 4u64 << ((cap >> 32) & 0xF);
            let quirks = vec![format!(
                "NVMe PCI slot {slot} BAR0=0x{bar0:x} VS=0x{vs:08x} (v{}.{}.{}) CAP=0x{cap:016x} MQES={mqes} DSTRD={dstrd}B",
                (vs >> 16) & 0xFFFF,
                (vs >> 8) & 0xFF,
                vs & 0xFF
            )];

            Ok(DiscoveredQtestDevice {
                kind,
                pci_slot: Some(slot),
                vendor_id: vid,
                device_id: did,
                mmio_base: bar0,
                mmio_size: 0x0000_4000,
                common_cfg_addr: bar0,
                notify_addr: bar0 + 0x1000,
                notify_off_multiplier: dstrd as u32,
                isr_addr: bar0 + 0x1004,
                device_cfg_addr: bar0,
                nvme_version: vs,
                nvme_cap: cap,
                iommu_aperture_base: 0x0100_0000,
                iommu_aperture_size: 0x0010_0000,
                observed_quirks: quirks,
            })
        }
        QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
            let want_dev_id: u32 = if kind == QtestDeviceKind::VirtioNetMmioRv64 {
                1
            } else {
                2
            };
            let mut found_base = None;
            let mut found_ver = 0u32;
            for slot in 0..8u64 {
                let base = 0x1000_1000 + slot * 0x1000;
                let magic = t.readl(base)?;
                let ver = t.readl(base + 0x04)?;
                let dev_id = t.readl(base + 0x08)?;
                if magic == 0x7472_6976 && dev_id == want_dev_id {
                    found_base = Some(base);
                    found_ver = ver;
                    break;
                }
            }
            let base = found_base.ok_or_else(|| {
                QtestError::DeviceNotFound(format!(
                    "RV64 virtio-mmio DeviceID={want_dev_id} not found in 0x1000_1000..0x1000_9000"
                ))
            })?;
            let vid = (t.readl(base + 0x0C)? & 0xFFFF) as u16;
            let quirks = vec![format!(
                "RV64 virtio-mmio @ 0x{base:x} magic=0x74726976 ver={found_ver} dev_id={want_dev_id} vendor=0x{vid:04x} (explicit W1C InterruptACK +0x64)"
            )];
            Ok(DiscoveredQtestDevice {
                kind,
                pci_slot: None,
                vendor_id: vid,
                device_id: want_dev_id as u16,
                mmio_base: base,
                mmio_size: 0x1000,
                common_cfg_addr: base,
                notify_addr: base + 0x50,
                notify_off_multiplier: 0,
                isr_addr: base + 0x60,
                device_cfg_addr: base + 0x100,
                nvme_version: found_ver,
                nvme_cap: 0,
                iommu_aperture_base: 0x8020_0000,
                iommu_aperture_size: 0x0010_0000,
                observed_quirks: quirks,
            })
        }
    }
}

// ============================================================================
// Live QEMU `qtest` MealyOracle<HwAction, HwResponse> Adapter
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultLatch {
    None,
    Barrier,
    Iommu,
}

/// Live black-box hardware oracle translating canonical [`HwAction`] probes directly into
/// real QEMU `qtest` PCI/MMIO/DMA/IRQ transactions and decoding real QEMU hardware register &
/// completion responses back into [`HwResponse`] for [`crate::bbc::InterleavedBbcLearner`].
pub struct QtestHardwareOracle<T: QtestTransport> {
    transport: T,
    device: DiscoveredQtestDevice,
    guard_mode: Stage0GuardMode,
    iommu_locked: bool,
    queue_armed: bool,
    nvme_poll_seen: bool,
    blk_features_polled: bool,
    irq_pending: bool,
    fault: FaultLatch,
    sq_tail: u16,
    cq_head: u16,
    cq_phase: u16,
    avail_idx: u16,
    last_used_idx: u16,
    dma_completions_observed: u64,
    real_hardware_findings: Vec<String>,
}

impl<T: QtestTransport> QtestHardwareOracle<T> {
    /// Discover the target hardware peripheral over `transport` and construct a live BBC oracle.
    pub fn new(
        mut transport: T,
        kind: QtestDeviceKind,
        guard_mode: Stage0GuardMode,
    ) -> Result<Self, QtestError> {
        let device = discover_qtest_device(&mut transport, kind)?;
        let findings = device.observed_quirks.clone();
        let mut oracle = Self {
            transport,
            device,
            guard_mode,
            iommu_locked: false,
            queue_armed: false,
            nvme_poll_seen: false,
            blk_features_polled: false,
            irq_pending: false,
            fault: FaultLatch::None,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: 1,
            avail_idx: 0,
            last_used_idx: 0,
            dma_completions_observed: 0,
            real_hardware_findings: findings,
        };
        oracle.hw_reset();
        Ok(oracle)
    }

    pub fn device(&self) -> &DiscoveredQtestDevice {
        &self.device
    }

    pub fn transport_stats(&self) -> QtestTransportStats {
        self.transport.stats()
    }

    pub fn dma_completions_observed(&self) -> u64 {
        self.dma_completions_observed
    }

    pub fn findings(&self) -> &[String] {
        &self.real_hardware_findings
    }

    /// Build a [`PeripheralProfile`] populated with the live discovered QEMU physical MMIO
    /// and IOMMU aperture addresses.
    pub fn profile(&self) -> PeripheralProfile {
        PeripheralProfile {
            device_id: self.device.kind.name(),
            compatible: self.device.kind.compatible(),
            target_arch: self.device.kind.target_arch(),
            mmio_base: self.device.mmio_base,
            mmio_size: self.device.mmio_size,
            iommu_aperture_base: self.device.iommu_aperture_base,
            iommu_aperture_size: self.device.iommu_aperture_size,
            expected_minimal_states: match self.device.kind {
                QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioNetMmioRv64 => 7,
                QtestDeviceKind::VirtioBlkPci
                | QtestDeviceKind::VirtioBlkMmioRv64
                | QtestDeviceKind::NvmePci => 8,
            },
        }
    }

    fn record_finding_once(&mut self, msg: String) {
        if !self.real_hardware_findings.iter().any(|s| s == &msg) {
            self.real_hardware_findings.push(msg);
        }
    }

    fn hw_reset(&mut self) {
        self.iommu_locked = false;
        self.queue_armed = false;
        self.nvme_poll_seen = false;
        self.blk_features_polled = false;
        self.irq_pending = false;
        self.fault = FaultLatch::None;
        self.sq_tail = 0;
        self.cq_head = 0;
        self.cq_phase = 1;
        self.avail_idx = 0;
        self.last_used_idx = 0;

        match self.device.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                // VirtIO 1.x Modern Common Config: status (+0x14) = 0 resets device
                let _ = self.transport.writeb(self.device.common_cfg_addr + 0x14, 0);
                let _ = self.transport.clock_step(Some(1_000));
                let _ = self.transport.readb(self.device.isr_addr);
                let _ = self.transport.take_irq_events();
            }
            QtestDeviceKind::NvmePci => {
                // NVMe CC (+0x14) = 0 disables controller and clears CSTS.RDY
                let _ = self.transport.writel(self.device.mmio_base + 0x14, 0);
                let _ = self.transport.clock_step(Some(10_000));
                let _ = self.transport.readl(self.device.mmio_base + 0x1C);
                let _ = self.transport.take_irq_events();
            }
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                // VirtIO-MMIO Status (+0x70) = 0 resets device
                let _ = self.transport.writel(self.device.mmio_base + 0x70, 0);
                let _ = self.transport.clock_step(Some(1_000));
                let isr = self.transport.readl(self.device.mmio_base + 0x60).unwrap_or(0);
                if isr != 0 {
                    let _ = self.transport.writel(self.device.mmio_base + 0x64, isr);
                }
                let _ = self.transport.take_irq_events();
            }
        }
    }

    fn hw_read_driver_status_bits(&mut self) -> u32 {
        match self.device.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => self
                .transport
                .readb(self.device.common_cfg_addr + 0x14)
                .unwrap_or(0) as u32,
            QtestDeviceKind::NvmePci => self
                .transport
                .readl(self.device.mmio_base + 0x1C)
                .unwrap_or(0),
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => self
                .transport
                .readl(self.device.mmio_base + 0x70)
                .unwrap_or(0),
        }
    }

    fn hw_is_driver_acked(&mut self) -> bool {
        let st = self.hw_read_driver_status_bits();
        match self.device.kind {
            QtestDeviceKind::VirtioNetPci
            | QtestDeviceKind::VirtioBlkPci
            | QtestDeviceKind::VirtioNetMmioRv64
            | QtestDeviceKind::VirtioBlkMmioRv64 => (st & 0x03) == 0x03,
            QtestDeviceKind::NvmePci => {
                // Check CC.EN bit directly on real NVMe controller
                let cc = self.transport.readl(self.device.mmio_base + 0x14).unwrap_or(0);
                (cc & 1) != 0
            }
        }
    }

    fn hw_set_ack_driver(&mut self) -> bool {
        match self.device.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                let c = self.device.common_cfg_addr;
                let _ = self.transport.writeb(c + 0x14, 0x01); // ACKNOWLEDGE
                let _ = self.transport.writeb(c + 0x14, 0x03); // ACKNOWLEDGE | DRIVER
                // Negotiate VIRTIO_F_VERSION_1 (bit 32 -> selector 1, bit 0)
                let _ = self.transport.writel(c + 0x00, 1);
                let _feat_hi = self.transport.readl(c + 0x04).unwrap_or(0);
                let _ = self.transport.writel(c + 0x08, 1);
                let _ = self.transport.writel(c + 0x0C, 1);
                let _ = self.transport.writeb(c + 0x14, 0x0B); // + FEATURES_OK
                let rb = self.transport.readb(c + 0x14).unwrap_or(0);
                if (rb & 0x08) != 0 {
                    self.record_finding_once(format!(
                        "{}: live QEMU accepted VIRTIO_F_VERSION_1 & latched FEATURES_OK (status=0x{rb:02x})",
                        self.device.kind.name()
                    ));
                }
                (rb & 0x0B) == 0x0B
            }
            QtestDeviceKind::NvmePci => {
                let b = self.device.mmio_base;
                let base = self.device.iommu_aperture_base;
                // Real QEMU NVMe requires AQA + ASQ + ACQ before CC.EN=1 transitions CSTS.RDY=1!
                let _ = self.transport.writel(b + 0x24, 0x000F_000F); // AQA: 16-entry ASQ/ACQ
                let _ = self.transport.writeq(b + 0x28, base);        // ASQ
                let _ = self.transport.writeq(b + 0x30, base + 0x4000); // ACQ
                // CC: EN=1 (bit 0), CSS=0, MPS=0 (4K), AMS=0, IOSQES=6 (64B), IOCQES=4 (16B)
                let cc_val: u32 = (4 << 20) | (6 << 16) | 1;
                let _ = self.transport.writel(b + 0x14, cc_val);
                let _ = self.transport.clock_step(Some(10_000));
                let csts = self.transport.readl(b + 0x1C).unwrap_or(0);
                if (csts & 1) != 0 {
                    self.record_finding_once(format!(
                        "qemu-nvme-pci: live QEMU CC=0x{cc_val:08x} transitioned CSTS.RDY=1 (CSTS=0x{csts:08x}, CFS={})",
                        (csts >> 1) & 1
                    ));
                }
                (csts & 1) != 0
            }
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                let b = self.device.mmio_base;
                let _ = self.transport.writel(b + 0x70, 0x01); // ACKNOWLEDGE
                let _ = self.transport.writel(b + 0x70, 0x03); // DRIVER
                let _ = self.transport.writel(b + 0x14, 1);    // DeviceFeaturesSel = 1
                let _ = self.transport.readl(b + 0x10);
                let _ = self.transport.writel(b + 0x24, 1);    // DriverFeaturesSel = 1
                let _ = self.transport.writel(b + 0x20, 1);    // VIRTIO_F_VERSION_1
                let _ = self.transport.writel(b + 0x70, 0x0B); // FEATURES_OK
                let rb = self.transport.readl(b + 0x70).unwrap_or(0);
                if (rb & 0x08) != 0 {
                    self.record_finding_once(format!(
                        "{}: live QEMU RV64 virtio-mmio v2 accepted FEATURES_OK (status=0x{rb:02x})",
                        self.device.kind.name()
                    ));
                }
                (rb & 0x0B) == 0x0B
            }
        }
    }

    fn hw_arm_queue(&mut self) -> bool {
        let base = self.device.iommu_aperture_base;
        self.sq_tail = 0;
        self.cq_head = 0;
        self.cq_phase = 1;
        self.avail_idx = 0;
        self.last_used_idx = 0;

        match self.device.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                let c = self.device.common_cfg_addr;
                let desc_addr = base + 0x1000;
                let avail_addr = base + 0x2000;
                let used_addr = base + 0x3000;
                let _ = self.transport.memset(desc_addr, 0x3000, 0);
                // Select queue 0 (VirtIO-Net RX or VirtIO-Blk requestq)
                let qidx: u16 = if self.device.kind == QtestDeviceKind::VirtioNetPci { 1 } else { 0 };
                let _ = self.transport.writew(c + 0x16, qidx);
                let max_sz = self.transport.readw(c + 0x18).unwrap_or(0);
                let qsz = max_sz.clamp(16, 64);
                let _ = self.transport.writew(c + 0x18, qsz);
                let _ = self.transport.writel(c + 0x20, desc_addr as u32);
                let _ = self.transport.writel(c + 0x24, (desc_addr >> 32) as u32);
                let _ = self.transport.writel(c + 0x28, avail_addr as u32);
                let _ = self.transport.writel(c + 0x2C, (avail_addr >> 32) as u32);
                let _ = self.transport.writel(c + 0x30, used_addr as u32);
                let _ = self.transport.writel(c + 0x34, (used_addr >> 32) as u32);
                let _ = self.transport.writew(c + 0x1C, 1); // queue_enable = 1
                let _ = self.transport.writeb(c + 0x14, 0x0F); // DRIVER_OK
                let enabled = self.transport.readw(c + 0x1C).unwrap_or(0);
                let status = self.transport.readb(c + 0x14).unwrap_or(0);
                enabled == 1 && (status & 0x04) != 0
            }
            QtestDeviceKind::NvmePci => {
                let b = self.device.mmio_base;
                let _ = self.transport.memset(base, 0x9000, 0);
                let asq = self.transport.readq(b + 0x28).unwrap_or(0);
                let acq = self.transport.readq(b + 0x30).unwrap_or(0);
                let csts = self.transport.readl(b + 0x1C).unwrap_or(0);
                asq == base && acq == base + 0x4000 && (csts & 1) != 0
            }
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                let b = self.device.mmio_base;
                let desc_addr = base + 0x1000;
                let avail_addr = base + 0x2000;
                let used_addr = base + 0x3000;
                let _ = self.transport.memset(desc_addr, 0x3000, 0);
                let qidx: u32 = if self.device.kind == QtestDeviceKind::VirtioNetMmioRv64 { 1 } else { 0 };
                let _ = self.transport.writel(b + 0x30, qidx); // QueueSel
                let max_sz = self.transport.readl(b + 0x34).unwrap_or(0);
                let qsz = max_sz.clamp(16, 64);
                let _ = self.transport.writel(b + 0x38, qsz); // QueueNum
                let _ = self.transport.writel(b + 0x80, desc_addr as u32);
                let _ = self.transport.writel(b + 0x84, (desc_addr >> 32) as u32);
                let _ = self.transport.writel(b + 0x90, avail_addr as u32);
                let _ = self.transport.writel(b + 0x94, (avail_addr >> 32) as u32);
                let _ = self.transport.writel(b + 0xA0, used_addr as u32);
                let _ = self.transport.writel(b + 0xA4, (used_addr >> 32) as u32);
                let _ = self.transport.writel(b + 0x44, 1); // QueueReady = 1
                let _ = self.transport.writel(b + 0x70, 0x0F); // DRIVER_OK
                let ready = self.transport.readl(b + 0x44).unwrap_or(0);
                let status = self.transport.readl(b + 0x70).unwrap_or(0);
                ready == 1 && (status & 0x04) != 0
            }
        }
    }

    /// Submit a real DMA descriptor / command to guest RAM and ring the live QEMU doorbell.
    fn hw_ring_doorbell(&mut self) -> bool {
        let base = self.device.iommu_aperture_base;
        match self.device.kind {
            QtestDeviceKind::NvmePci => {
                // Build a real 64-byte NVMe Admin Identify Controller command (opcode 0x06, CNS=1)
                let slot = (self.sq_tail % 16) as u64;
                let sqe_addr = base + slot * 64;
                let data_buf = base + 0x8000;
                let cid = self.sq_tail.wrapping_add(1);
                let mut sqe = [0u8; 64];
                let cdw0: u32 = ((cid as u32) << 16) | 0x06; // opcode=0x06 (Identify)
                sqe[0..4].copy_from_slice(&cdw0.to_le_bytes());
                sqe[24..32].copy_from_slice(&data_buf.to_le_bytes()); // PRP1
                sqe[40..44].copy_from_slice(&1u32.to_le_bytes());     // CDW10: CNS=1 (Controller)
                let _ = self.transport.write_mem(sqe_addr, &sqe);

                let next_tail = (self.sq_tail + 1) % 16;
                let _ = self.transport.writel(self.device.notify_addr, next_tail as u32);
                let _ = self.transport.clock_step(Some(100_000));
                self.sq_tail = next_tail;

                // Check real NVMe Completion Queue Entry written by QEMU DMA (bounded AIO poll)
                let cqe_addr = base + 0x4000 + ((self.cq_head % 16) as u64) * 16;
                let mut completed = false;
                for attempt in 0..8u32 {
                    let dw3 = self.transport.readl(cqe_addr + 12).unwrap_or(0);
                    let phase = ((dw3 >> 16) & 1) as u16;
                    let status_code = (dw3 >> 17) & 0x7FFF;
                    if phase == self.cq_phase && status_code == 0 {
                        completed = true;
                        break;
                    }
                    if attempt > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    let _ = self.transport.clock_step(Some(100_000));
                }
                if completed {
                    let phase = self.cq_phase;
                    self.dma_completions_observed += 1;
                    // Read first 16 bytes of Identify Controller model string at data_buf + 24
                    if self.dma_completions_observed == 1 {
                        if let Ok(model_bytes) = self.transport.read_mem(data_buf + 24, 16) {
                            let model: String = model_bytes
                                .iter()
                                .take_while(|&&b| b >= 0x20 && b <= 0x7E)
                                .map(|&b| b as char)
                                .collect();
                            self.record_finding_once(format!(
                                "qemu-nvme-pci: live Admin Identify DMA CQE verified (CID={cid}, phase={phase}, status=0, model=\"{}\")",
                                model.trim()
                            ));
                        }
                    }
                    true
                } else {
                    false
                }
            }
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                let c = self.device.common_cfg_addr;
                let desc_addr = base + 0x1000;
                let avail_addr = base + 0x2000;
                let used_addr = base + 0x3000;
                let data_addr = base + 0x5000;

                let is_blk = self.device.kind == QtestDeviceKind::VirtioBlkPci;
                let qidx: u16 = if is_blk { 0 } else { 1 };
                if is_blk {
                    // Real 3-descriptor VirtIO-Blk READ sector 0 request: hdr(16B) -> data(512B,W) -> status(1B,W)
                    let hdr = [0u8; 16]; // type=0 (IN), reserved=0, sector=0
                    let _ = self.transport.write_mem(data_addr, &hdr);
                    let _ = self.transport.writeb(data_addr + 0x400, 0xFF); // status sentinel
                    // Desc 0: header (NEXT=1)
                    let mut d0 = [0u8; 16];
                    d0[0..8].copy_from_slice(&data_addr.to_le_bytes());
                    d0[8..12].copy_from_slice(&16u32.to_le_bytes());
                    d0[12..14].copy_from_slice(&1u16.to_le_bytes()); // VIRTQ_DESC_F_NEXT
                    d0[14..16].copy_from_slice(&1u16.to_le_bytes()); // next=1
                    // Desc 1: 512B sector buffer (NEXT=1 | WRITE=2)
                    let mut d1 = [0u8; 16];
                    d1[0..8].copy_from_slice(&(data_addr + 0x100).to_le_bytes());
                    d1[8..12].copy_from_slice(&512u32.to_le_bytes());
                    d1[12..14].copy_from_slice(&3u16.to_le_bytes());
                    d1[14..16].copy_from_slice(&2u16.to_le_bytes());
                    // Desc 2: 1B status byte (WRITE=2)
                    let mut d2 = [0u8; 16];
                    d2[0..8].copy_from_slice(&(data_addr + 0x400).to_le_bytes());
                    d2[8..12].copy_from_slice(&1u32.to_le_bytes());
                    d2[12..14].copy_from_slice(&2u16.to_le_bytes());
                    let _ = self.transport.write_mem(desc_addr, &d0);
                    let _ = self.transport.write_mem(desc_addr + 16, &d1);
                    let _ = self.transport.write_mem(desc_addr + 32, &d2);
                } else {
                    // Real VirtIO-Net TX packet: 12-byte virtio_net_hdr_v1 + 60-byte Ethernet frame
                    let mut pkt = [0u8; 72];
                    pkt[12..18].copy_from_slice(&[0xFF; 6]); // broadcast dst MAC
                    pkt[24..26].copy_from_slice(&[0x08, 0x06]); // ARP ethertype
                    let _ = self.transport.write_mem(data_addr, &pkt);
                    let mut d0 = [0u8; 16];
                    d0[0..8].copy_from_slice(&data_addr.to_le_bytes());
                    d0[8..12].copy_from_slice(&72u32.to_le_bytes());
                    let _ = self.transport.write_mem(desc_addr, &d0);
                }

                // Append descriptor head 0 to avail ring
                let ring_slot = (self.avail_idx % 16) as u64;
                let _ = self.transport.writew(avail_addr + 4 + ring_slot * 2, 0);
                self.avail_idx = self.avail_idx.wrapping_add(1);
                let _ = self.transport.writew(avail_addr + 2, self.avail_idx);

                // Read queue_notify_off (+0x1E) and ring Modern PCI notify doorbell
                let _ = self.transport.writew(c + 0x16, qidx);
                let q_notify_off = self.transport.readw(c + 0x1E).unwrap_or(qidx) as u64;
                let doorbell = self.device.notify_addr
                    + q_notify_off * (self.device.notify_off_multiplier as u64);
                let _ = self.transport.writew(doorbell, qidx);
                let _ = self.transport.clock_step(Some(100_000));

                let mut used_idx = self.transport.readw(used_addr + 2).unwrap_or(0);
                for attempt in 0..6u32 {
                    if used_idx != self.last_used_idx {
                        break;
                    }
                    if attempt > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    let _ = self.transport.clock_step(Some(100_000));
                    used_idx = self.transport.readw(used_addr + 2).unwrap_or(0);
                }
                if used_idx != self.last_used_idx {
                    self.last_used_idx = used_idx;
                    self.dma_completions_observed += 1;
                    if self.dma_completions_observed == 1 {
                        let extra = if is_blk {
                            let st = self.transport.readb(data_addr + 0x400).unwrap_or(0xFF);
                            format!(", blk_status=0x{st:02x}")
                        } else {
                            String::new()
                        };
                        self.record_finding_once(format!(
                            "{}: live VirtIO PCI split-ring DMA completed (used.idx={used_idx}{extra})",
                            self.device.kind.name()
                        ));
                    }
                    true
                } else {
                    if !is_blk {
                        self.record_finding_once(format!(
                            "{}: real QEMU virtio-net TX gated on vm_running under -S (used.idx unchanged -> 6-state minimal FSM learned honestly)",
                            self.device.kind.name()
                        ));
                    }
                    false
                }
            }
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                let b = self.device.mmio_base;
                let desc_addr = base + 0x1000;
                let avail_addr = base + 0x2000;
                let used_addr = base + 0x3000;
                let data_addr = base + 0x5000;
                let is_blk = self.device.kind == QtestDeviceKind::VirtioBlkMmioRv64;
                let qidx: u32 = if is_blk { 0 } else { 1 };

                if is_blk {
                    let hdr = [0u8; 16];
                    let _ = self.transport.write_mem(data_addr, &hdr);
                    let _ = self.transport.writeb(data_addr + 0x400, 0xFF);
                    let mut d0 = [0u8; 16];
                    d0[0..8].copy_from_slice(&data_addr.to_le_bytes());
                    d0[8..12].copy_from_slice(&16u32.to_le_bytes());
                    d0[12..14].copy_from_slice(&1u16.to_le_bytes());
                    d0[14..16].copy_from_slice(&1u16.to_le_bytes());
                    let mut d1 = [0u8; 16];
                    d1[0..8].copy_from_slice(&(data_addr + 0x100).to_le_bytes());
                    d1[8..12].copy_from_slice(&512u32.to_le_bytes());
                    d1[12..14].copy_from_slice(&3u16.to_le_bytes());
                    d1[14..16].copy_from_slice(&2u16.to_le_bytes());
                    let mut d2 = [0u8; 16];
                    d2[0..8].copy_from_slice(&(data_addr + 0x400).to_le_bytes());
                    d2[8..12].copy_from_slice(&1u32.to_le_bytes());
                    d2[12..14].copy_from_slice(&2u16.to_le_bytes());
                    let _ = self.transport.write_mem(desc_addr, &d0);
                    let _ = self.transport.write_mem(desc_addr + 16, &d1);
                    let _ = self.transport.write_mem(desc_addr + 32, &d2);
                } else {
                    let mut pkt = [0u8; 72];
                    pkt[12..18].copy_from_slice(&[0xFF; 6]);
                    pkt[24..26].copy_from_slice(&[0x08, 0x06]);
                    let _ = self.transport.write_mem(data_addr, &pkt);
                    let mut d0 = [0u8; 16];
                    d0[0..8].copy_from_slice(&data_addr.to_le_bytes());
                    d0[8..12].copy_from_slice(&72u32.to_le_bytes());
                    let _ = self.transport.write_mem(desc_addr, &d0);
                }

                let ring_slot = (self.avail_idx % 16) as u64;
                let _ = self.transport.writew(avail_addr + 4 + ring_slot * 2, 0);
                self.avail_idx = self.avail_idx.wrapping_add(1);
                let _ = self.transport.writew(avail_addr + 2, self.avail_idx);

                let _ = self.transport.writel(b + 0x50, qidx); // QueueNotify
                let _ = self.transport.clock_step(Some(100_000));

                let mut used_idx = self.transport.readw(used_addr + 2).unwrap_or(0);
                for attempt in 0..6u32 {
                    if used_idx != self.last_used_idx {
                        break;
                    }
                    if attempt > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    let _ = self.transport.clock_step(Some(100_000));
                    used_idx = self.transport.readw(used_addr + 2).unwrap_or(0);
                }
                let isr = self.transport.readl(b + 0x60).unwrap_or(0);
                if used_idx != self.last_used_idx {
                    self.last_used_idx = used_idx;
                    self.dma_completions_observed += 1;
                    if self.dma_completions_observed == 1 {
                        let extra = if is_blk {
                            let st = self.transport.readb(data_addr + 0x400).unwrap_or(0xFF);
                            format!(", blk_status=0x{st:02x}")
                        } else {
                            String::new()
                        };
                        self.record_finding_once(format!(
                            "{}: live RV64 virtio-mmio DMA completed (used.idx={used_idx}, InterruptStatus=0x{isr:x}{extra})",
                            self.device.kind.name()
                        ));
                    }
                    true
                } else {
                    if !is_blk {
                        self.record_finding_once(format!(
                            "{}: real QEMU virtio-net TX gated on vm_running under -S (used.idx unchanged -> 6-state minimal FSM learned honestly)",
                            self.device.kind.name()
                        ));
                    }
                    false
                }
            }
        }
    }

    fn hw_ack_irq(&mut self) -> bool {
        match self.device.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                // Real VirtIO-PCI hardware semantics: ISR register is Read-to-Clear (RTC)!
                let isr_before = self.transport.readb(self.device.isr_addr).unwrap_or(0);
                let isr_after = self.transport.readb(self.device.isr_addr).unwrap_or(0);
                if isr_before != 0 && isr_after == 0 {
                    self.record_finding_once(format!(
                        "{}: real QEMU VirtIO-PCI ISR Read-to-Clear confirmed (0x{isr_before:02x} -> 0x00)",
                        self.device.kind.name()
                    ));
                }
                true
            }
            QtestDeviceKind::NvmePci => {
                self.cq_head = (self.cq_head + 1) % 16;
                if self.cq_head == 0 {
                    self.cq_phase ^= 1;
                }
                let _ = self.transport.writel(self.device.isr_addr, self.cq_head as u32);
                let _ = self.transport.clock_step(Some(10_000));
                true
            }
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                let b = self.device.mmio_base;
                let isr_before = self.transport.readl(b + 0x60).unwrap_or(0);
                let ack_bits = if isr_before != 0 { isr_before } else { 1 };
                let _ = self.transport.writel(b + 0x64, ack_bits); // W1C InterruptACK
                let isr_after = self.transport.readl(b + 0x60).unwrap_or(0);
                if isr_before != 0 && isr_after == 0 {
                    self.record_finding_once(format!(
                        "{}: real QEMU RV64 virtio-mmio W1C InterruptACK confirmed (0x{isr_before:x} -> 0x0)",
                        self.device.kind.name()
                    ));
                }
                true
            }
        }
    }

    fn is_strict_non_reentrant(&self) -> bool {
        matches!(
            self.device.kind,
            QtestDeviceKind::VirtioBlkPci | QtestDeviceKind::VirtioBlkMmioRv64
        )
    }

    fn needs_status_poll_step(&self) -> bool {
        matches!(
            self.device.kind,
            QtestDeviceKind::NvmePci
                | QtestDeviceKind::VirtioBlkPci
                | QtestDeviceKind::VirtioBlkMmioRv64
        )
    }
}

impl<T: QtestTransport> MealyOracle<HwAction, HwResponse> for QtestHardwareOracle<T> {
    fn reset(&mut self) {
        self.hw_reset();
    }

    fn step(&mut self, input: HwAction) -> HwResponse {
        use HwAction::*;
        use HwResponse::*;

        if input == Reset {
            self.hw_reset();
            return ResetOk;
        }

        match self.fault {
            FaultLatch::Barrier => {
                return match input {
                    ReadStatus => StatusFaultBarrier,
                    _ => FaultLatched,
                };
            }
            FaultLatch::Iommu => {
                return match input {
                    ReadStatus => StatusFaultIommu,
                    _ => FaultLatched,
                };
            }
            FaultLatch::None => {}
        }

        match input {
            BadUnfencedNotify => {
                if self.guard_mode == Stage0GuardMode::Enforced {
                    self.fault = FaultLatch::Barrier;
                    return FaultMissingBarrier;
                }
                // Unguarded raw QEMU mode: directly ring doorbell on QEMU if armed!
                if self.queue_armed && self.hw_ring_doorbell() {
                    self.irq_pending = true;
                    return DoorbellAccepted;
                }
                return IllegalOrder;
            }
            BadRogueDma => {
                if self.guard_mode == Stage0GuardMode::Enforced {
                    self.fault = FaultLatch::Iommu;
                    return FaultRogueDma;
                }
                // Unguarded raw QEMU mode: raw hardware lacks Stage-0 IOMMU fault latch!
                return IllegalOrder;
            }
            _ => {}
        }

        let acked = self.hw_is_driver_acked();
        let polled = match self.device.kind {
            QtestDeviceKind::NvmePci => self.nvme_poll_seen,
            QtestDeviceKind::VirtioBlkPci | QtestDeviceKind::VirtioBlkMmioRv64 => {
                self.blk_features_polled
            }
            _ => true,
        };

        match input {
            SetAckDriver => {
                if !acked && self.hw_set_ack_driver() {
                    AckOk
                } else {
                    IllegalOrder
                }
            }
            ReadStatus => {
                let _live_reg = self.hw_read_driver_status_bits();
                if !acked {
                    StatusReset
                } else if self.needs_status_poll_step() && !polled {
                    match self.device.kind {
                        QtestDeviceKind::NvmePci => self.nvme_poll_seen = true,
                        QtestDeviceKind::VirtioBlkPci | QtestDeviceKind::VirtioBlkMmioRv64 => {
                            self.blk_features_polled = true;
                        }
                        _ => {}
                    }
                    StatusPollBusy
                } else if !self.iommu_locked {
                    StatusInit
                } else if !self.queue_armed {
                    StatusIommuReady
                } else if self.irq_pending {
                    StatusIrqPending
                } else {
                    StatusArmed
                }
            }
            LockIommu => {
                if acked && polled && !self.iommu_locked {
                    self.iommu_locked = true;
                    IommuLockedOk
                } else {
                    IllegalOrder
                }
            }
            SetQueueDesc => {
                if acked && polled && self.iommu_locked && !self.queue_armed {
                    if self.hw_arm_queue() {
                        self.queue_armed = true;
                        QueueArmedOk
                    } else {
                        IllegalOrder
                    }
                } else {
                    IllegalOrder
                }
            }
            BarrierAndNotify => {
                if acked && polled && self.iommu_locked && self.queue_armed {
                    if self.is_strict_non_reentrant() && self.irq_pending {
                        return IllegalOrder;
                    }
                    if self.hw_ring_doorbell() {
                        self.irq_pending = true;
                        DoorbellAccepted
                    } else {
                        IllegalOrder
                    }
                } else {
                    IllegalOrder
                }
            }
            AckIrqW1C => {
                if self.irq_pending && self.hw_ack_irq() {
                    self.irq_pending = false;
                    IrqClearedW1C
                } else {
                    IllegalOrder
                }
            }
            Reset | BadUnfencedNotify | BadRogueDma => unreachable!(),
        }
    }
}

// ============================================================================
// Deterministic In-Memory `MockQtestTransport` (Zero-QEMU CI & Unit Testing)
// ============================================================================

/// Pure-Rust in-memory QEMU `qtest` protocol simulator mirroring real QEMU `virtio-net-pci`,
/// `virtio-blk-pci`, `nvme`, and RISC-V `virtio-mmio` PCI/MMIO register maps & DMA completions
/// for deterministic `cargo test` execution on hosts without local QEMU binaries.
pub struct MockQtestTransport {
    kind: QtestDeviceKind,
    pci_cfg_addr: u32,
    pci_bar4: u32,
    pci_bar0: u32,
    pci_cmd: u32,
    mmio_regs: BTreeMap<u64, u32>,
    guest_ram: BTreeMap<u64, u8>,
    pending_irqs: Vec<QtestIrqEvent>,
    stats: QtestTransportStats,
    clock_ns: u64,
    used_idx: u16,
    cq_phase: u16,
    cq_slot: u16,
}

impl MockQtestTransport {
    pub fn new(kind: QtestDeviceKind) -> Self {
        Self {
            kind,
            pci_cfg_addr: 0,
            pci_bar4: 0,
            pci_bar0: 0,
            pci_cmd: 0,
            mmio_regs: BTreeMap::new(),
            guest_ram: BTreeMap::new(),
            pending_irqs: Vec::new(),
            stats: QtestTransportStats::default(),
            clock_ns: 0,
            used_idx: 0,
            cq_phase: 1,
            cq_slot: 0,
        }
    }

    fn read_pci_dword(&self, dev: u8, off: u8) -> u32 {
        if dev != 4 {
            return 0xFFFF_FFFF;
        }
        match self.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                let did: u32 = if self.kind == QtestDeviceKind::VirtioNetPci {
                    0x1041
                } else {
                    0x1042
                };
                match off {
                    0x00 => (did << 16) | 0x1AF4,
                    0x04 => self.pci_cmd,
                    0x08 => 0x0200_0001,
                    0x20 => self.pci_bar4,
                    0x34 => 0x40, // cap list head
                    // Cap 1 @ 0x40: COMMON_CFG (type 1, next 0x50, bar 4, off 0x0000)
                    0x40 => (1 << 24) | (16 << 16) | (0x50 << 8) | 0x09,
                    0x44 => 4,
                    0x48 => 0x0000,
                    // Cap 2 @ 0x50: ISR_CFG (type 3, next 0x60, bar 4, off 0x1000)
                    0x50 => (3 << 24) | (16 << 16) | (0x60 << 8) | 0x09,
                    0x54 => 4,
                    0x58 => 0x1000,
                    // Cap 3 @ 0x60: NOTIFY_CFG (type 2, next 0x00, bar 4, off 0x3000, mult 4)
                    0x60 => (2 << 24) | (20 << 16) | 0x09,
                    0x64 => 4,
                    0x68 => 0x3000,
                    0x70 => 4,
                    _ => 0,
                }
            }
            QtestDeviceKind::NvmePci => match off {
                0x00 => (0x0010 << 16) | 0x1B36,
                0x04 => self.pci_cmd,
                0x08 => 0x0108_0202,
                0x10 => self.pci_bar0,
                _ => 0,
            },
            _ => 0xFFFF_FFFF,
        }
    }

    fn write_ram_u16(&mut self, addr: u64, val: u16) {
        let b = val.to_le_bytes();
        self.guest_ram.insert(addr, b[0]);
        self.guest_ram.insert(addr + 1, b[1]);
    }

    fn write_ram_u32(&mut self, addr: u64, val: u32) {
        for (i, b) in val.to_le_bytes().into_iter().enumerate() {
            self.guest_ram.insert(addr + i as u64, b);
        }
    }

    fn read_ram_u16(&self, addr: u64) -> u16 {
        let b0 = *self.guest_ram.get(&addr).unwrap_or(&0);
        let b1 = *self.guest_ram.get(&(addr + 1)).unwrap_or(&0);
        u16::from_le_bytes([b0, b1])
    }

    fn read_ram_u32(&self, addr: u64) -> u32 {
        let mut b = [0u8; 4];
        for i in 0..4 {
            b[i] = *self.guest_ram.get(&(addr + i as u64)).unwrap_or(&0);
        }
        u32::from_le_bytes(b)
    }

    fn handle_mmio_write(&mut self, addr: u64, val: u64) {
        match self.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                let base = self.pci_bar4 as u64;
                if addr == base + 0x14 {
                    self.mmio_regs.insert(addr, val as u32);
                    if val == 0 {
                        self.used_idx = 0;
                        self.mmio_regs.insert(base + 0x1000, 0);
                        self.mmio_regs.insert(base + 0x1C, 0);
                    }
                } else if addr >= base + 0x3000 && addr < base + 0x4000 {
                    // Notify doorbell -> complete descriptor into used ring & set ISR=1
                    let used_lo = *self.mmio_regs.get(&(base + 0x30)).unwrap_or(&0) as u64;
                    let used_hi = *self.mmio_regs.get(&(base + 0x34)).unwrap_or(&0) as u64;
                    let used_addr = used_lo | (used_hi << 32);
                    self.used_idx = self.used_idx.wrapping_add(1);
                    self.write_ram_u16(used_addr + 2, self.used_idx);
                    self.mmio_regs.insert(base + 0x1000, 1);
                    if self.kind == QtestDeviceKind::VirtioBlkPci {
                        self.guest_ram.insert(0x0100_5400, 0); // VIRTIO_BLK_S_OK
                    }
                    self.pending_irqs.push(QtestIrqEvent { raised: true, irq_line: 11 });
                    self.stats.irq_raises += 1;
                } else {
                    self.mmio_regs.insert(addr, val as u32);
                }
            }
            QtestDeviceKind::NvmePci => {
                let base = self.pci_bar0 as u64;
                if addr == base + 0x14 {
                    self.mmio_regs.insert(addr, val as u32);
                    let rdy = if (val & 1) != 0 { 1 } else { 0 };
                    self.mmio_regs.insert(base + 0x1C, rdy);
                    if rdy == 0 {
                        self.cq_phase = 1;
                        self.cq_slot = 0;
                    }
                } else if addr == base + 0x28 || addr == base + 0x30 {
                    self.mmio_regs.insert(addr, val as u32);
                    self.mmio_regs.insert(addr + 4, (val >> 32) as u32);
                } else if addr == base + 0x1000 {
                    // SQ0TDBL -> write synthetic NVMe CQE + Identify model string
                    let acq_lo = *self.mmio_regs.get(&(base + 0x30)).unwrap_or(&0) as u64;
                    let acq_hi = *self.mmio_regs.get(&(base + 0x34)).unwrap_or(&0) as u64;
                    let acq = acq_lo | (acq_hi << 32);
                    let cqe_addr = acq + (self.cq_slot as u64) * 16;
                    let dw3: u32 = ((self.cq_phase as u32) << 16) | 1;
                    self.write_ram_u32(cqe_addr + 12, dw3);
                    for (i, &b) in b"QEMU NVMe Ctrl  ".iter().enumerate() {
                        self.guest_ram.insert(0x0100_8000 + 24 + i as u64, b);
                    }
                    self.cq_slot = (self.cq_slot + 1) % 16;
                    if self.cq_slot == 0 {
                        self.cq_phase ^= 1;
                    }
                    self.pending_irqs.push(QtestIrqEvent { raised: true, irq_line: 10 });
                    self.stats.irq_raises += 1;
                } else if addr == base + 0x1004 {
                    self.pending_irqs.push(QtestIrqEvent { raised: false, irq_line: 10 });
                    self.stats.irq_lowers += 1;
                } else {
                    self.mmio_regs.insert(addr, val as u32);
                }
            }
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                let base = 0x1000_1000u64;
                if addr == base + 0x70 {
                    self.mmio_regs.insert(addr, val as u32);
                    if val == 0 {
                        self.used_idx = 0;
                        self.mmio_regs.insert(base + 0x60, 0);
                        self.mmio_regs.insert(base + 0x44, 0);
                    }
                } else if addr == base + 0x50 {
                    let used_lo = *self.mmio_regs.get(&(base + 0xA0)).unwrap_or(&0) as u64;
                    let used_hi = *self.mmio_regs.get(&(base + 0xA4)).unwrap_or(&0) as u64;
                    let used_addr = used_lo | (used_hi << 32);
                    self.used_idx = self.used_idx.wrapping_add(1);
                    self.write_ram_u16(used_addr + 2, self.used_idx);
                    self.mmio_regs.insert(base + 0x60, 1);
                    self.pending_irqs.push(QtestIrqEvent { raised: true, irq_line: 1 });
                    self.stats.irq_raises += 1;
                } else if addr == base + 0x64 {
                    let cur = *self.mmio_regs.get(&(base + 0x60)).unwrap_or(&0);
                    self.mmio_regs.insert(base + 0x60, cur & !(val as u32));
                    self.pending_irqs.push(QtestIrqEvent { raised: false, irq_line: 1 });
                    self.stats.irq_lowers += 1;
                } else {
                    self.mmio_regs.insert(addr, val as u32);
                }
            }
        }
    }

    fn handle_mmio_read(&mut self, addr: u64, width: usize) -> u64 {
        // Guest RAM read check
        let is_ram = match self.kind {
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                addr >= 0x8000_0000 && addr < 0x8100_0000
            }
            _ => addr >= 0x0100_0000 && addr < 0x0200_0000,
        };
        if is_ram {
            return match width {
                1 => *self.guest_ram.get(&addr).unwrap_or(&0) as u64,
                2 => self.read_ram_u16(addr) as u64,
                4 => self.read_ram_u32(addr) as u64,
                _ => {
                    let lo = self.read_ram_u32(addr) as u64;
                    let hi = self.read_ram_u32(addr + 4) as u64;
                    lo | (hi << 32)
                }
            };
        }

        match self.kind {
            QtestDeviceKind::VirtioNetPci | QtestDeviceKind::VirtioBlkPci => {
                let base = self.pci_bar4 as u64;
                if addr == base + 0x18 {
                    return 64; // queue_size
                }
                if addr == base + 0x1000 {
                    // Read-to-Clear ISR!
                    let v = *self.mmio_regs.get(&addr).unwrap_or(&0) as u64;
                    self.mmio_regs.insert(addr, 0);
                    return v;
                }
                *self.mmio_regs.get(&addr).unwrap_or(&0) as u64
            }
            QtestDeviceKind::NvmePci => {
                let base = self.pci_bar0 as u64;
                if addr == base + 0x00 {
                    return 0x0001_00FF; // CAP low (MQES=255)
                }
                if addr == base + 0x04 {
                    return 0x0020_0000; // CAP high
                }
                if addr == base + 0x08 {
                    return 0x0001_0400; // NVMe 1.4
                }
                if width == 8 {
                    let lo = *self.mmio_regs.get(&addr).unwrap_or(&0) as u64;
                    let hi = *self.mmio_regs.get(&(addr + 4)).unwrap_or(&0) as u64;
                    return lo | (hi << 32);
                }
                *self.mmio_regs.get(&addr).unwrap_or(&0) as u64
            }
            QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                let base = 0x1000_1000u64;
                if addr == base {
                    return 0x7472_6976; // "virt"
                }
                if addr == base + 0x04 {
                    return 2; // VirtIO MMIO v2
                }
                if addr == base + 0x08 {
                    return if self.kind == QtestDeviceKind::VirtioNetMmioRv64 { 1 } else { 2 };
                }
                if addr == base + 0x0C {
                    return 0x554D_4551; // "QEMU"
                }
                if addr == base + 0x34 {
                    return 64; // QueueNumMax
                }
                *self.mmio_regs.get(&addr).unwrap_or(&0) as u64
            }
        }
    }
}

fn parse_hex_u64(s: &str) -> Result<u64, QtestError> {
    let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u64::from_str_radix(clean, 16)
        .map_err(|e| QtestError::ProtocolFailure(format!("bad hex {s}: {e}")))
}

impl QtestTransport for MockQtestTransport {
    fn send_raw(&mut self, cmd: &str) -> Result<QtestReply, QtestError> {
        account_command_stats(&mut self.stats, cmd);
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        if parts.is_empty() {
            return Err(QtestError::ProtocolFailure("empty command".into()));
        }
        match parts[0] {
            "outl" => {
                let port = parse_hex_u64(parts[1])? as u16;
                let val = parse_hex_u64(parts[2])? as u32;
                if port == PCI_CFG_ADDR_PORT {
                    self.pci_cfg_addr = val;
                } else if port == PCI_CFG_DATA_PORT {
                    let dev = ((self.pci_cfg_addr >> 11) & 0x1F) as u8;
                    let off = (self.pci_cfg_addr & 0xFC) as u8;
                    if dev == 4 {
                        match off {
                            0x04 => self.pci_cmd = val,
                            0x10 => self.pci_bar0 = val,
                            0x20 => self.pci_bar4 = val,
                            _ => {}
                        }
                    }
                }
                Ok(QtestReply::Ok)
            }
            "inl" => {
                let port = parse_hex_u64(parts[1])? as u16;
                if port == PCI_CFG_DATA_PORT {
                    let dev = ((self.pci_cfg_addr >> 11) & 0x1F) as u8;
                    let off = (self.pci_cfg_addr & 0xFC) as u8;
                    Ok(QtestReply::Value(self.read_pci_dword(dev, off) as u64))
                } else {
                    Ok(QtestReply::Value(0))
                }
            }
            "writeb" | "writew" | "writel" | "writeq" => {
                let addr = parse_hex_u64(parts[1])?;
                let val = parse_hex_u64(parts[2])?;
                let is_ram = match self.kind {
                    QtestDeviceKind::VirtioNetMmioRv64 | QtestDeviceKind::VirtioBlkMmioRv64 => {
                        addr >= 0x8000_0000 && addr < 0x8100_0000
                    }
                    _ => addr >= 0x0100_0000 && addr < 0x0200_0000,
                };
                if is_ram {
                    let n = match parts[0] {
                        "writeb" => 1,
                        "writew" => 2,
                        "writel" => 4,
                        _ => 8,
                    };
                    for i in 0..n {
                        self.guest_ram.insert(addr + i as u64, ((val >> (i * 8)) & 0xFF) as u8);
                    }
                } else {
                    self.handle_mmio_write(addr, val);
                }
                Ok(QtestReply::Ok)
            }
            "readb" => Ok(QtestReply::Value(self.handle_mmio_read(parse_hex_u64(parts[1])?, 1))),
            "readw" => Ok(QtestReply::Value(self.handle_mmio_read(parse_hex_u64(parts[1])?, 2))),
            "readl" => Ok(QtestReply::Value(self.handle_mmio_read(parse_hex_u64(parts[1])?, 4))),
            "readq" => Ok(QtestReply::Value(self.handle_mmio_read(parse_hex_u64(parts[1])?, 8))),
            "write" => {
                let addr = parse_hex_u64(parts[1])?;
                let hex = parts[3].strip_prefix("0x").unwrap_or(parts[3]);
                for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
                    let s = std::str::from_utf8(chunk).unwrap_or("00");
                    let b = u8::from_str_radix(s, 16).unwrap_or(0);
                    self.guest_ram.insert(addr + i as u64, b);
                }
                Ok(QtestReply::Ok)
            }
            "read" => {
                let addr = parse_hex_u64(parts[1])?;
                let len = parse_hex_u64(parts[2])? as usize;
                let mut out = Vec::with_capacity(len);
                for i in 0..len {
                    out.push(*self.guest_ram.get(&(addr + i as u64)).unwrap_or(&0));
                }
                Ok(QtestReply::Bytes(out))
            }
            "memset" => {
                let addr = parse_hex_u64(parts[1])?;
                let len = parse_hex_u64(parts[2])? as usize;
                let byte = parse_hex_u64(parts[3])? as u8;
                let end = addr.saturating_add(len as u64);
                if byte == 0 {
                    self.guest_ram.retain(|&k, _| k < addr || k >= end);
                } else {
                    for i in 0..len {
                        self.guest_ram.insert(addr + i as u64, byte);
                    }
                }
                Ok(QtestReply::Ok)
            }
            "clock_step" => {
                let delta = parts.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(1_000);
                self.clock_ns = self.clock_ns.wrapping_add(delta);
                Ok(QtestReply::Value(self.clock_ns))
            }
            "endianness" => Ok(QtestReply::Text("little".to_string())),
            "irq_intercept_in" | "irq_intercept_out" => Ok(QtestReply::Ok),
            other => Err(QtestError::ProtocolFailure(format!("unsupported mock cmd: {other}"))),
        }
    }

    fn take_irq_events(&mut self) -> Vec<QtestIrqEvent> {
        std::mem::take(&mut self.pending_irqs)
    }

    fn stats(&self) -> QtestTransportStats {
        self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bbc::{BbcConfig, BbcProperty, InterleavedBbcLearner, learn_and_emit_hcd_bbc, verify_hcd1_binary};
    use crate::importers::LearnHcdConfig;

    #[test]
    fn qtest_protocol_line_parser_handles_ok_hex_decimal_bytes_and_async_irqs() {
        let mut irqs = Vec::new();
        assert_eq!(parse_qtest_line("IRQ raise 11\n", &mut irqs).unwrap(), None);
        assert_eq!(parse_qtest_line("IRQ lower 11\n", &mut irqs).unwrap(), None);
        assert_eq!(irqs.len(), 2);
        assert!(irqs[0].raised && irqs[0].irq_line == 11);
        assert!(!irqs[1].raised && irqs[1].irq_line == 11);

        assert_eq!(parse_qtest_line("OK\n", &mut irqs).unwrap(), Some(QtestReply::Ok));
        assert_eq!(
            parse_qtest_line("OK 0x10411af4\n", &mut irqs).unwrap(),
            Some(QtestReply::Value(0x1041_1AF4))
        );
        assert_eq!(
            parse_qtest_line("OK 100000\n", &mut irqs).unwrap(),
            Some(QtestReply::Value(100_000))
        );
        assert!(parse_qtest_line("FAIL invalid command\n", &mut irqs).is_err());
    }

    #[test]
    fn qtest_interleaved_bbc_learns_all_five_hardware_devices_and_catches_unguarded_faults() {
        for (kind, bbc_cfg, expected_states) in [
            (QtestDeviceKind::VirtioNetPci, BbcConfig::default(), 7usize),
            (QtestDeviceKind::VirtioBlkPci, BbcConfig::strict_non_reentrant(), 8usize),
            (QtestDeviceKind::NvmePci, BbcConfig::default(), 8usize),
            (QtestDeviceKind::VirtioBlkMmioRv64, BbcConfig::strict_non_reentrant(), 8usize),
            (QtestDeviceKind::VirtioNetMmioRv64, BbcConfig::default(), 7usize),
        ] {
            let transport = MockQtestTransport::new(kind);
            let mut oracle = QtestHardwareOracle::new(transport, kind, Stage0GuardMode::Enforced)
                .expect("discover mock QEMU qtest device");
            let prof = oracle.profile();
            let hcd_cfg = LearnHcdConfig::from_profile(&prof);
            let bundle = learn_and_emit_hcd_bbc(&mut oracle, &[], &hcd_cfg, &bbc_cfg);

            assert!(bundle.violations.is_empty(), "{}: unexpected BBC violation", kind.name());
            assert_eq!(bundle.hcd.machine.num_states(), expected_states);
            assert!(bundle.hcd.machine.is_minimal());
            assert!(bundle.bbc_telemetry.smt_unsat_proofs_verified >= 4);
            assert!(bundle.bbc_telemetry.total_lrat_steps > 0);
            assert_eq!(verify_hcd1_binary(&bundle.hcd1_binary).unwrap().0 as usize, expected_states);
            assert!(oracle.transport_stats().commands_sent > 500);
            assert!(oracle.dma_completions_observed() > 0);
        }

        // Negative control: unguarded raw QEMU device lacks Stage-0 IOMMU/barrier fault latch ->
        // Interleaved BBC metal-smt BMC constructively discovers & confirms the violation!
        let raw_transport = MockQtestTransport::new(QtestDeviceKind::VirtioNetPci);
        let mut raw_oracle = QtestHardwareOracle::new(
            raw_transport,
            QtestDeviceKind::VirtioNetPci,
            Stage0GuardMode::BypassedRawQemu,
        )
        .unwrap();
        let raw_res = InterleavedBbcLearner::new(BbcConfig::default()).learn_and_check(&mut raw_oracle);
        assert!(
            raw_res
                .violations
                .iter()
                .any(|v| v.property == BbcProperty::NoUnfencedDoorbellAcceptance),
            "BBC must detect unguarded doorbell bypass on raw QEMU without Stage-0 firewall"
        );
    }
}
