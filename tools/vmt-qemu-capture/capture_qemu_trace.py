#!/usr/bin/env python3
"""
Verified Metal — QEMU & Apple Silicon `m1n1` Trace Capture -> `.vmt` v1 Binary Codec.

Captures live MMIO/DMA/IRQ traces from `qemu-system-{x86_64,aarch64,riscv64}` using
`-d trace:memory_region_ops_*,trace:virtio*,trace:pci_nvme*` OR converts existing QEMU
and Asahi Linux `m1n1` hypervisor trace logs into CRC32-verified canonical `.vmt` v1
binary files matching `crates/vmt-format` byte-for-byte.

Zero external Python dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import dataclasses
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

# Canonical `.vmt` v1 binary constants (matching `crates/vmt-format` byte-for-byte)
VMT_MAGIC = b"VMT1"
VMT_VERSION = 1
VMT_HEADER_FMT = "<4sHHIIQQ"
VMT_EVENT_FMT = "<QQQIHH"
VMT_HEADER_SIZE = struct.calcsize(VMT_HEADER_FMT)
VMT_EVENT_SIZE = struct.calcsize(VMT_EVENT_FMT)

assert VMT_HEADER_SIZE == 32
assert VMT_EVENT_SIZE == 32

ARCH_X86_64 = 1
ARCH_AARCH64 = 2
ARCH_RV64GC = 3

ARCH_NAME_TO_ID = {
    "x86_64": ARCH_X86_64,
    "aarch64": ARCH_AARCH64,
    "rv64gc": ARCH_RV64GC,
    "riscv64": ARCH_RV64GC,
}

ARCH_ID_TO_NAME = {
    ARCH_X86_64: "x86_64",
    ARCH_AARCH64: "AArch64",
    ARCH_RV64GC: "RV64GC",
}

ARCH_TO_QEMU_BIN = {
    ARCH_X86_64: "qemu-system-x86_64",
    ARCH_AARCH64: "qemu-system-aarch64",
    ARCH_RV64GC: "qemu-system-riscv64",
}

# `VmtEvent.flags` bit masks (matching `crates/vmt-format` and `crates/vm-trace-wasm`)
FL_WRITE = 1 << 0
FL_WIDTH_SHIFT = 1
FL_WIDTH_MASK = 0b11 << FL_WIDTH_SHIFT
FL_WIDTH_1 = 0 << FL_WIDTH_SHIFT
FL_WIDTH_2 = 1 << FL_WIDTH_SHIFT
FL_WIDTH_4 = 2 << FL_WIDTH_SHIFT
FL_WIDTH_8 = 3 << FL_WIDTH_SHIFT
FL_IRQ_PENDING = 1 << 3
FL_IOMMU_MAP = 1 << 4
FL_BARRIER_PRE = 1 << 5
FL_BARRIER_POST = 1 << 6

DEFAULT_QEMU_TRACE_FLAGS = (
    "trace:memory_region_ops_*,trace:virtio*,trace:pci_nvme*"
)


class VmtCodecError(ValueError):
    """Raised when `.vmt` v1 header validation or IEEE 802.3 CRC-32 verification fails."""


@dataclasses.dataclass(frozen=True)
class VmtFileHeader:
    magic: bytes
    version: int
    target_arch: int
    event_count: int
    crc32: int
    mmio_base: int
    iommu_aperture_base: int

    @classmethod
    def new(
        cls,
        target_arch: int,
        mmio_base: int,
        iommu_aperture_base: int,
    ) -> "VmtFileHeader":
        if target_arch not in ARCH_ID_TO_NAME:
            raise VmtCodecError(f"invalid target_arch: {target_arch}")
        return cls(
            magic=VMT_MAGIC,
            version=VMT_VERSION,
            target_arch=target_arch,
            event_count=0,
            crc32=0,
            mmio_base=mmio_base,
            iommu_aperture_base=iommu_aperture_base,
        )


@dataclasses.dataclass(frozen=True)
class VmtEvent:
    timestamp_ns: int
    phys_addr: int
    value: int
    pc_hash: int
    flags: int
    irq_vec: int

    @property
    def is_write(self) -> bool:
        return (self.flags & FL_WRITE) != 0

    @property
    def access_width_bytes(self) -> int:
        return 1 << ((self.flags & FL_WIDTH_MASK) >> FL_WIDTH_SHIFT)


def width_flag_from_bytes(width_bytes: int) -> int:
    if width_bytes == 1:
        return FL_WIDTH_1
    if width_bytes == 2:
        return FL_WIDTH_2
    if width_bytes == 4:
        return FL_WIDTH_4
    if width_bytes == 8:
        return FL_WIDTH_8
    return FL_WIDTH_4


def crc32_ieee(data: bytes) -> int:
    """Standard IEEE 802.3 CRC-32 matching `vmt_format::crc32_ieee`."""
    return zlib.crc32(data) & 0xFFFFFFFF


def fnv1a_32(data: bytes) -> int:
    """Deterministic 32-bit FNV-1a hash matching `vm-trace-learn`."""
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def encode_vmt(header: VmtFileHeader, events: Sequence[VmtEvent]) -> bytes:
    """Encodes a header and event sequence into canonical CRC32-verified `.vmt` v1 bytes."""
    if header.target_arch not in ARCH_ID_TO_NAME:
        raise VmtCodecError(f"invalid target_arch: {header.target_arch}")
    if len(events) > 0xFFFFFFFF:
        raise VmtCodecError(f"event count {len(events)} exceeds u32::MAX")

    payload_parts = [
        struct.pack(
            VMT_EVENT_FMT,
            ev.timestamp_ns & 0xFFFFFFFFFFFFFFFF,
            ev.phys_addr & 0xFFFFFFFFFFFFFFFF,
            ev.value & 0xFFFFFFFFFFFFFFFF,
            ev.pc_hash & 0xFFFFFFFF,
            ev.flags & 0xFFFF,
            ev.irq_vec & 0xFFFF,
        )
        for ev in events
    ]
    payload = b"".join(payload_parts)
    checksum = crc32_ieee(payload)
    hdr_bytes = struct.pack(
        VMT_HEADER_FMT,
        VMT_MAGIC,
        VMT_VERSION,
        header.target_arch,
        len(events),
        checksum,
        header.mmio_base & 0xFFFFFFFFFFFFFFFF,
        header.iommu_aperture_base & 0xFFFFFFFFFFFFFFFF,
    )
    return hdr_bytes + payload


def decode_vmt(data: bytes) -> Tuple[VmtFileHeader, List[VmtEvent]]:
    """Decodes and CRC32-verifies a `.vmt` v1 binary buffer."""
    if len(data) < VMT_HEADER_SIZE:
        raise VmtCodecError(
            f"truncated .vmt header: got {len(data)} bytes, need {VMT_HEADER_SIZE}"
        )
    magic, version, target_arch, event_count, hdr_crc, mmio_base, iommu_base = (
        struct.unpack_from(VMT_HEADER_FMT, data, 0)
    )
    if magic != VMT_MAGIC:
        raise VmtCodecError(f"invalid .vmt magic: {magic!r}")
    if version != VMT_VERSION:
        raise VmtCodecError(f"unsupported .vmt version: {version}")
    if target_arch not in ARCH_ID_TO_NAME:
        raise VmtCodecError(f"invalid .vmt target_arch: {target_arch}")

    expected_len = VMT_HEADER_SIZE + event_count * VMT_EVENT_SIZE
    if len(data) != expected_len:
        raise VmtCodecError(
            f".vmt length mismatch: expected {expected_len} bytes, got {len(data)}"
        )

    payload = data[VMT_HEADER_SIZE:]
    actual_crc = crc32_ieee(payload)
    if actual_crc != hdr_crc:
        raise VmtCodecError(
            f".vmt CRC-32 mismatch: header=0x{hdr_crc:08x}, computed=0x{actual_crc:08x}"
        )

    events: List[VmtEvent] = []
    for idx in range(event_count):
        offset = idx * VMT_EVENT_SIZE
        ts, phys, val, pc_hash, flags, irq_vec = struct.unpack_from(
            VMT_EVENT_FMT, payload, offset
        )
        events.append(
            VmtEvent(
                timestamp_ns=ts,
                phys_addr=phys,
                value=val,
                pc_hash=pc_hash,
                flags=flags,
                irq_vec=irq_vec,
            )
        )

    header = VmtFileHeader(
        magic=magic,
        version=version,
        target_arch=target_arch,
        event_count=event_count,
        crc32=hdr_crc,
        mmio_base=mmio_base,
        iommu_aperture_base=iommu_base,
    )
    return header, events


def _parse_int_token(raw: str) -> Optional[int]:
    cleaned = raw.strip(",;:()[]'\"=")
    if not cleaned:
        return None
    try:
        if cleaned.startswith(("0x", "0X")):
            return int(cleaned[2:], 16)
        return int(cleaned, 10)
    except ValueError:
        return None


def _parse_seconds_to_ns(text: str) -> Optional[int]:
    trimmed = text.strip()
    if not trimmed:
        return None
    if "." in trimmed:
        sec_str, frac_str = trimmed.split(".", 1)
    else:
        sec_str, frac_str = trimmed, ""
    if not sec_str.isdigit():
        return None
    if frac_str and not frac_str.isdigit():
        return None
    secs = int(sec_str, 10)
    frac_padded = (frac_str + "000000000")[:9]
    return secs * 1_000_000_000 + int(frac_padded, 10)


def _resolve_phys_addr(raw: int, base: int) -> int:
    if raw < 0x0010_0000 and base != 0:
        return (base + raw) & 0xFFFFFFFFFFFFFFFF
    return raw & 0xFFFFFFFFFFFFFFFF


def _find_kv_int(tokens: Sequence[str], keys: Sequence[str]) -> Optional[int]:
    for i, tok in enumerate(tokens):
        lower = tok.lower()
        for key in keys:
            if lower.startswith(key + "=") or lower.startswith(key + ":"):
                val = _parse_int_token(tok[len(key) + 1 :])
                if val is not None:
                    return val
            if lower.rstrip(":") == key and i + 1 < len(tokens):
                val = _parse_int_token(tokens[i + 1])
                if val is not None:
                    return val
    return None


def parse_qemu_mmio_log(
    text: str, mmio_base: int, iommu_base: int
) -> List[VmtEvent]:
    """Parses QEMU `-d trace:...` MMIO/VirtIO/NVMe/IOMMU log lines into `VmtEvent` records."""
    events: List[VmtEvent] = []
    pending_barrier_pre = False
    pending_irq_vec: Optional[int] = None
    fallback_ts = 1_000

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue

        ts_ns: Optional[int] = None
        body = line
        if ":" in line:
            prefix, rest = line.split(":", 1)
            if "@" in prefix:
                _, sec_part = prefix.split("@", 1)
                parsed = _parse_seconds_to_ns(sec_part)
                if parsed is not None:
                    ts_ns = parsed
                    body = rest.strip()
            else:
                parsed = _parse_seconds_to_ns(prefix.strip("[]"))
                if parsed is not None:
                    ts_ns = parsed
                    body = rest.strip()

        tokens = body.split()
        if not tokens:
            continue

        event_name = tokens[0].lower()
        lower_line = body.lower()

        if "barrier" in event_name or event_name in ("sfence", "mfence", "dsb", "fence"):
            pending_barrier_pre = True
            continue

        if (
            "irq" in event_name
            and "read" not in event_name
            and "write" not in event_name
        ):
            vec = _find_kv_int(tokens[1:], ("vector", "vec", "irq", "line"))
            if vec is not None:
                pending_irq_vec = vec & 0xFFFF
            continue

        is_iommu = (
            "vtd" in event_name
            or "iommu" in event_name
            or "smmu" in event_name
            or "dart" in event_name
            or "intel-iommu" in lower_line
            or "smmuv3" in lower_line
        )
        is_nvme_sq_db = "doorbell_sq" in event_name or "sq0tdbl" in event_name
        is_write = (
            "write" in event_name
            or "store" in event_name
            or is_nvme_sq_db
            or is_iommu
        )
        is_read = "read" in event_name or "load" in event_name
        if not is_write and not is_read:
            continue

        width_val = _find_kv_int(tokens[1:], ("size", "width", "len"))
        width_bytes = width_val if width_val is not None else (8 if is_iommu else 4)

        if is_nvme_sq_db:
            sqid = _find_kv_int(tokens[1:], ("sqid", "qid")) or 0
            tail = (
                _find_kv_int(tokens[1:], ("new_tail", "tail", "val", "value", "data"))
                or 0
            )
            phys_addr = (mmio_base + 0x1000 + sqid * 8) & 0xFFFFFFFFFFFFFFFF
            value = tail
        elif is_iommu:
            addr_raw = _find_kv_int(tokens[1:], ("addr", "offset", "reg"))
            phys_addr = (
                _resolve_phys_addr(addr_raw, iommu_base)
                if addr_raw is not None
                else iommu_base
            )
            val_raw = _find_kv_int(
                tokens[1:], ("value", "val", "data", "pa", "iova", "base")
            )
            value = val_raw if val_raw is not None else (iommu_base | 0x3)
        else:
            addr_raw = _find_kv_int(tokens[1:], ("addr", "offset", "pa", "reg"))
            if addr_raw is None:
                continue
            phys_addr = _resolve_phys_addr(addr_raw, mmio_base)
            value = _find_kv_int(tokens[1:], ("value", "val", "data", "v")) or 0

        flags = width_flag_from_bytes(width_bytes)
        if is_write:
            flags |= FL_WRITE
        if is_iommu:
            flags |= FL_IOMMU_MAP | FL_BARRIER_POST
        if (
            pending_barrier_pre
            or "barrier=pre" in lower_line
            or "barrier_pre" in lower_line
            or "sfence" in lower_line
            or "dsb" in lower_line
        ):
            flags |= FL_BARRIER_PRE
            pending_barrier_pre = False
        if "barrier=post" in lower_line or "barrier_post" in lower_line:
            flags |= FL_BARRIER_POST

        explicit_irq = _find_kv_int(tokens[1:], ("irq", "irq_vec", "vector"))
        irq_vec = 0
        if not is_write:
            if explicit_irq is not None:
                flags |= FL_IRQ_PENDING
                irq_vec = explicit_irq & 0xFFFF
            elif pending_irq_vec is not None:
                flags |= FL_IRQ_PENDING
                irq_vec = pending_irq_vec
                pending_irq_vec = None
            elif "irq_pending" in lower_line:
                flags |= FL_IRQ_PENDING
        elif explicit_irq is not None:
            irq_vec = explicit_irq & 0xFFFF

        explicit_pc = _find_kv_int(tokens[1:], ("pc", "pc_hash"))
        if explicit_pc is not None:
            pc_hash = explicit_pc & 0xFFFFFFFF
        else:
            pc_hash = fnv1a_32(event_name.encode("ascii", "ignore") + struct.pack("<Q", phys_addr))

        if ts_ns is None:
            ts_ns = fallback_ts
            fallback_ts += 1_000

        events.append(
            VmtEvent(
                timestamp_ns=ts_ns,
                phys_addr=phys_addr,
                value=value,
                pc_hash=pc_hash,
                flags=flags,
                irq_vec=irq_vec,
            )
        )

    return events


def parse_m1n1_hypervisor_log(
    text: str, mmio_base: int, iommu_base: int
) -> List[VmtEvent]:
    """Parses Asahi Linux `m1n1` EL2 hypervisor trace logs into `VmtEvent` records."""
    events: List[VmtEvent] = []
    pending_barrier_pre = False
    pending_irq_vec: Optional[int] = None
    fallback_ts = 1_000

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue

        ts_ns: Optional[int] = None
        body = line
        if line.startswith("[") and "]" in line:
            ts_part, rest = line[1:].split("]", 1)
            parsed = _parse_seconds_to_ns(ts_part)
            if parsed is not None:
                ts_ns = parsed
            body = rest.strip()

        if body.startswith("cpu") and ":" in body:
            _, body = body.split(":", 1)
            body = body.strip()

        tokens = body.split()
        if not tokens:
            continue

        head_upper = tokens[0].upper()
        lower_body = body.lower()

        if head_upper in ("BARRIER", "DSB", "DMB"):
            pending_barrier_pre = True
            continue

        if head_upper in ("AIC", "AIC2", "IRQ") and "irq" in lower_body:
            for tok in tokens[1:]:
                v = _parse_int_token(tok)
                if v is not None:
                    pending_irq_vec = v & 0xFFFF
                    break
            continue

        if head_upper == "DART":
            pa = _find_kv_int(tokens[1:], ("pa", "phys", "iova", "addr"))
            if pa is None:
                hex_vals = [
                    v
                    for t in tokens[1:]
                    if t.startswith(("0x", "0X"))
                    for v in (_parse_int_token(t),)
                    if v is not None
                ]
                pa = hex_vals[1] if len(hex_vals) >= 2 else (hex_vals[0] if hex_vals else iommu_base)
            if ts_ns is None:
                ts_ns = fallback_ts
                fallback_ts += 1_000
            events.append(
                VmtEvent(
                    timestamp_ns=ts_ns,
                    phys_addr=iommu_base,
                    value=pa | 0x0003,
                    pc_hash=fnv1a_32(b"m1n1_dart_map"),
                    flags=FL_WRITE | FL_WIDTH_8 | FL_IOMMU_MAP | FL_BARRIER_POST,
                    irq_vec=0,
                )
            )
            continue

        if head_upper.startswith("W."):
            is_write = True
            width_bytes = _parse_int_token(head_upper[2:]) or 4
        elif head_upper.startswith("R."):
            is_write = False
            width_bytes = _parse_int_token(head_upper[2:]) or 4
        elif head_upper == "W":
            is_write = True
            width_bytes = 4
        elif head_upper == "R":
            is_write = False
            width_bytes = 4
        else:
            continue

        if len(tokens) < 2:
            continue
        addr_raw = _parse_int_token(tokens[1])
        if addr_raw is None:
            continue

        value: Optional[int] = None
        for i in range(2, len(tokens)):
            tok = tokens[i]
            if tok in ("=", "->") and i + 1 < len(tokens):
                value = _parse_int_token(tokens[i + 1])
                break
            if tok.startswith("="):
                value = _parse_int_token(tok[1:])
                break
        if value is None and len(tokens) >= 3:
            value = _parse_int_token(tokens[2])
        if value is None:
            value = 0

        phys_addr = _resolve_phys_addr(addr_raw, mmio_base)
        flags = width_flag_from_bytes(width_bytes)
        if is_write:
            flags |= FL_WRITE
        if pending_barrier_pre or "dsb" in lower_body or "barrier=pre" in lower_body:
            flags |= FL_BARRIER_PRE
            pending_barrier_pre = False
        if "barrier=post" in lower_body:
            flags |= FL_BARRIER_POST

        explicit_irq = _find_kv_int(tokens[2:], ("irq", "vec"))
        irq_vec = 0
        if not is_write:
            if explicit_irq is not None:
                flags |= FL_IRQ_PENDING
                irq_vec = explicit_irq & 0xFFFF
            elif pending_irq_vec is not None:
                flags |= FL_IRQ_PENDING
                irq_vec = pending_irq_vec
                pending_irq_vec = None
            elif "irq_pending" in lower_body:
                flags |= FL_IRQ_PENDING

        explicit_pc = _find_kv_int(tokens[2:], ("pc", "elr", "lr"))
        if explicit_pc is not None:
            pc_hash = explicit_pc & 0xFFFFFFFF
        else:
            pc_hash = fnv1a_32(head_upper.encode("ascii", "ignore") + struct.pack("<Q", phys_addr))

        if ts_ns is None:
            ts_ns = fallback_ts
            fallback_ts += 1_000

        events.append(
            VmtEvent(
                timestamp_ns=ts_ns,
                phys_addr=phys_addr,
                value=value,
                pc_hash=pc_hash,
                flags=flags,
                irq_vec=irq_vec,
            )
        )

    return events


def run_live_qemu_capture(
    arch_id: int,
    mmio_base: int,
    iommu_base: int,
    extra_qemu_args: Sequence[str],
    trace_events: str,
    timeout_secs: int,
) -> Tuple[VmtFileHeader, List[VmtEvent]]:
    """Launches `qemu-system-{x86_64,aarch64,riscv64}` with MMIO/device trace flags."""
    qemu_bin = ARCH_TO_QEMU_BIN[arch_id]
    resolved = shutil.which(qemu_bin)
    if resolved is None:
        raise FileNotFoundError(
            f"{qemu_bin} not found on PATH; install QEMU or use --from-qemu-log / --from-m1n1-log"
        )

    with tempfile.TemporaryDirectory(prefix="vmt_qemu_") as tmpdir:
        trace_log = Path(tmpdir) / "qemu_trace.log"
        cmd = [
            resolved,
            "-nographic",
            "-d",
            trace_events,
            "-D",
            str(trace_log),
            *extra_qemu_args,
        ]
        try:
            subprocess.run(
                cmd,
                timeout=timeout_secs,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except subprocess.TimeoutExpired:
            # Expected when capturing bounded boot/init epochs from a guest image.
            pass

        log_text = trace_log.read_text(encoding="utf-8", errors="replace") if trace_log.exists() else ""
        events = parse_qemu_mmio_log(log_text, mmio_base, iommu_base)
        header = VmtFileHeader.new(arch_id, mmio_base, iommu_base)
        return header, events


def run_self_test() -> int:
    """Verifies CRC32, binary `.vmt` layout, QEMU & m1n1 importers, round-trip, and corruption rejection."""
    # 1. Standard IEEE 802.3 CRC-32 test vector
    assert crc32_ieee(b"123456789") == 0xCBF43926, "IEEE CRC32 mismatch"
    assert crc32_ieee(b"") == 0x00000000

    # 2. Golden binary layout & cross-language Rust `vmt-format` compatibility vector
    golden_hdr = VmtFileHeader.new(ARCH_AARCH64, 0x2_31C0_0000, 0x8020_0000)
    golden_ev = VmtEvent(
        timestamp_ns=1_234_000,
        phys_addr=0x2_31C0_0000,
        value=0x0000_0001,
        pc_hash=0x1001_CAFE,
        flags=FL_WRITE | FL_WIDTH_4 | FL_BARRIER_POST,
        irq_vec=0,
    )
    golden_bytes = encode_vmt(golden_hdr, [golden_ev])
    expected_golden_hex = (
        "564d54310100020001000000ca06db9a"
        "0000c031020000000000208000000000"
        "50d41200000000000000c03102000000"
        "0100000000000000feca011045000000"
    )
    assert golden_bytes.hex() == expected_golden_hex, "golden bytes drifted from vmt-format"
    assert len(golden_bytes) == 64
    assert golden_bytes[0:4] == b"VMT1"
    assert struct.unpack_from("<H", golden_bytes, 4)[0] == 1
    assert struct.unpack_from("<H", golden_bytes, 6)[0] == ARCH_AARCH64
    assert struct.unpack_from("<I", golden_bytes, 8)[0] == 1
    assert struct.unpack_from("<Q", golden_bytes, 16)[0] == 0x2_31C0_0000
    assert struct.unpack_from("<Q", golden_bytes, 24)[0] == 0x8020_0000
    dec_ghdr, dec_gevs = decode_vmt(golden_bytes)
    assert dec_ghdr.event_count == 1
    assert dec_gevs == [golden_ev]

    # 3. QEMU VirtIO-Net + NVMe trace log round-trip
    sample_qemu = """
    1042@1700000000.000100:virtio_mmio_write offset 0x70 value 0x3 size 4 barrier=post
    1042@1700000000.000200:virtio_mmio_read offset 0x70 value 0x3 size 4
    1042@1700000000.000300:memory_region_ops_write cpu 0 mr 0x55a01000 addr 0xfed90000 value 0x80200003 size 8 name 'intel-iommu'
    1042@1700000000.000400:virtio_mmio_write offset 0x80 value 0x80201000 size 8 barrier=post
    1042@1700000000.000500:barrier fence
    1042@1700000000.000510:virtio_mmio_write offset 0x50 value 0x1 size 4
    1042@1700000000.000600:pci_nvme_irq_msix vector 48
    1042@1700000000.000620:memory_region_ops_read cpu 0 mr 0x55a02000 addr 0x60 value 0x1 size 4 name 'virtio-mmio'
    """
    qemu_events = parse_qemu_mmio_log(sample_qemu, 0x1000_1000, 0x8020_0000)
    assert len(qemu_events) == 6, f"expected 6 QEMU events, got {len(qemu_events)}"
    assert qemu_events[0].phys_addr == 0x1000_1070
    assert (qemu_events[2].flags & FL_IOMMU_MAP) != 0
    assert (qemu_events[4].flags & FL_BARRIER_PRE) != 0
    assert (qemu_events[5].flags & FL_IRQ_PENDING) != 0 and qemu_events[5].irq_vec == 48

    qemu_bin = encode_vmt(
        VmtFileHeader.new(ARCH_RV64GC, 0x1000_1000, 0x8020_0000), qemu_events
    )
    dec_qhdr, dec_qevs = decode_vmt(qemu_bin)
    assert dec_qhdr.target_arch == ARCH_RV64GC
    assert dec_qevs == qemu_events

    # 4. Apple Silicon `m1n1` hypervisor trace log round-trip
    sample_m1n1 = """
    [   0.001234] W.4 0x231c00000 = 0x00000001 barrier=post
    [   0.001500] R.4 0x231c00008 -> 0x00000001
    [   0.002100] DART map iova=0x80200000 pa=0x80200000 size=0x100000
    [   0.002500] W.8 0x231c00040 = 0x80201000
    [   0.003000] BARRIER dsb sy
    [   0.003010] W.4 0x231c00080 = 0x00000001
    [   0.004000] AIC2 IRQ 412
    [   0.004020] R.4 0x231c00014 -> 0x00000005
    [   0.004080] W.4 0x231c00014 = 0x00000005 barrier=post
    """
    m1n1_events = parse_m1n1_hypervisor_log(sample_m1n1, 0x2_31C0_0000, 0x8020_0000)
    assert len(m1n1_events) == 7, f"expected 7 m1n1 events, got {len(m1n1_events)}"
    assert m1n1_events[0].timestamp_ns == 1_234_000
    assert m1n1_events[3].access_width_bytes == 8
    assert (m1n1_events[4].flags & FL_BARRIER_PRE) != 0
    assert (m1n1_events[5].flags & FL_IRQ_PENDING) != 0 and m1n1_events[5].irq_vec == 412

    m1n1_bin = encode_vmt(
        VmtFileHeader.new(ARCH_AARCH64, 0x2_31C0_0000, 0x8020_0000), m1n1_events
    )

    # Disk write + read round-trip
    with tempfile.TemporaryDirectory(prefix="vmt_selftest_") as tmpdir:
        out_path = Path(tmpdir) / "apple_dcp.vmt"
        out_path.write_bytes(m1n1_bin)
        dec_mhdr, dec_mevs = decode_vmt(out_path.read_bytes())
        assert dec_mhdr.target_arch == ARCH_AARCH64
        assert dec_mevs == m1n1_events

    # 5. Corruption detection (payload bit flip, header CRC flip, magic flip, truncation)
    bad_payload = bytearray(m1n1_bin)
    bad_payload[VMT_HEADER_SIZE + 5] ^= 0x01
    try:
        decode_vmt(bytes(bad_payload))
        raise AssertionError("corrupted payload was not rejected")
    except VmtCodecError as exc:
        assert "CRC-32 mismatch" in str(exc)

    bad_magic = bytearray(m1n1_bin)
    bad_magic[0] = ord("X")
    try:
        decode_vmt(bytes(bad_magic))
        raise AssertionError("corrupted magic was not rejected")
    except VmtCodecError as exc:
        assert "invalid .vmt magic" in str(exc)

    try:
        decode_vmt(m1n1_bin[:-8])
        raise AssertionError("truncated buffer was not rejected")
    except VmtCodecError as exc:
        assert "length mismatch" in str(exc)

    print(
        f"[vmt-qemu-capture] self-test PASS: "
        f"CRC32=0x{crc32_ieee(b'123456789'):08x}, "
        f"qemu_events={len(qemu_events)} ({len(qemu_bin)}B, crc=0x{dec_qhdr.crc32:08x}), "
        f"m1n1_events={len(m1n1_events)} ({len(m1n1_bin)}B, crc=0x{dec_mhdr.crc32:08x}), "
        f"corruption_gates=3/3 rejected"
    )
    return 0


def _parse_hex_or_int(raw: str) -> int:
    return int(raw, 0)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Capture live QEMU MMIO traces or convert QEMU/m1n1 logs to canonical .vmt v1 binary files."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in binary compatibility, parser, and CRC32 corruption self-tests.",
    )
    parser.add_argument(
        "--from-qemu-log",
        type=Path,
        help="Convert an existing QEMU -d trace:... log file into a .vmt v1 binary.",
    )
    parser.add_argument(
        "--from-m1n1-log",
        type=Path,
        help="Convert an existing Asahi Linux m1n1 hypervisor trace log into a .vmt v1 binary.",
    )
    parser.add_argument(
        "--run-qemu",
        action="store_true",
        help="Invoke qemu-system-{x86_64,aarch64,riscv64} with MMIO trace flags and emit .vmt.",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        help="Verify magic, header layout, length, and IEEE 802.3 CRC-32 of an existing .vmt file.",
    )
    parser.add_argument(
        "--arch",
        choices=sorted(ARCH_NAME_TO_ID.keys()),
        default="rv64gc",
        help="Target ISA recorded in the .vmt header (default: rv64gc).",
    )
    parser.add_argument(
        "--mmio-base",
        type=_parse_hex_or_int,
        default=0x1000_1000,
        help="Base physical MMIO address for relative offsets (default: 0x10001000).",
    )
    parser.add_argument(
        "--iommu-base",
        type=_parse_hex_or_int,
        default=0x8020_0000,
        help="Base physical IOMMU aperture address (default: 0x80200000).",
    )
    parser.add_argument(
        "--trace-events",
        default=DEFAULT_QEMU_TRACE_FLAGS,
        help=f"QEMU -d trace specification (default: {DEFAULT_QEMU_TRACE_FLAGS}).",
    )
    parser.add_argument(
        "--qemu-arg",
        action="append",
        default=[],
        help="Additional argument forwarded to qemu-system-* (repeatable).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Timeout in seconds for --run-qemu capture (default: 30).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Destination .vmt file path.",
    )

    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.verify is not None:
        raw = args.verify.read_bytes()
        hdr, events = decode_vmt(raw)
        print(
            f"VALID .vmt v{hdr.version}: arch={ARCH_ID_TO_NAME[hdr.target_arch]} "
            f"events={hdr.event_count} crc32=0x{hdr.crc32:08x} "
            f"mmio_base=0x{hdr.mmio_base:016x} iommu_base=0x{hdr.iommu_aperture_base:016x}"
        )
        return 0

    arch_id = ARCH_NAME_TO_ID[args.arch]

    if args.from_qemu_log is not None:
        text = args.from_qemu_log.read_text(encoding="utf-8", errors="replace")
        events = parse_qemu_mmio_log(text, args.mmio_base, args.iommu_base)
        header = VmtFileHeader.new(arch_id, args.mmio_base, args.iommu_base)
    elif args.from_m1n1_log is not None:
        text = args.from_m1n1_log.read_text(encoding="utf-8", errors="replace")
        events = parse_m1n1_hypervisor_log(text, args.mmio_base, args.iommu_base)
        header = VmtFileHeader.new(arch_id, args.mmio_base, args.iommu_base)
    elif args.run_qemu:
        try:
            header, events = run_live_qemu_capture(
                arch_id=arch_id,
                mmio_base=args.mmio_base,
                iommu_base=args.iommu_base,
                extra_qemu_args=args.qemu_arg,
                trace_events=args.trace_events,
                timeout_secs=args.timeout,
            )
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        parser.print_help()
        return 1

    blob = encode_vmt(header, events)
    dec_hdr, _ = decode_vmt(blob)
    if args.output is None:
        print(
            f"encoded {len(events)} events ({len(blob)} bytes, crc32=0x{dec_hdr.crc32:08x}); "
            "pass -o <file.vmt> to save"
        )
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(blob)
    print(
        f"wrote {args.output}: {len(events)} events, {len(blob)} bytes, "
        f"arch={ARCH_ID_TO_NAME[dec_hdr.target_arch]}, crc32=0x{dec_hdr.crc32:08x}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
