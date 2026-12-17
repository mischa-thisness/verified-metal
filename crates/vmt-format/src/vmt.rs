//! Canonical binary `.vmt` v1 hypervisor trace format codec.
//!
//! Binary layout (all fields little-endian, natural alignment, zero padding):
//! - `VmtFileHeader` (32 bytes, offset 0..32):
//!   - `0..4`   `magic: [u8; 4]` = `*b"VMT1"`
//!   - `4..6`   `version: u16` = `1`
//!   - `6..8`   `target_arch: u16` (`1 = x86_64`, `2 = AArch64`, `3 = RV64GC`)
//!   - `8..12`  `event_count: u32`
//!   - `12..16` `crc32: u32` (IEEE 802.3 CRC-32 over all `event_count * 32` payload bytes)
//!   - `16..24` `mmio_base: u64`
//!   - `24..32` `iommu_aperture_base: u64`
//! - `VmtEvent` (32 bytes per record, matching `vm-trace-wasm` ABI):
//!   - `0..8`   `timestamp_ns: u64`
//!   - `8..16`  `phys_addr: u64`
//!   - `16..24` `value: u64`
//!   - `24..28` `pc_hash: u32`
//!   - `28..30` `flags: u16`
//!   - `30..32` `irq_vec: u16`

use core::fmt;

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::crc32::{Crc32Hasher, crc32_ieee};

/// Canonical magic bytes for `.vmt` v1 binary traces.
pub const VMT_MAGIC: [u8; 4] = *b"VMT1";

/// Canonical `.vmt` format version.
pub const VMT_VERSION: u16 = 1;

/// Fixed serialized size of `VmtFileHeader` in bytes.
pub const VMT_HEADER_SIZE: usize = 32;

/// Fixed serialized size of `VmtEvent` in bytes.
pub const VMT_EVENT_SIZE: usize = 32;

/// Target architecture numeric identifiers.
pub const ARCH_X86_64: u16 = 1;
pub const ARCH_AARCH64: u16 = 2;
pub const ARCH_RV64GC: u16 = 3;

/// `VmtEvent::flags` bit definitions (matching `vm-trace-wasm` ABI).
pub const FL_WRITE: u16 = 1 << 0;
pub const FL_WIDTH_SHIFT: u16 = 1;
pub const FL_WIDTH_MASK: u16 = 0b11 << FL_WIDTH_SHIFT;
pub const FL_WIDTH_1: u16 = 0 << FL_WIDTH_SHIFT;
pub const FL_WIDTH_2: u16 = 1 << FL_WIDTH_SHIFT;
pub const FL_WIDTH_4: u16 = 2 << FL_WIDTH_SHIFT;
pub const FL_WIDTH_8: u16 = 3 << FL_WIDTH_SHIFT;
pub const FL_IRQ_PENDING: u16 = 1 << 3;
pub const FL_IOMMU_MAP: u16 = 1 << 4;
pub const FL_BARRIER_PRE: u16 = 1 << 5;
pub const FL_BARRIER_POST: u16 = 1 << 6;

/// Target CPU ISA architecture recorded in a `.vmt` trace header or `.hcd` contract.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetArch {
    X86_64 = ARCH_X86_64,
    AArch64 = ARCH_AARCH64,
    Rv64gc = ARCH_RV64GC,
}

impl TargetArch {
    /// Converts a wire `u16` identifier into a `TargetArch`.
    #[inline]
    pub const fn try_from_u16(raw: u16) -> Result<Self, VmtError> {
        match raw {
            ARCH_X86_64 => Ok(Self::X86_64),
            ARCH_AARCH64 => Ok(Self::AArch64),
            ARCH_RV64GC => Ok(Self::Rv64gc),
            other => Err(VmtError::InvalidArch(other)),
        }
    }

    /// Returns the wire `u16` architecture identifier.
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Returns the canonical human-readable ISA name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::AArch64 => "AArch64",
            Self::Rv64gc => "RV64GC",
        }
    }

    /// Parses a canonical ISA name (`"x86_64"`, `"AArch64"`, `"RV64GC"`).
    #[inline]
    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw {
            "x86_64" => Some(Self::X86_64),
            "AArch64" => Some(Self::AArch64),
            "RV64GC" => Some(Self::Rv64gc),
            _ => None,
        }
    }
}

/// Canonical 32-byte `.vmt` v1 file header.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmtFileHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub target_arch: u16,
    pub event_count: u32,
    pub crc32: u32,
    pub mmio_base: u64,
    pub iommu_aperture_base: u64,
}

const _: () = {
    assert!(core::mem::size_of::<VmtFileHeader>() == VMT_HEADER_SIZE);
    assert!(core::mem::offset_of!(VmtFileHeader, magic) == 0);
    assert!(core::mem::offset_of!(VmtFileHeader, version) == 4);
    assert!(core::mem::offset_of!(VmtFileHeader, target_arch) == 6);
    assert!(core::mem::offset_of!(VmtFileHeader, event_count) == 8);
    assert!(core::mem::offset_of!(VmtFileHeader, crc32) == 12);
    assert!(core::mem::offset_of!(VmtFileHeader, mmio_base) == 16);
    assert!(core::mem::offset_of!(VmtFileHeader, iommu_aperture_base) == 24);
};

impl VmtFileHeader {
    /// Constructs a new `.vmt` v1 header with `magic = *b"VMT1"` and `version = 1`.
    /// `event_count` and `crc32` are automatically populated by `encode_vmt` / `encode_vmt_into`.
    #[inline]
    pub const fn new(arch: TargetArch, mmio_base: u64, iommu_aperture_base: u64) -> Self {
        Self {
            magic: VMT_MAGIC,
            version: VMT_VERSION,
            target_arch: arch.as_u16(),
            event_count: 0,
            crc32: 0,
            mmio_base,
            iommu_aperture_base,
        }
    }

    /// Returns the validated `TargetArch`.
    #[inline]
    pub const fn arch(&self) -> Result<TargetArch, VmtError> {
        TargetArch::try_from_u16(self.target_arch)
    }

    /// Serializes the header into canonical 32-byte little-endian representation.
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; VMT_HEADER_SIZE] {
        let mut out = [0u8; VMT_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.target_arch.to_le_bytes());
        out[8..12].copy_from_slice(&self.event_count.to_le_bytes());
        out[12..16].copy_from_slice(&self.crc32.to_le_bytes());
        out[16..24].copy_from_slice(&self.mmio_base.to_le_bytes());
        out[24..32].copy_from_slice(&self.iommu_aperture_base.to_le_bytes());
        out
    }

    /// Parses a 32-byte little-endian header without validating event payload length or CRC.
    #[inline]
    pub fn from_le_bytes(bytes: &[u8; VMT_HEADER_SIZE]) -> Result<Self, VmtError> {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != VMT_MAGIC {
            return Err(VmtError::InvalidMagic(magic));
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != VMT_VERSION {
            return Err(VmtError::UnsupportedVersion(version));
        }
        let target_arch = u16::from_le_bytes([bytes[6], bytes[7]]);
        let _ = TargetArch::try_from_u16(target_arch)?;
        let event_count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let crc32 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mmio_base = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let iommu_aperture_base = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        Ok(Self {
            magic,
            version,
            target_arch,
            event_count,
            crc32,
            mmio_base,
            iommu_aperture_base,
        })
    }
}

/// Canonical 32-byte hypervisor MMIO/DMA/IRQ event record (matching `vm-trace-wasm` ABI).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmtEvent {
    pub timestamp_ns: u64,
    pub phys_addr: u64,
    pub value: u64,
    pub pc_hash: u32,
    pub flags: u16,
    pub irq_vec: u16,
}

const _: () = {
    assert!(core::mem::size_of::<VmtEvent>() == VMT_EVENT_SIZE);
    assert!(core::mem::offset_of!(VmtEvent, timestamp_ns) == 0);
    assert!(core::mem::offset_of!(VmtEvent, phys_addr) == 8);
    assert!(core::mem::offset_of!(VmtEvent, value) == 16);
    assert!(core::mem::offset_of!(VmtEvent, pc_hash) == 24);
    assert!(core::mem::offset_of!(VmtEvent, flags) == 28);
    assert!(core::mem::offset_of!(VmtEvent, irq_vec) == 30);
};

impl VmtEvent {
    /// Returns a zero-initialized `VmtEvent`.
    #[inline]
    pub const fn zero() -> Self {
        Self {
            timestamp_ns: 0,
            phys_addr: 0,
            value: 0,
            pc_hash: 0,
            flags: 0,
            irq_vec: 0,
        }
    }

    /// Converts an access width in bytes (`1`, `2`, `4`, or `8`) into its `FL_WIDTH_*` bitmask.
    #[inline]
    pub const fn width_flag_from_bytes(width_bytes: u8) -> u16 {
        match width_bytes {
            1 => FL_WIDTH_1,
            2 => FL_WIDTH_2,
            4 => FL_WIDTH_4,
            8 => FL_WIDTH_8,
            _ => FL_WIDTH_4,
        }
    }

    /// Returns the access width in bytes (`1`, `2`, `4`, or `8`).
    #[inline]
    pub const fn access_width_bytes(&self) -> u8 {
        1u8 << ((self.flags & FL_WIDTH_MASK) >> FL_WIDTH_SHIFT)
    }

    /// Returns `true` if this event is an MMIO/IOMMU store (`FL_WRITE` set).
    #[inline]
    pub const fn is_write(&self) -> bool {
        (self.flags & FL_WRITE) != 0
    }

    /// Returns `true` if `FL_IRQ_PENDING` is set.
    #[inline]
    pub const fn has_irq_pending(&self) -> bool {
        (self.flags & FL_IRQ_PENDING) != 0
    }

    /// Returns `true` if `FL_IOMMU_MAP` is set.
    #[inline]
    pub const fn is_iommu_map(&self) -> bool {
        (self.flags & FL_IOMMU_MAP) != 0
    }

    /// Returns `true` if `FL_BARRIER_PRE` is set.
    #[inline]
    pub const fn has_barrier_pre(&self) -> bool {
        (self.flags & FL_BARRIER_PRE) != 0
    }

    /// Returns `true` if `FL_BARRIER_POST` is set.
    #[inline]
    pub const fn has_barrier_post(&self) -> bool {
        (self.flags & FL_BARRIER_POST) != 0
    }

    /// Serializes the event into its canonical 32-byte little-endian wire layout.
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; VMT_EVENT_SIZE] {
        let mut out = [0u8; VMT_EVENT_SIZE];
        out[0..8].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[8..16].copy_from_slice(&self.phys_addr.to_le_bytes());
        out[16..24].copy_from_slice(&self.value.to_le_bytes());
        out[24..28].copy_from_slice(&self.pc_hash.to_le_bytes());
        out[28..30].copy_from_slice(&self.flags.to_le_bytes());
        out[30..32].copy_from_slice(&self.irq_vec.to_le_bytes());
        out
    }

    /// Deserializes a `VmtEvent` from its 32-byte little-endian wire layout.
    #[inline]
    pub fn from_le_bytes(bytes: &[u8; VMT_EVENT_SIZE]) -> Self {
        Self {
            timestamp_ns: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            phys_addr: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            value: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            pc_hash: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            flags: u16::from_le_bytes([bytes[28], bytes[29]]),
            irq_vec: u16::from_le_bytes([bytes[30], bytes[31]]),
        }
    }
}

/// Errors raised while encoding or decoding a `.vmt` binary stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmtError {
    TruncatedHeader { actual: usize },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u16),
    InvalidArch(u16),
    LengthMismatch { expected: usize, actual: usize },
    CrcMismatch { expected: u32, actual: u32 },
    BufferTooSmall { required: usize, actual: usize },
    TooManyEvents(usize),
}

impl fmt::Display for VmtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TruncatedHeader { actual } => {
                write!(
                    f,
                    "truncated .vmt header: got {} bytes, need {}",
                    actual, VMT_HEADER_SIZE
                )
            }
            Self::InvalidMagic(m) => {
                write!(
                    f,
                    "invalid .vmt magic: [{:#04x}, {:#04x}, {:#04x}, {:#04x}]",
                    m[0], m[1], m[2], m[3]
                )
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported .vmt version: {}", v),
            Self::InvalidArch(a) => write!(f, "invalid .vmt target_arch: {}", a),
            Self::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    ".vmt length mismatch: expected {} bytes, got {}",
                    expected, actual
                )
            }
            Self::CrcMismatch { expected, actual } => {
                write!(
                    f,
                    ".vmt CRC-32 mismatch: header={:#010x}, computed={:#010x}",
                    expected, actual
                )
            }
            Self::BufferTooSmall { required, actual } => {
                write!(
                    f,
                    "output buffer too small: need {} bytes, got {}",
                    required, actual
                )
            }
            Self::TooManyEvents(n) => write!(f, "event count {} exceeds u32::MAX", n),
        }
    }
}

impl core::error::Error for VmtError {}

/// Computes the total serialized byte size of a `.vmt` stream containing `event_count` records.
#[inline]
pub const fn encoded_vmt_len(event_count: usize) -> Option<usize> {
    match event_count.checked_mul(VMT_EVENT_SIZE) {
        Some(payload_len) => VMT_HEADER_SIZE.checked_add(payload_len),
        None => None,
    }
}

/// Computes the canonical IEEE 802.3 CRC-32 checksum over a slice of `VmtEvent` records.
pub fn crc32_events(events: &[VmtEvent]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    for ev in events {
        hasher.update(&ev.to_le_bytes());
    }
    hasher.finalize()
}

/// Zero-allocation encoder that writes a canonical `.vmt` v1 header + payload + CRC-32 into `out`.
///
/// Validates `header.target_arch`, stamps `magic`, `version`, `event_count`, and `crc32`,
/// and returns total bytes written (`32 + events.len() * 32`).
pub fn encode_vmt_into(
    mut header: VmtFileHeader,
    events: &[VmtEvent],
    out: &mut [u8],
) -> Result<usize, VmtError> {
    let _ = TargetArch::try_from_u16(header.target_arch)?;
    let event_count_u32 =
        u32::try_from(events.len()).map_err(|_| VmtError::TooManyEvents(events.len()))?;
    let total_len =
        encoded_vmt_len(events.len()).ok_or(VmtError::TooManyEvents(events.len()))?;
    if out.len() < total_len {
        return Err(VmtError::BufferTooSmall {
            required: total_len,
            actual: out.len(),
        });
    }

    let mut hasher = Crc32Hasher::new();
    let mut offset = VMT_HEADER_SIZE;
    for ev in events {
        let raw = ev.to_le_bytes();
        hasher.update(&raw);
        out[offset..offset + VMT_EVENT_SIZE].copy_from_slice(&raw);
        offset += VMT_EVENT_SIZE;
    }

    header.magic = VMT_MAGIC;
    header.version = VMT_VERSION;
    header.event_count = event_count_u32;
    header.crc32 = hasher.finalize();

    out[0..VMT_HEADER_SIZE].copy_from_slice(&header.to_le_bytes());
    Ok(total_len)
}

/// Zero-copy verified view over an in-memory `.vmt` v1 byte slice.
///
/// Validates magic, version, architecture, exact payload byte length, and IEEE 802.3 CRC-32
/// during [`VmtView::parse`] without any heap allocation.
#[derive(Clone, Copy, Debug)]
pub struct VmtView<'a> {
    header: VmtFileHeader,
    payload: &'a [u8],
}

impl<'a> VmtView<'a> {
    /// Parses and CRC32-verifies a `.vmt` v1 binary buffer with zero heap allocations.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, VmtError> {
        if bytes.len() < VMT_HEADER_SIZE {
            return Err(VmtError::TruncatedHeader {
                actual: bytes.len(),
            });
        }
        let header_arr: &[u8; VMT_HEADER_SIZE] = bytes[0..VMT_HEADER_SIZE]
            .try_into()
            .map_err(|_| VmtError::TruncatedHeader {
                actual: bytes.len(),
            })?;
        let header = VmtFileHeader::from_le_bytes(header_arr)?;
        let expected_len = encoded_vmt_len(header.event_count as usize)
            .ok_or(VmtError::TooManyEvents(header.event_count as usize))?;
        if bytes.len() != expected_len {
            return Err(VmtError::LengthMismatch {
                expected: expected_len,
                actual: bytes.len(),
            });
        }
        let payload = &bytes[VMT_HEADER_SIZE..];
        let computed_crc = crc32_ieee(payload);
        if computed_crc != header.crc32 {
            return Err(VmtError::CrcMismatch {
                expected: header.crc32,
                actual: computed_crc,
            });
        }
        Ok(Self { header, payload })
    }

    /// Returns the verified `.vmt` file header.
    #[inline]
    pub const fn header(&self) -> VmtFileHeader {
        self.header
    }

    /// Returns the number of events in this trace.
    #[inline]
    pub const fn len(&self) -> usize {
        self.header.event_count as usize
    }

    /// Returns `true` if this trace contains zero events.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.header.event_count == 0
    }

    /// Reads the `index`-th `VmtEvent` directly from the underlying verified byte slice.
    #[inline]
    pub fn get(&self, index: usize) -> Option<VmtEvent> {
        if index >= self.len() {
            return None;
        }
        let start = index * VMT_EVENT_SIZE;
        let chunk: &[u8; VMT_EVENT_SIZE] = self.payload[start..start + VMT_EVENT_SIZE]
            .try_into()
            .ok()?;
        Some(VmtEvent::from_le_bytes(chunk))
    }

    /// Returns a zero-copy iterator over all `VmtEvent` records in the verified buffer.
    #[inline]
    pub const fn iter(&self) -> VmtEventIter<'a> {
        VmtEventIter {
            payload: self.payload,
            index: 0,
            total: self.header.event_count as usize,
        }
    }
}

/// Zero-copy iterator over `VmtEvent` records in a verified [`VmtView`].
#[derive(Clone, Debug)]
pub struct VmtEventIter<'a> {
    payload: &'a [u8],
    index: usize,
    total: usize,
}

impl Iterator for VmtEventIter<'_> {
    type Item = VmtEvent;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.total {
            return None;
        }
        let start = self.index * VMT_EVENT_SIZE;
        self.index += 1;
        let chunk: &[u8; VMT_EVENT_SIZE] = self.payload[start..start + VMT_EVENT_SIZE]
            .try_into()
            .ok()?;
        Some(VmtEvent::from_le_bytes(chunk))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = self.total - self.index;
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for VmtEventIter<'_> {}

/// Encodes a header and slice of `VmtEvent` records into an owned `.vmt` v1 byte vector.
#[cfg(feature = "alloc")]
pub fn encode_vmt(header: VmtFileHeader, events: &[VmtEvent]) -> Result<Vec<u8>, VmtError> {
    let total_len =
        encoded_vmt_len(events.len()).ok_or(VmtError::TooManyEvents(events.len()))?;
    let mut buf = alloc::vec![0u8; total_len];
    let written = encode_vmt_into(header, events, &mut buf)?;
    buf.truncate(written);
    Ok(buf)
}

/// Decodes and CRC32-verifies a `.vmt` v1 byte slice into `(VmtFileHeader, Vec<VmtEvent>)`.
#[cfg(feature = "alloc")]
pub fn decode_vmt(bytes: &[u8]) -> Result<(VmtFileHeader, Vec<VmtEvent>), VmtError> {
    let view = VmtView::parse(bytes)?;
    let mut events = Vec::with_capacity(view.len());
    for ev in view.iter() {
        events.push(ev);
    }
    Ok((view.header(), events))
}

/// Combined I/O + codec error for file-based `.vmt` helpers.
#[cfg(feature = "std")]
#[derive(Debug)]
pub enum VmtFileError {
    Codec(VmtError),
    Io(std::io::Error),
}

#[cfg(feature = "std")]
impl fmt::Display for VmtFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "{}", e),
            Self::Io(e) => write!(f, "I/O error: {}", e),
        }
    }
}

#[cfg(feature = "std")]
impl core::error::Error for VmtFileError {}

#[cfg(feature = "std")]
impl From<VmtError> for VmtFileError {
    fn from(e: VmtError) -> Self {
        Self::Codec(e)
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for VmtFileError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Encodes and writes a `.vmt` v1 file to disk.
#[cfg(feature = "std")]
pub fn write_vmt_file(
    path: impl AsRef<std::path::Path>,
    header: VmtFileHeader,
    events: &[VmtEvent],
) -> Result<(), VmtFileError> {
    let bytes = encode_vmt(header, events)?;
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Reads and CRC32-verifies a `.vmt` v1 file from disk.
#[cfg(feature = "std")]
pub fn read_vmt_file(
    path: impl AsRef<std::path::Path>,
) -> Result<(VmtFileHeader, Vec<VmtEvent>), VmtFileError> {
    let bytes = std::fs::read(path)?;
    Ok(decode_vmt(&bytes)?)
}
