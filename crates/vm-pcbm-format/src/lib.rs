#![no_std]

//! Canonical binary `.pcbm` v1 (Proof-Carrying Bare-Metal) wire format.
//!
//! Zero external dependencies, `#![no_std]` by default (compiles natively and on
//! bare-metal targets such as `riscv64gc-unknown-none-elf`), with an optional
//! `std` feature for heap-backed bundle construction.

#[cfg(any(feature = "std", test))]
extern crate std;

use core::fmt;

/// Magic signature identifying a `.pcbm` binary bundle.
pub const PCBM_MAGIC: [u8; 4] = *b"PCBM";

/// Canonical `.pcbm` wire format version 1.
pub const PCBM_VERSION_1: u32 = 1;

/// Encoded byte length of [`PcbmHeader`] (72 bytes, zero padding, 8-byte aligned).
pub const PCBM_HEADER_SIZE: usize = 72;

/// Number of leading header bytes covered by `header_crc32` (`bytes[0..64]`,
/// protecting every header field preceding `header_crc32` and `payload_crc32`).
pub const PCBM_HEADER_CRC_LEN: usize = 64;

/// Target ISA identifier: x86-64.
pub const ISA_X86_64: u32 = 1;
/// Target ISA identifier: AArch64.
pub const ISA_AARCH64: u32 = 2;
/// Target ISA identifier: RV64GC (RISC-V 64-bit).
pub const ISA_RV64GC: u32 = 3;

/// Maximum permitted `.text` payload size in bytes (256 KiB).
pub const MAX_TEXT_SIZE: u32 = 262_144;
/// Maximum permitted `.proof` certificate size in bytes (128 KiB).
pub const MAX_PROOF_SIZE: u32 = 131_072;
/// Maximum permitted static WCET budget in cycles.
pub const MAX_WCET_CYCLES: u32 = 1_000_000;

/// Hardware IOMMU / DMA stream lock is enforced. Mandatory whenever [`CAP_DMA_ENABLED`] is set.
pub const CAP_IOMMU_LOCKED: u32 = 1 << 0;
/// Workload is permitted to touch DMA descriptor rings (requires [`CAP_IOMMU_LOCKED`]).
pub const CAP_DMA_ENABLED: u32 = 1 << 1;
/// Workload is permitted to access an authorized UART MMIO window.
pub const CAP_UART_MMIO: u32 = 1 << 2;
/// Workload is permitted to access an authorized framebuffer MMIO window.
pub const CAP_FB_MMIO: u32 = 1 << 3;
/// Strict W^X (Write XOR Execute) enforcement on code and arena windows.
pub const CAP_WX_STRICT: u32 = 1 << 4;

/// Bitmask of all defined v1 capability flags.
pub const CAP_ALL_KNOWN: u32 =
    CAP_IOMMU_LOCKED | CAP_DMA_ENABLED | CAP_UART_MMIO | CAP_FB_MMIO | CAP_WX_STRICT;

/// Supported bare-metal target architectures in `.pcbm` v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IsaId {
    X86_64 = ISA_X86_64,
    AArch64 = ISA_AARCH64,
    Rv64gc = ISA_RV64GC,
}

impl IsaId {
    /// Convert a raw wire `isa_id` into [`IsaId`].
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            ISA_X86_64 => Some(Self::X86_64),
            ISA_AARCH64 => Some(Self::AArch64),
            ISA_RV64GC => Some(Self::Rv64gc),
            _ => None,
        }
    }
}

/// Canonical `.pcbm` v1 little-endian binary header (72 bytes, `#[repr(C)]`, zero padding).
///
/// Field layout (offsets in bytes):
/// - `0..4`:   `magic` (`b"PCBM"`)
/// - `4..8`:   `version` (`1`)
/// - `8..12`:  `isa_id` (`1=x86_64`, `2=AArch64`, `3=RV64GC`)
/// - `12..16`: `entry_offset` (4-byte aligned offset into `.text`)
/// - `16..20`: `text_size` (`1..=262_144`, 4-byte aligned)
/// - `20..24`: `proof_size` (`0..=131_072`)
/// - `24..28`: `wcet_cycles` (`1..=1_000_000`)
/// - `28..32`: `cap_flags`
/// - `32..40`: `arena_base`
/// - `40..48`: `arena_size`
/// - `48..56`: `mmio_base`
/// - `56..64`: `mmio_size`
/// - `64..68`: `header_crc32` (IEEE 802.3 CRC32 over header bytes `0..64`)
/// - `68..72`: `payload_crc32` (IEEE 802.3 CRC32 over `.text || .proof`)
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcbmHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub isa_id: u32,
    pub entry_offset: u32,
    pub text_size: u32,
    pub proof_size: u32,
    pub wcet_cycles: u32,
    pub cap_flags: u32,
    pub arena_base: u64,
    pub arena_size: u64,
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub header_crc32: u32,
    pub payload_crc32: u32,
}

const _: () = assert!(core::mem::size_of::<PcbmHeader>() == PCBM_HEADER_SIZE);

/// Input specification used to construct a canonical `.pcbm` v1 bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcbmSpec {
    pub isa_id: u32,
    pub entry_offset: u32,
    pub wcet_cycles: u32,
    pub cap_flags: u32,
    pub arena_base: u64,
    pub arena_size: u64,
    pub mmio_base: u64,
    pub mmio_size: u64,
}

/// Zero-copy parsed and validated `.pcbm` v1 bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcbmBundle<'a> {
    pub header: PcbmHeader,
    pub text: &'a [u8],
    pub proof: &'a [u8],
}

/// Errors produced when parsing, validating, or encoding a `.pcbm` bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcbmError {
    TruncatedHeader,
    InvalidMagic,
    UnsupportedVersion(u32),
    HeaderCrcMismatch { expected: u32, actual: u32 },
    UnsupportedIsa(u32),
    InvalidTextSize(u32),
    InvalidEntryOffset(u32),
    InvalidProofSize(u32),
    InvalidWcet(u32),
    UnknownCapabilityFlags(u32),
    DmaWithoutIommuLock,
    MissingMmioWindow,
    InvalidArenaSize,
    AddressOverflow,
    OverlappingRegions,
    TruncatedPayload { expected: usize, actual: usize },
    TrailingBytes { expected: usize, actual: usize },
    PayloadCrcMismatch { expected: u32, actual: u32 },
    OutputBufferTooSmall { required: usize, provided: usize },
}

impl fmt::Display for PcbmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "input shorter than {PCBM_HEADER_SIZE}-byte PCBM header"),
            Self::InvalidMagic => write!(f, "invalid PCBM magic bytes"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported PCBM version: {v}"),
            Self::HeaderCrcMismatch { expected, actual } => {
                write!(f, "header CRC32 mismatch: expected 0x{expected:08x}, got 0x{actual:08x}")
            }
            Self::UnsupportedIsa(id) => write!(f, "unsupported ISA id: {id}"),
            Self::InvalidTextSize(sz) => write!(f, "invalid .text size: {sz}"),
            Self::InvalidEntryOffset(off) => write!(f, "invalid entry_offset: {off}"),
            Self::InvalidProofSize(sz) => write!(f, "invalid .proof size: {sz}"),
            Self::InvalidWcet(c) => write!(f, "invalid wcet_cycles: {c}"),
            Self::UnknownCapabilityFlags(fl) => write!(f, "unknown capability flags: 0x{fl:08x}"),
            Self::DmaWithoutIommuLock => {
                write!(f, "CAP_DMA_ENABLED set without mandatory CAP_IOMMU_LOCKED")
            }
            Self::MissingMmioWindow => {
                write!(f, "MMIO capability flag set but mmio_size is 0")
            }
            Self::InvalidArenaSize => write!(f, "arena_size must be greater than 0"),
            Self::AddressOverflow => write!(f, "region base + size overflows 64-bit address space"),
            Self::OverlappingRegions => write!(f, "arena and MMIO windows overlap"),
            Self::TruncatedPayload { expected, actual } => {
                write!(f, "truncated PCBM payload: expected {expected} bytes, got {actual}")
            }
            Self::TrailingBytes { expected, actual } => {
                write!(f, "unexpected trailing bytes: expected {expected} bytes, got {actual}")
            }
            Self::PayloadCrcMismatch { expected, actual } => {
                write!(f, "payload CRC32 mismatch: expected 0x{expected:08x}, got 0x{actual:08x}")
            }
            Self::OutputBufferTooSmall { required, provided } => {
                write!(f, "output buffer too small: required {required} bytes, provided {provided}")
            }
        }
    }
}

impl core::error::Error for PcbmError {}

/// IEEE 802.3 CRC32 nibble lookup table (reflected polynomial `0xEDB8_8320`, 64 bytes of `.rodata`).
const CRC32_NIBBLE_TBL: [u32; 16] = [
    0x0000_0000, 0x1DB7_1064, 0x3B6E_20C8, 0x26D9_30AC,
    0x76DC_4190, 0x6B6B_51F4, 0x4DB2_6158, 0x5005_713C,
    0xEDB8_8320, 0xF00F_9344, 0xD6D6_A3E8, 0xCB61_B38C,
    0x9B64_C2B0, 0x86D3_D2D4, 0xA00A_E278, 0xBDBD_F21C,
];

/// Update a running IEEE 802.3 CRC32 state (initialized to `0xFFFF_FFFF` before the first call
/// and bitwise-inverted `!crc` after the last call).
pub const fn crc32_ieee_update(mut crc: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i < data.len() {
        let b = data[i] as u32;
        crc = CRC32_NIBBLE_TBL[((crc ^ b) & 0x0F) as usize] ^ (crc >> 4);
        crc = CRC32_NIBBLE_TBL[((crc ^ (b >> 4)) & 0x0F) as usize] ^ (crc >> 4);
        i += 1;
    }
    crc
}

/// Compute the IEEE 802.3 CRC32 digest over `data`.
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_ieee_update(0xFFFF_FFFF, data)
}

/// Compute the IEEE 802.3 CRC32 digest over the concatenation `first || second`
/// without allocating an intermediate buffer.
pub const fn crc32_ieee_two(first: &[u8], second: &[u8]) -> u32 {
    let crc = crc32_ieee_update(0xFFFF_FFFF, first);
    !crc32_ieee_update(crc, second)
}

#[inline]
const fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
const fn rd_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
const fn wr_u32(buf: &mut [u8], off: usize, val: u32) {
    let b = val.to_le_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
    buf[off + 2] = b[2];
    buf[off + 3] = b[3];
}

#[inline]
const fn wr_u64(buf: &mut [u8], off: usize, val: u64) {
    let b = val.to_le_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
    buf[off + 2] = b[2];
    buf[off + 3] = b[3];
    buf[off + 4] = b[4];
    buf[off + 5] = b[5];
    buf[off + 6] = b[6];
    buf[off + 7] = b[7];
}

impl PcbmHeader {
    /// Decode a [`PcbmHeader`] from a 72-byte little-endian array without alignment assumptions.
    pub const fn from_le_bytes(buf: &[u8; PCBM_HEADER_SIZE]) -> Self {
        Self {
            magic: [buf[0], buf[1], buf[2], buf[3]],
            version: rd_u32(buf, 4),
            isa_id: rd_u32(buf, 8),
            entry_offset: rd_u32(buf, 12),
            text_size: rd_u32(buf, 16),
            proof_size: rd_u32(buf, 20),
            wcet_cycles: rd_u32(buf, 24),
            cap_flags: rd_u32(buf, 28),
            arena_base: rd_u64(buf, 32),
            arena_size: rd_u64(buf, 40),
            mmio_base: rd_u64(buf, 48),
            mmio_size: rd_u64(buf, 56),
            header_crc32: rd_u32(buf, 64),
            payload_crc32: rd_u32(buf, 68),
        }
    }

    /// Encode this header into a canonical 72-byte little-endian wire array.
    pub const fn to_le_bytes(&self) -> [u8; PCBM_HEADER_SIZE] {
        let mut out = [0u8; PCBM_HEADER_SIZE];
        out[0] = self.magic[0];
        out[1] = self.magic[1];
        out[2] = self.magic[2];
        out[3] = self.magic[3];
        wr_u32(&mut out, 4, self.version);
        wr_u32(&mut out, 8, self.isa_id);
        wr_u32(&mut out, 12, self.entry_offset);
        wr_u32(&mut out, 16, self.text_size);
        wr_u32(&mut out, 20, self.proof_size);
        wr_u32(&mut out, 24, self.wcet_cycles);
        wr_u32(&mut out, 28, self.cap_flags);
        wr_u64(&mut out, 32, self.arena_base);
        wr_u64(&mut out, 40, self.arena_size);
        wr_u64(&mut out, 48, self.mmio_base);
        wr_u64(&mut out, 56, self.mmio_size);
        wr_u32(&mut out, 64, self.header_crc32);
        wr_u32(&mut out, 68, self.payload_crc32);
        out
    }

    /// Construct a header with valid `header_crc32` and `payload_crc32` in `const` contexts
    /// (ideal for compile-time `.pcbm` embedding in `#![no_std]` firmware).
    pub const fn build_const(spec: PcbmSpec, text: &[u8], proof: &[u8]) -> Self {
        let mut hdr = Self {
            magic: PCBM_MAGIC,
            version: PCBM_VERSION_1,
            isa_id: spec.isa_id,
            entry_offset: spec.entry_offset,
            text_size: text.len() as u32,
            proof_size: proof.len() as u32,
            wcet_cycles: spec.wcet_cycles,
            cap_flags: spec.cap_flags,
            arena_base: spec.arena_base,
            arena_size: spec.arena_size,
            mmio_base: spec.mmio_base,
            mmio_size: spec.mmio_size,
            header_crc32: 0,
            payload_crc32: crc32_ieee_two(text, proof),
        };
        let raw = hdr.to_le_bytes();
        let mut prefix = [0u8; PCBM_HEADER_CRC_LEN];
        let mut i = 0;
        while i < PCBM_HEADER_CRC_LEN {
            prefix[i] = raw[i];
            i += 1;
        }
        hdr.header_crc32 = crc32_ieee(&prefix);
        hdr
    }

    /// Return the parsed [`IsaId`].
    pub const fn isa(&self) -> Result<IsaId, PcbmError> {
        match IsaId::from_u32(self.isa_id) {
            Some(isa) => Ok(isa),
            None => Err(PcbmError::UnsupportedIsa(self.isa_id)),
        }
    }

    /// Check whether all bits in `flag` are set in `cap_flags`.
    pub const fn has_cap(&self, flag: u32) -> bool {
        (self.cap_flags & flag) == flag
    }

    /// Exclusive end address of the static RAM arena (`arena_base + arena_size`).
    pub const fn arena_end(&self) -> Option<u64> {
        self.arena_base.checked_add(self.arena_size)
    }

    /// Exclusive end address of the authorized MMIO window (`mmio_base + mmio_size`).
    pub const fn mmio_end(&self) -> Option<u64> {
        self.mmio_base.checked_add(self.mmio_size)
    }

    /// Validate all semantic invariants of this header (excluding CRC and payload slices).
    pub const fn validate_semantics(&self) -> Result<(), PcbmError> {
        if IsaId::from_u32(self.isa_id).is_none() {
            return Err(PcbmError::UnsupportedIsa(self.isa_id));
        }
        if self.text_size == 0 || self.text_size > MAX_TEXT_SIZE || (self.text_size & 3) != 0 {
            return Err(PcbmError::InvalidTextSize(self.text_size));
        }
        if (self.entry_offset & 3) != 0 || self.entry_offset >= self.text_size {
            return Err(PcbmError::InvalidEntryOffset(self.entry_offset));
        }
        if self.proof_size > MAX_PROOF_SIZE {
            return Err(PcbmError::InvalidProofSize(self.proof_size));
        }
        if self.wcet_cycles == 0 || self.wcet_cycles > MAX_WCET_CYCLES {
            return Err(PcbmError::InvalidWcet(self.wcet_cycles));
        }
        if (self.cap_flags & !CAP_ALL_KNOWN) != 0 {
            return Err(PcbmError::UnknownCapabilityFlags(self.cap_flags));
        }
        if (self.cap_flags & CAP_DMA_ENABLED) != 0 && (self.cap_flags & CAP_IOMMU_LOCKED) == 0 {
            return Err(PcbmError::DmaWithoutIommuLock);
        }
        if (self.cap_flags & (CAP_UART_MMIO | CAP_FB_MMIO)) != 0 && self.mmio_size == 0 {
            return Err(PcbmError::MissingMmioWindow);
        }
        if self.arena_size == 0 {
            return Err(PcbmError::InvalidArenaSize);
        }
        let arena_end = match self.arena_base.checked_add(self.arena_size) {
            Some(end) => end,
            None => return Err(PcbmError::AddressOverflow),
        };
        let mmio_end = match self.mmio_base.checked_add(self.mmio_size) {
            Some(end) => end,
            None => return Err(PcbmError::AddressOverflow),
        };
        if self.mmio_size > 0 && self.arena_base < mmio_end && self.mmio_base < arena_end {
            return Err(PcbmError::OverlappingRegions);
        }
        Ok(())
    }
}

impl<'a> PcbmBundle<'a> {
    /// Zero-copy parse and full cryptographic/structural validation of a `.pcbm` v1 binary.
    ///
    /// Verifies:
    /// 1. Header length, `"PCBM"` magic, and version `1`.
    /// 2. IEEE 802.3 `header_crc32` over bytes `0..64`.
    /// 3. ISA identifier, 4-byte alignment of `.text` and `entry_offset`, section size limits,
    ///    WCET cycle bounds, capability flags (mandatory `CAP_IOMMU_LOCKED` whenever
    ///    `CAP_DMA_ENABLED` is set), and non-overlapping Arena vs MMIO windows.
    /// 4. Exact payload framing (no truncation and no unauthenticated trailing bytes).
    /// 5. IEEE 802.3 `payload_crc32` over `.text || .proof`.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PcbmError> {
        if bytes.len() < PCBM_HEADER_SIZE {
            return Err(PcbmError::TruncatedHeader);
        }
        let hdr_bytes: &[u8; PCBM_HEADER_SIZE] = bytes[..PCBM_HEADER_SIZE]
            .try_into()
            .map_err(|_| PcbmError::TruncatedHeader)?;
        let header = PcbmHeader::from_le_bytes(hdr_bytes);

        if header.magic != PCBM_MAGIC {
            return Err(PcbmError::InvalidMagic);
        }
        if header.version != PCBM_VERSION_1 {
            return Err(PcbmError::UnsupportedVersion(header.version));
        }

        let actual_hdr_crc = crc32_ieee(&bytes[..PCBM_HEADER_CRC_LEN]);
        if actual_hdr_crc != header.header_crc32 {
            return Err(PcbmError::HeaderCrcMismatch {
                expected: header.header_crc32,
                actual: actual_hdr_crc,
            });
        }

        header.validate_semantics()?;

        let text_len = header.text_size as usize;
        let proof_len = header.proof_size as usize;
        let expected_total = PCBM_HEADER_SIZE
            .checked_add(text_len)
            .and_then(|n| n.checked_add(proof_len))
            .ok_or(PcbmError::AddressOverflow)?;

        if bytes.len() < expected_total {
            return Err(PcbmError::TruncatedPayload {
                expected: expected_total,
                actual: bytes.len(),
            });
        }
        if bytes.len() > expected_total {
            return Err(PcbmError::TrailingBytes {
                expected: expected_total,
                actual: bytes.len(),
            });
        }

        let payload = &bytes[PCBM_HEADER_SIZE..expected_total];
        let actual_payload_crc = crc32_ieee(payload);
        if actual_payload_crc != header.payload_crc32 {
            return Err(PcbmError::PayloadCrcMismatch {
                expected: header.payload_crc32,
                actual: actual_payload_crc,
            });
        }

        let text = &bytes[PCBM_HEADER_SIZE..PCBM_HEADER_SIZE + text_len];
        let proof = &bytes[PCBM_HEADER_SIZE + text_len..expected_total];

        Ok(Self {
            header,
            text,
            proof,
        })
    }

    /// Compute the entry program counter when `.text` is loaded at `load_base`.
    pub const fn entry_pc(&self, load_base: u64) -> Option<u64> {
        load_base.checked_add(self.header.entry_offset as u64)
    }

    /// Number of 32-bit instruction words in `.text`.
    pub const fn text_word_count(&self) -> usize {
        self.text.len() / 4
    }
}

/// Encode a canonical `.pcbm` v1 bundle directly into a caller-provided fixed buffer (`#![no_std]`).
///
/// Validates all header invariants before writing and returns the total encoded byte length.
pub fn encode_pcbm_into(
    spec: &PcbmSpec,
    text: &[u8],
    proof: &[u8],
    out: &mut [u8],
) -> Result<usize, PcbmError> {
    if text.len() > MAX_TEXT_SIZE as usize {
        return Err(PcbmError::InvalidTextSize(u32::MAX));
    }
    if proof.len() > MAX_PROOF_SIZE as usize {
        return Err(PcbmError::InvalidProofSize(u32::MAX));
    }
    let header = PcbmHeader::build_const(*spec, text, proof);
    header.validate_semantics()?;

    let total = PCBM_HEADER_SIZE + text.len() + proof.len();
    if out.len() < total {
        return Err(PcbmError::OutputBufferTooSmall {
            required: total,
            provided: out.len(),
        });
    }

    out[..PCBM_HEADER_SIZE].copy_from_slice(&header.to_le_bytes());
    out[PCBM_HEADER_SIZE..PCBM_HEADER_SIZE + text.len()].copy_from_slice(text);
    out[PCBM_HEADER_SIZE + text.len()..total].copy_from_slice(proof);
    Ok(total)
}

/// Encode a canonical `.pcbm` v1 bundle into a newly allocated `Vec<u8>`.
#[cfg(any(feature = "std", test))]
pub fn encode_pcbm(
    spec: &PcbmSpec,
    text: &[u8],
    proof: &[u8],
) -> Result<std::vec::Vec<u8>, PcbmError> {
    let total = PCBM_HEADER_SIZE + text.len() + proof.len();
    let mut buf = std::vec![0u8; total];
    let written = encode_pcbm_into(spec, text, proof, &mut buf)?;
    buf.truncate(written);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> PcbmSpec {
        PcbmSpec {
            isa_id: ISA_RV64GC,
            entry_offset: 0,
            wcet_cycles: 4096,
            cap_flags: CAP_UART_MMIO | CAP_WX_STRICT,
            arena_base: 0x8003_0000,
            arena_size: 0x0001_0000,
            mmio_base: 0x1000_0000,
            mmio_size: 0x0000_1000,
        }
    }

    #[test]
    fn crc32_matches_ieee_standard_check_vector() {
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee_two(b"1234", b"56789"), 0xCBF4_3926);
    }

    #[test]
    fn roundtrip_encode_and_parse_succeeds() {
        let text = [0x13, 0x00, 0x00, 0x00, 0x73, 0x00, 0x00, 0x00]; // nop; ecall
        let proof = [0x4C, 0x52, 0x41, 0x54]; // "LRAT"
        let blob = encode_pcbm(&sample_spec(), &text, &proof).expect("encode valid bundle");
        assert_eq!(blob.len(), PCBM_HEADER_SIZE + text.len() + proof.len());

        let parsed = PcbmBundle::parse(&blob).expect("parse valid bundle");
        assert_eq!(parsed.header.magic, PCBM_MAGIC);
        assert_eq!(parsed.header.version, PCBM_VERSION_1);
        assert_eq!(parsed.header.isa(), Ok(IsaId::Rv64gc));
        assert_eq!(parsed.header.text_size, 8);
        assert_eq!(parsed.header.proof_size, 4);
        assert_eq!(parsed.text, &text);
        assert_eq!(parsed.proof, &proof);
        assert_eq!(parsed.entry_pc(0x8002_0000), Some(0x8002_0000));
        assert_eq!(parsed.text_word_count(), 2);
    }

    #[test]
    fn rejects_dma_without_mandatory_iommu_lock() {
        let mut spec = sample_spec();
        spec.cap_flags = CAP_DMA_ENABLED | CAP_WX_STRICT;
        let text = [0x13, 0x00, 0x00, 0x00];
        assert_eq!(encode_pcbm(&spec, &text, &[]), Err(PcbmError::DmaWithoutIommuLock));

        // Craft raw bytes with valid CRCs to verify parser rejects it too.
        let hdr = PcbmHeader::build_const(spec, &text, &[]);
        let mut raw = std::vec::Vec::new();
        raw.extend_from_slice(&hdr.to_le_bytes());
        raw.extend_from_slice(&text);
        assert_eq!(PcbmBundle::parse(&raw), Err(PcbmError::DmaWithoutIommuLock));

        // Adding CAP_IOMMU_LOCKED makes it valid.
        spec.cap_flags |= CAP_IOMMU_LOCKED;
        let ok = encode_pcbm(&spec, &text, &[]).expect("DMA + IOMMU_LOCKED valid");
        assert!(PcbmBundle::parse(&ok).is_ok());
    }

    #[test]
    fn rejects_overlapping_arena_and_mmio_windows() {
        let mut spec = sample_spec();
        spec.mmio_base = 0x8003_8000;
        spec.mmio_size = 0x0000_1000;
        let text = [0x13, 0x00, 0x00, 0x00];
        assert_eq!(encode_pcbm(&spec, &text, &[]), Err(PcbmError::OverlappingRegions));

        // Raw parse check with valid CRCs.
        let hdr = PcbmHeader::build_const(spec, &text, &[]);
        let mut raw = std::vec::Vec::new();
        raw.extend_from_slice(&hdr.to_le_bytes());
        raw.extend_from_slice(&text);
        assert_eq!(PcbmBundle::parse(&raw), Err(PcbmError::OverlappingRegions));

        // Adjacent non-overlapping windows [0x8003_0000, 0x8004_0000) and [0x8004_0000, 0x8004_1000) are legal.
        spec.mmio_base = 0x8004_0000;
        let ok = encode_pcbm(&spec, &text, &[]).expect("adjacent windows valid");
        assert!(PcbmBundle::parse(&ok).is_ok());
    }

    #[test]
    fn rejects_corrupted_header_and_payload_crcs() {
        let text = [0x13, 0x00, 0x00, 0x00, 0x73, 0x00, 0x00, 0x00];
        let mut blob = encode_pcbm(&sample_spec(), &text, &[1, 2, 3, 4]).unwrap();

        // Flip a bit in mmio_size (covered by header_crc32)
        blob[56] ^= 0x01;
        assert!(matches!(
            PcbmBundle::parse(&blob),
            Err(PcbmError::HeaderCrcMismatch { .. })
        ));
        blob[56] ^= 0x01;

        // Flip a bit in .text payload (covered by payload_crc32)
        blob[PCBM_HEADER_SIZE] ^= 0x80;
        assert!(matches!(
            PcbmBundle::parse(&blob),
            Err(PcbmError::PayloadCrcMismatch { .. })
        ));
        blob[PCBM_HEADER_SIZE] ^= 0x80;

        // Flip magic
        blob[0] = b'X';
        assert_eq!(PcbmBundle::parse(&blob), Err(PcbmError::InvalidMagic));
    }

    #[test]
    fn rejects_alignment_and_bounds_violations() {
        let spec = sample_spec();
        // Unaligned text size (3 bytes)
        assert_eq!(
            encode_pcbm(&spec, &[0x13, 0x00, 0x00], &[]),
            Err(PcbmError::InvalidTextSize(3))
        );
        // Empty text
        assert_eq!(encode_pcbm(&spec, &[], &[]), Err(PcbmError::InvalidTextSize(0)));
        // Unaligned entry_offset
        let mut bad_entry = spec;
        bad_entry.entry_offset = 2;
        assert_eq!(
            encode_pcbm(&bad_entry, &[0x13, 0x00, 0x00, 0x00], &[]),
            Err(PcbmError::InvalidEntryOffset(2))
        );
        // Out-of-bounds entry_offset
        bad_entry.entry_offset = 4;
        assert_eq!(
            encode_pcbm(&bad_entry, &[0x13, 0x00, 0x00, 0x00], &[]),
            Err(PcbmError::InvalidEntryOffset(4))
        );
        // Zero WCET
        let mut bad_wcet = spec;
        bad_wcet.wcet_cycles = 0;
        assert_eq!(
            encode_pcbm(&bad_wcet, &[0x13, 0x00, 0x00, 0x00], &[]),
            Err(PcbmError::InvalidWcet(0))
        );
        // Trailing garbage byte
        let mut blob = encode_pcbm(&spec, &[0x13, 0x00, 0x00, 0x00], &[]).unwrap();
        blob.push(0xAA);
        assert!(matches!(
            PcbmBundle::parse(&blob),
            Err(PcbmError::TrailingBytes { .. })
        ));
    }

    #[test]
    fn no_std_fixed_buffer_encoder_works() {
        let text = [0x13, 0x00, 0x00, 0x00];
        let mut buf = [0u8; PCBM_HEADER_SIZE + 4];
        let n = encode_pcbm_into(&sample_spec(), &text, &[], &mut buf).unwrap();
        assert_eq!(n, PCBM_HEADER_SIZE + 4);
        assert!(PcbmBundle::parse(&buf[..n]).is_ok());

        let mut tiny = [0u8; 16];
        assert!(matches!(
            encode_pcbm_into(&sample_spec(), &text, &[], &mut tiny),
            Err(PcbmError::OutputBufferTooSmall { .. })
        ));
    }
}
