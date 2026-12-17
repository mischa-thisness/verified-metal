//! Canonical `VMP1` self-contained proof container wire format (`#![no_std]`, zero heap).
//!
//! Layout (little-endian):
//! - `[0..4]`   magic `b"VMP1"`
//! - `[4..6]`   version `u16 = 1`
//! - `[6..8]`   flags `u16 = 0` (reserved; must be 0 in v1)
//! - `[8..12]`  `num_vars: u32`
//! - `[12..16]` `num_orig_clauses: u32`
//! - `[16..20]` `cnf_bytes_len: u32` (byte length of packed original CNF section)
//! - `[20..24]` `lrat_bytes_len: u32` (byte length of binary LRAT stream after CNF)
//! - `[24..28]` `bound_text_crc32: u32` (IEEE CRC32 of bound `.text`)
//! - `[28..32]` `bound_header_crc32: u32` (IEEE CRC32 of bound `.pcbm` header prefix)
//! - `[32..36]` `container_crc32: u32` (IEEE 802.3 CRC32 over `[0..32] || [36..end]`)
//! - `[36 .. 36 + cnf_bytes_len]` packed original clauses `1..=num_orig_clauses`
//! - `[36 + cnf_bytes_len .. end]` binary `LRAT` proof stream

use crate::{
    DEFAULT_MAX_CLAUSES, DEFAULT_MAX_VARS, DERIVED_TAG, LratError, LratScratch, OrigStore,
    decode_wire_lit, read_leb128, verify_binary_stream, write_leb128,
};

/// Canonical 4-byte `VMP1` container magic.
pub const VMP_MAGIC: [u8; 4] = *b"VMP1";
/// Supported `VMP1` container version.
pub const VMP_VERSION_1: u16 = 1;
/// Fixed header size in bytes (`[0..36]`).
pub const VMP_HEADER_SIZE: usize = 36;

/// Parsed `VMP1` container header (36 bytes, little-endian wire layout).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmpHeader {
    pub magic: [u8; 4],
    pub version: u16,
    pub flags: u16,
    pub num_vars: u32,
    pub num_orig_clauses: u32,
    pub cnf_bytes_len: u32,
    pub lrat_bytes_len: u32,
    pub bound_text_crc32: u32,
    pub bound_header_crc32: u32,
    pub container_crc32: u32,
}

const _: () = assert!(core::mem::size_of::<VmpHeader>() == VMP_HEADER_SIZE);

/// Explicit `VMP1` container parse, encode, binding, and LRAT verification errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmpError {
    Lrat(LratError),
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u16),
    InvalidFlags(u16),
    LengthMismatch,
    ContainerCrcMismatch,
    TextBindingMismatch { expected: u32, actual: u32 },
    HeaderBindingMismatch { expected: u32, actual: u32 },
    NumVarsMismatch { expected: u32, actual: u32 },
    ExpectedCnfMismatch,
    OrigClauseCountMismatch,
    BufferTooSmall,
}

impl From<LratError> for VmpError {
    #[inline]
    fn from(err: LratError) -> Self {
        Self::Lrat(err)
    }
}

/// IEEE 802.3 CRC32 nibble lookup table (reflected polynomial `0xEDB8_8320`, 64 bytes).
const CRC32_NIBBLE_TBL: [u32; 16] = [
    0x0000_0000, 0x1DB7_1064, 0x3B6E_20C8, 0x26D9_30AC,
    0x76DC_4190, 0x6B6B_51F4, 0x4DB2_6158, 0x5005_713C,
    0xEDB8_8320, 0xF00F_9344, 0xD6D6_A3E8, 0xCB61_B38C,
    0x9B64_C2B0, 0x86D3_D2D4, 0xA00A_E278, 0xBDBD_F21C,
];

/// Updates a running IEEE 802.3 CRC32 state (init `0xFFFF_FFFF`, finalize `!crc`).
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

/// Computes the canonical IEEE 802.3 CRC32 digest (`b"123456789"` -> `0xCBF43926`).
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_ieee_update(0xFFFF_FFFF, data)
}

/// Computes the IEEE 802.3 CRC32 digest over `first || second` without copying.
pub const fn crc32_ieee_two(first: &[u8], second: &[u8]) -> u32 {
    !crc32_ieee_update(crc32_ieee_update(0xFFFF_FFFF, first), second)
}

#[inline]
const fn rd_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
const fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Parses and validates a `VMP1` header, exact container length, and `container_crc32`,
/// returning `(header, cnf_bytes, lrat_bytes)`.
pub fn parse_vmp_header(bytes: &[u8]) -> Result<(VmpHeader, &[u8], &[u8]), VmpError> {
    if bytes.len() < VMP_HEADER_SIZE {
        return Err(VmpError::Truncated);
    }
    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if magic != VMP_MAGIC {
        return Err(VmpError::InvalidMagic);
    }
    let version = rd_u16(bytes, 4);
    if version != VMP_VERSION_1 {
        return Err(VmpError::UnsupportedVersion(version));
    }
    let flags = rd_u16(bytes, 6);
    if flags != 0 {
        return Err(VmpError::InvalidFlags(flags));
    }
    let header = VmpHeader {
        magic,
        version,
        flags,
        num_vars: rd_u32(bytes, 8),
        num_orig_clauses: rd_u32(bytes, 12),
        cnf_bytes_len: rd_u32(bytes, 16),
        lrat_bytes_len: rd_u32(bytes, 20),
        bound_text_crc32: rd_u32(bytes, 24),
        bound_header_crc32: rd_u32(bytes, 28),
        container_crc32: rd_u32(bytes, 32),
    };
    let cnf_len = usize::try_from(header.cnf_bytes_len).map_err(|_| VmpError::LengthMismatch)?;
    let lrat_len = usize::try_from(header.lrat_bytes_len).map_err(|_| VmpError::LengthMismatch)?;
    let cnf_end = VMP_HEADER_SIZE.checked_add(cnf_len).ok_or(VmpError::LengthMismatch)?;
    let total_len = cnf_end.checked_add(lrat_len).ok_or(VmpError::LengthMismatch)?;
    if bytes.len() < total_len {
        return Err(VmpError::Truncated);
    }
    if bytes.len() != total_len {
        return Err(VmpError::LengthMismatch);
    }
    let computed_crc = crc32_ieee_two(&bytes[..32], &bytes[VMP_HEADER_SIZE..]);
    if computed_crc != header.container_crc32 {
        return Err(VmpError::ContainerCrcMismatch);
    }
    Ok((header, &bytes[VMP_HEADER_SIZE..cnf_end], &bytes[cnf_end..total_len]))
}

/// Encodes original CNF clauses into canonical `VMP1` packed LEB128 wire format in `out`,
/// returning total packed CNF bytes written.
pub fn encode_packed_cnf_into(
    num_vars: u32,
    orig_clauses: &[&[i32]],
    out: &mut [u8],
) -> Result<usize, VmpError> {
    if orig_clauses.len() >= (DERIVED_TAG as usize) {
        return Err(VmpError::Lrat(LratError::CapacityExceeded));
    }
    let mut pos = 0usize;
    for (idx, clause) in orig_clauses.iter().enumerate() {
        let cid = (idx as u32) + 1;
        for &lit in *clause {
            let var = lit.unsigned_abs();
            if lit == i32::MIN || var == 0 || var > num_vars {
                return Err(VmpError::Lrat(LratError::InvalidLiteral { clause_id: cid, lit }));
            }
            let raw = ((var as u64) << 1) | ((lit < 0) as u64);
            write_leb128(raw, out, &mut pos).map_err(|_| VmpError::BufferTooSmall)?;
        }
        write_leb128(0, out, &mut pos).map_err(|_| VmpError::BufferTooSmall)?;
    }
    Ok(pos)
}

/// Encodes original CNF clauses, binary LRAT stream, and `.text`/`.header` CRC32 bindings
/// into a canonical `VMP1` container in `out`, returning total bytes written.
pub fn encode_vmp_into(
    num_vars: u32,
    orig_clauses: &[&[i32]],
    lrat_bytes: &[u8],
    bound_text_crc32: u32,
    bound_header_crc32: u32,
    out: &mut [u8],
) -> Result<usize, VmpError> {
    if out.len() < VMP_HEADER_SIZE {
        return Err(VmpError::BufferTooSmall);
    }
    let cnf_written = encode_packed_cnf_into(num_vars, orig_clauses, &mut out[VMP_HEADER_SIZE..])?;
    let pos = VMP_HEADER_SIZE + cnf_written;
    let cnf_len = u32::try_from(pos - VMP_HEADER_SIZE)
        .map_err(|_| VmpError::Lrat(LratError::CapacityExceeded))?;
    let lrat_len = u32::try_from(lrat_bytes.len())
        .map_err(|_| VmpError::Lrat(LratError::CapacityExceeded))?;
    let total_len = pos.checked_add(lrat_bytes.len()).ok_or(VmpError::BufferTooSmall)?;
    if total_len > out.len() {
        return Err(VmpError::BufferTooSmall);
    }
    out[pos..total_len].copy_from_slice(lrat_bytes);
    out[0..4].copy_from_slice(&VMP_MAGIC);
    out[4..6].copy_from_slice(&VMP_VERSION_1.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..12].copy_from_slice(&num_vars.to_le_bytes());
    out[12..16].copy_from_slice(&(orig_clauses.len() as u32).to_le_bytes());
    out[16..20].copy_from_slice(&cnf_len.to_le_bytes());
    out[20..24].copy_from_slice(&lrat_len.to_le_bytes());
    out[24..28].copy_from_slice(&bound_text_crc32.to_le_bytes());
    out[28..32].copy_from_slice(&bound_header_crc32.to_le_bytes());
    let crc = crc32_ieee_two(&out[..32], &out[VMP_HEADER_SIZE..total_len]);
    out[32..36].copy_from_slice(&crc.to_le_bytes());
    Ok(total_len)
}

/// Verifies a self-contained `VMP1` proof container in-place with caller-provided scratch memory:
/// checks container CRC32, optional `.text`/`.header` CRC32 bindings, indexes original packed
/// clauses directly in `scratch.clause_dir`, and verifies the binary `LRAT` stream in `O(|P|)`.
pub fn verify_vmp_container_with_scratch(
    vmp_bytes: &[u8],
    expected_text_crc32: Option<u32>,
    expected_header_crc32: Option<u32>,
    scratch: &mut LratScratch<'_>,
) -> Result<VmpHeader, VmpError> {
    let (hdr, cnf_bytes, lrat_bytes) = parse_vmp_header(vmp_bytes)?;
    if let Some(expected) = expected_text_crc32
        && hdr.bound_text_crc32 != expected
    {
        return Err(VmpError::TextBindingMismatch { expected, actual: hdr.bound_text_crc32 });
    }
    if let Some(expected) = expected_header_crc32
        && hdr.bound_header_crc32 != expected
    {
        return Err(VmpError::HeaderBindingMismatch { expected, actual: hdr.bound_header_crc32 });
    }
    let marks_len = (hdr.num_vars as usize)
        .checked_add(1)
        .and_then(|v| v.checked_mul(2))
        .ok_or(LratError::CapacityExceeded)?;
    let orig_count = usize::try_from(hdr.num_orig_clauses)
        .map_err(|_| LratError::CapacityExceeded)?;
    if orig_count >= (DERIVED_TAG as usize)
        || cnf_bytes.len() >= (DERIVED_TAG as usize)
        || lrat_bytes.len() >= (DERIVED_TAG as usize)
        || scratch.lit_marks.len() < marks_len
        || scratch.clause_dir.len() <= orig_count
    {
        return Err(VmpError::Lrat(LratError::CapacityExceeded));
    }
    let marks = &mut scratch.lit_marks[..marks_len];
    marks.fill(0);
    let dir = &mut *scratch.clause_dir;
    dir[0] = 0;
    let mut cnf_pos = 0usize;
    for cid in 1..=hdr.num_orig_clauses {
        if cnf_pos >= cnf_bytes.len() {
            return Err(VmpError::OrigClauseCountMismatch);
        }
        let start = cnf_pos;
        loop {
            let raw = read_leb128(cnf_bytes, &mut cnf_pos)?;
            if raw == 0 {
                break;
            }
            decode_wire_lit(raw, hdr.num_vars, cid)?;
        }
        dir[cid as usize] = (start as u32) + 1;
    }
    if cnf_pos != cnf_bytes.len() {
        return Err(VmpError::OrigClauseCountMismatch);
    }
    verify_binary_stream(
        hdr.num_vars,
        OrigStore::PackedCnf(cnf_bytes),
        lrat_bytes,
        marks,
        dir,
        hdr.num_orig_clauses,
    )?;
    Ok(hdr)
}

/// Verifies a self-contained `VMP1` proof container using bounded stack scratch memory.
pub fn verify_vmp_container(
    vmp_bytes: &[u8],
    expected_text_crc32: Option<u32>,
    expected_header_crc32: Option<u32>,
) -> Result<VmpHeader, VmpError> {
    let mut lit_marks = [0u16; 2 * (DEFAULT_MAX_VARS + 1)];
    let mut clause_dir = [0u32; DEFAULT_MAX_CLAUSES + 1];
    let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
    verify_vmp_container_with_scratch(vmp_bytes, expected_text_crc32, expected_header_crc32, &mut scratch)
}

/// Zero-trust Stage-0 TCB gate (`VCG -> CNF + LRAT`):
/// Verifies container integrity, `.text` and `.header` CRC32 bindings, AND requires
/// the packed original CNF inside `vmp_bytes` to match the Stage-0 VCG's deterministically
/// derived `expected_packed_cnf` byte-for-byte before executing `stage0-lrat-check`.
///
/// Closes the dummy-UNSAT CNF substitution vector (`[[1], [-1]]` with valid CRC32 bindings).
pub fn verify_vmp_container_against_vcg_cnf_with_scratch(
    vmp_bytes: &[u8],
    expected_text_crc32: u32,
    expected_header_crc32: u32,
    expected_num_vars: u32,
    expected_packed_cnf: &[u8],
    scratch: &mut LratScratch<'_>,
) -> Result<VmpHeader, VmpError> {
    let (hdr, cnf_bytes, _) = parse_vmp_header(vmp_bytes)?;
    if hdr.bound_text_crc32 != expected_text_crc32 {
        return Err(VmpError::TextBindingMismatch {
            expected: expected_text_crc32,
            actual: hdr.bound_text_crc32,
        });
    }
    if hdr.bound_header_crc32 != expected_header_crc32 {
        return Err(VmpError::HeaderBindingMismatch {
            expected: expected_header_crc32,
            actual: hdr.bound_header_crc32,
        });
    }
    if hdr.num_vars != expected_num_vars {
        return Err(VmpError::NumVarsMismatch {
            expected: expected_num_vars,
            actual: hdr.num_vars,
        });
    }
    if cnf_bytes != expected_packed_cnf {
        return Err(VmpError::ExpectedCnfMismatch);
    }
    verify_vmp_container_with_scratch(
        vmp_bytes,
        Some(expected_text_crc32),
        Some(expected_header_crc32),
        scratch,
    )
}

/// Stack-backed wrapper around [`verify_vmp_container_against_vcg_cnf_with_scratch`].
pub fn verify_vmp_container_against_vcg_cnf(
    vmp_bytes: &[u8],
    expected_text_crc32: u32,
    expected_header_crc32: u32,
    expected_num_vars: u32,
    expected_packed_cnf: &[u8],
) -> Result<VmpHeader, VmpError> {
    let mut lit_marks = [0u16; 2 * (DEFAULT_MAX_VARS + 1)];
    let mut clause_dir = [0u32; DEFAULT_MAX_CLAUSES + 1];
    let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
    verify_vmp_container_against_vcg_cnf_with_scratch(
        vmp_bytes,
        expected_text_crc32,
        expected_header_crc32,
        expected_num_vars,
        expected_packed_cnf,
        &mut scratch,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcg_bound_vmp_accepts_genuine_cnf_and_rejects_dummy_cnf_forgery() {
        let text_crc = 0x1122_3344u32;
        let hdr_crc = 0x5566_7788u32;

        // Genuine 6-obligation Stage-0 VCG CNF: [1]..[6] and [-1, -2, -3, -4, -5, -6]
        let vcg_clauses: [&[i32]; 7] = [
            &[1],
            &[2],
            &[3],
            &[4],
            &[5],
            &[6],
            &[-1, -2, -3, -4, -5, -6],
        ];
        let vcg_lrat: [u8; 11] = [b'a', 8, 0, 1, 2, 3, 4, 5, 6, 7, 0];

        let mut expected_cnf = [0u8; 64];
        let cnf_len = encode_packed_cnf_into(6, &vcg_clauses, &mut expected_cnf).unwrap();

        let mut genuine_vmp = [0u8; 128];
        let vmp_len = encode_vmp_into(
            6,
            &vcg_clauses,
            &vcg_lrat,
            text_crc,
            hdr_crc,
            &mut genuine_vmp,
        )
        .unwrap();

        let hdr = verify_vmp_container_against_vcg_cnf(
            &genuine_vmp[..vmp_len],
            text_crc,
            hdr_crc,
            6,
            &expected_cnf[..cnf_len],
        )
        .unwrap();
        assert_eq!(hdr.num_orig_clauses, 7);

        // Adversarial forgery: attacker keeps exact text_crc, hdr_crc, and num_vars=6,
        // but swaps the VCG CNF for a dummy 2-clause UNSAT formula [[1], [-1]]!
        let dummy_clauses: [&[i32]; 2] = [&[1], &[-1]];
        let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
        let mut forged_vmp = [0u8; 128];
        let forged_len = encode_vmp_into(
            6,
            &dummy_clauses,
            &dummy_lrat,
            text_crc,
            hdr_crc,
            &mut forged_vmp,
        )
        .unwrap();

        // Unbound container check alone would see valid LRAT of dummy CNF,
        // whereas Stage-0's VCG-bound check deterministically rejects with ExpectedCnfMismatch!
        assert_eq!(
            verify_vmp_container_against_vcg_cnf(
                &forged_vmp[..forged_len],
                text_crc,
                hdr_crc,
                6,
                &expected_cnf[..cnf_len],
            ),
            Err(VmpError::ExpectedCnfMismatch)
        );
    }
}
