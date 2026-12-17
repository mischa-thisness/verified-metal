#![cfg_attr(target_arch = "wasm32", no_std)]

//! `vm-edge-wasm` — Clean-room `#![no_std]` Cloudflare Worker Edge Wasm core.
//! Performs AOT canonical 72-byte `.pcbm` v1 header & full bundle validation and
//! IEEE 802.3 CRC32 verification backed directly by `vm-pcbm-format` (zero wire drift).

#[cfg(target_arch = "wasm32")]
use core::panic::PanicInfo;

use vm_pcbm_format::{
    PCBM_HEADER_CRC_LEN, PCBM_HEADER_SIZE, PCBM_MAGIC, PCBM_VERSION_1, PcbmBundle, PcbmError,
    PcbmHeader,
};

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

const SCRATCH_CAP: usize = 16384;
static mut SCRATCH: [u8; SCRATCH_CAP] = [0u8; SCRATCH_CAP];

#[unsafe(no_mangle)]
pub extern "C" fn scratch_ptr() -> u32 {
    core::ptr::addr_of!(SCRATCH) as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn scratch_cap() -> u32 {
    SCRATCH_CAP as u32
}

/// Compute IEEE 802.3 CRC32 over `SCRATCH[0..len]` using canonical `vm_pcbm_format::crc32_ieee`.
#[unsafe(no_mangle)]
pub extern "C" fn crc32_ieee(len: u32) -> u32 {
    let n = (len as usize).min(SCRATCH_CAP);
    let slice =
        unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(SCRATCH) as *const u8, n) };
    vm_pcbm_format::crc32_ieee(slice)
}

#[inline]
const fn error_to_code(err: PcbmError) -> u32 {
    match err {
        PcbmError::TruncatedHeader => 1,
        PcbmError::InvalidMagic => 2,
        PcbmError::UnsupportedVersion(_) => 3,
        PcbmError::UnsupportedIsa(_) => 4,
        PcbmError::InvalidTextSize(_) => 5,
        PcbmError::InvalidProofSize(_) | PcbmError::InvalidWcet(_) => 6,
        PcbmError::DmaWithoutIommuLock => 7,
        PcbmError::HeaderCrcMismatch { .. } => 8,
        PcbmError::InvalidEntryOffset(_) => 9,
        PcbmError::UnknownCapabilityFlags(_) => 10,
        PcbmError::MissingMmioWindow => 11,
        PcbmError::InvalidArenaSize => 12,
        PcbmError::AddressOverflow => 13,
        PcbmError::OverlappingRegions => 14,
        PcbmError::TruncatedPayload { .. } => 15,
        PcbmError::TrailingBytes { .. } => 16,
        PcbmError::PayloadCrcMismatch { .. } => 17,
        PcbmError::OutputBufferTooSmall { .. } => 18,
    }
}

/// Validate a canonical 72-byte `.pcbm` v1 Proof-Carrying Bare-Metal header stored in `SCRATCH[0..len]`:
///   [0..4]   Magic "PCBM"
///   [4..8]   Version (1)
///   [8..12]  ISA ID (1=x86_64, 2=AArch64, 3=RV64GC)
///   [12..16] entry_offset (4-byte aligned, `< text_size`)
///   [16..20] text_size (1..=262_144, 4-byte aligned)
///   [20..24] proof_size (0..=131_072)
///   [24..28] wcet_cycles (1..=1_000_000)
///   [28..32] cap_flags (`CAP_DMA_ENABLED` requires `CAP_IOMMU_LOCKED`)
///   [32..40] arena_base (u64 LE)
///   [40..48] arena_size (u64 LE, > 0)
///   [48..56] mmio_base (u64 LE)
///   [56..64] mmio_size (u64 LE, non-overlapping with Arena)
///   [64..68] header_crc32 (IEEE 802.3 CRC32 over bytes `0..64`)
///   [68..72] payload_crc32 (IEEE 802.3 CRC32 over `.text || .proof`)
///
/// Returns `0` if valid, or deterministic non-zero rejection code (`1..=14`).
#[unsafe(no_mangle)]
pub extern "C" fn validate_pcbm_header(len: u32) -> u32 {
    let n = (len as usize).min(SCRATCH_CAP);
    if n < PCBM_HEADER_SIZE {
        return error_to_code(PcbmError::TruncatedHeader);
    }
    let buf = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(SCRATCH) as *const u8, n) };
    let Ok(hdr_bytes) = <&[u8; PCBM_HEADER_SIZE]>::try_from(&buf[..PCBM_HEADER_SIZE]) else {
        return error_to_code(PcbmError::TruncatedHeader);
    };
    let header = PcbmHeader::from_le_bytes(hdr_bytes);
    if header.magic != PCBM_MAGIC {
        return error_to_code(PcbmError::InvalidMagic);
    }
    if header.version != PCBM_VERSION_1 {
        return error_to_code(PcbmError::UnsupportedVersion(header.version));
    }
    let actual_crc = vm_pcbm_format::crc32_ieee(&buf[..PCBM_HEADER_CRC_LEN]);
    if actual_crc != header.header_crc32 {
        return error_to_code(PcbmError::HeaderCrcMismatch {
            expected: header.header_crc32,
            actual: actual_crc,
        });
    }
    match header.validate_semantics() {
        Ok(()) => 0,
        Err(e) => error_to_code(e),
    }
}

/// Parse and fully validate a complete canonical `.pcbm` v1 binary bundle
/// (`72-byte header || .text || .proof`) stored in `SCRATCH[0..len]` via
/// `vm_pcbm_format::PcbmBundle::parse`.
///
/// Returns `0` if valid, or deterministic non-zero rejection code (`1..=17`).
#[unsafe(no_mangle)]
pub extern "C" fn validate_pcbm_bundle(len: u32) -> u32 {
    let n = (len as usize).min(SCRATCH_CAP);
    let buf = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(SCRATCH) as *const u8, n) };
    match PcbmBundle::parse(buf) {
        Ok(_) => 0,
        Err(e) => error_to_code(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use vm_pcbm_format::{
        CAP_DMA_ENABLED, CAP_IOMMU_LOCKED, CAP_WX_STRICT, ISA_AARCH64, ISA_RV64GC, PcbmSpec,
        encode_pcbm_into,
    };

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn sample_spec() -> PcbmSpec {
        PcbmSpec {
            isa_id: ISA_AARCH64,
            entry_offset: 0,
            wcet_cycles: 4096,
            cap_flags: CAP_IOMMU_LOCKED | CAP_DMA_ENABLED | CAP_WX_STRICT,
            arena_base: 0x8010_0000,
            arena_size: 0x0004_0000,
            mmio_base: 0x9000_0000,
            mmio_size: 0x0001_0000,
        }
    }

    fn write_scratch(data: &[u8]) {
        unsafe {
            let b = &mut *core::ptr::addr_of_mut!(SCRATCH);
            b[..data.len()].copy_from_slice(data);
        }
    }

    #[test]
    fn crc32_matches_ieee_vector() {
        let _g = TEST_LOCK.lock().unwrap();
        write_scratch(b"123456789");
        assert_eq!(crc32_ieee(9), 0xCBF4_3926);
    }

    #[test]
    fn validates_canonical_72_byte_header_and_rejects_mutants() {
        let _g = TEST_LOCK.lock().unwrap();
        let text = [0x13u8, 0x00, 0x00, 0x00, 0x73, 0x00, 0x00, 0x00];
        let proof = [b'a', 1, 0, 1, 0];

        // 1. Valid 72-byte header passes
        let hdr = PcbmHeader::build_const(sample_spec(), &text, &proof);
        let raw = hdr.to_le_bytes();
        write_scratch(&raw);
        assert_eq!(validate_pcbm_header(PCBM_HEADER_SIZE as u32), 0);

        // 2. Truncated 32-byte legacy header must reject with code 1
        assert_eq!(validate_pcbm_header(32), 1);

        // 3. DMA without mandatory IOMMU lock -> code 7
        let mut unlocked_spec = sample_spec();
        unlocked_spec.cap_flags = CAP_DMA_ENABLED | CAP_WX_STRICT;
        let unlocked_hdr = PcbmHeader::build_const(unlocked_spec, &text, &proof);
        write_scratch(&unlocked_hdr.to_le_bytes());
        assert_eq!(validate_pcbm_header(PCBM_HEADER_SIZE as u32), 7);

        // 4. Overlapping Arena & MMIO windows -> code 14
        let mut overlap_spec = sample_spec();
        overlap_spec.mmio_base = 0x8012_0000;
        let overlap_hdr = PcbmHeader::build_const(overlap_spec, &text, &proof);
        write_scratch(&overlap_hdr.to_le_bytes());
        assert_eq!(validate_pcbm_header(PCBM_HEADER_SIZE as u32), 14);

        // 5. Unaligned entry_offset -> code 9
        let mut bad_entry = sample_spec();
        bad_entry.entry_offset = 2;
        let bad_entry_hdr = PcbmHeader::build_const(bad_entry, &text, &proof);
        write_scratch(&bad_entry_hdr.to_le_bytes());
        assert_eq!(validate_pcbm_header(PCBM_HEADER_SIZE as u32), 9);

        // 6. Corrupted header CRC32 -> code 8
        let mut bad_crc = raw;
        bad_crc[64] ^= 0xFF;
        write_scratch(&bad_crc);
        assert_eq!(validate_pcbm_header(PCBM_HEADER_SIZE as u32), 8);

        // 7. Corrupted magic -> code 2
        let mut bad_magic = raw;
        bad_magic[0] = b'X';
        write_scratch(&bad_magic);
        assert_eq!(validate_pcbm_header(PCBM_HEADER_SIZE as u32), 2);
    }

    #[test]
    fn validates_full_pcbm_bundle_and_rejects_payload_tamper() {
        let _g = TEST_LOCK.lock().unwrap();
        let mut spec = sample_spec();
        spec.isa_id = ISA_RV64GC;
        let text = [0x13u8, 0x00, 0x00, 0x00, 0x73, 0x00, 0x00, 0x00];
        let proof = [b'a', 5, 0, 1, 2, 0];

        let mut bundle = [0u8; 256];
        let total = encode_pcbm_into(&spec, &text, &proof, &mut bundle).unwrap();
        write_scratch(&bundle[..total]);
        assert_eq!(validate_pcbm_bundle(total as u32), 0);

        // Truncated payload -> code 15
        assert_eq!(validate_pcbm_bundle((total - 1) as u32), 15);

        // Trailing garbage byte -> code 16
        bundle[total] = 0xAA;
        write_scratch(&bundle[..total + 1]);
        assert_eq!(validate_pcbm_bundle((total + 1) as u32), 16);

        // Corrupted .text payload byte -> code 17 (PayloadCrcMismatch)
        bundle[PCBM_HEADER_SIZE] ^= 0x80;
        write_scratch(&bundle[..total]);
        assert_eq!(validate_pcbm_bundle(total as u32), 17);
    }
}
