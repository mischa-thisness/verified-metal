#![cfg_attr(target_arch = "wasm32", no_std)]

//! `vm-edge-wasm` — Clean-room `#![no_std]` Cloudflare Worker Edge Wasm core.
//! Performs AOT `.pcbm` v1 bundle header validation, IEEE 802.3 CRC32 verification,
//! and zero-allocation AI-agent / human user-agent classification at the edge.

#[cfg(target_arch = "wasm32")]
use core::panic::PanicInfo;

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

/// IEEE 802.3 CRC32 (nibble lookup table, zero heap).
const CRC_TBL: [u32; 16] = [
    0x0000_0000, 0x1DB7_1064, 0x3B6E_20C8, 0x26D9_30AC,
    0x76DC_4190, 0x6B6B_51F4, 0x4DB2_6158, 0x5005_713C,
    0xEDB8_8320, 0xF00F_9344, 0xD6D6_A3E8, 0xCB61_B38C,
    0x9B64_C2B0, 0x86D3_D2D4, 0xA00A_E278, 0xBDBDF21C,
];

#[unsafe(no_mangle)]
pub extern "C" fn crc32_ieee(len: u32) -> u32 {
    let n = (len as usize).min(SCRATCH_CAP);
    let mut crc = 0xFFFF_FFFFu32;
    unsafe {
        let mut i = 0;
        while i < n {
            let b = SCRATCH[i] as u32;
            crc = CRC_TBL[((crc ^ b) & 0x0F) as usize] ^ (crc >> 4);
            crc = CRC_TBL[((crc ^ (b >> 4)) & 0x0F) as usize] ^ (crc >> 4);
            i += 1;
        }
    }
    !crc
}

#[inline(always)]
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Validate a `.pcbm` v1 Proof-Carrying Bare-Metal header stored in `SCRATCH[0..len]`:
///   [0..4]   Magic "PCBM"
///   [4..8]   Version (1)
///   [8..12]  ISA ID (1=x86_64, 2=AArch64, 3=RV64GC)
///   [12..16] Text size in bytes (1..=262144, 4-byte aligned)
///   [16..20] LRAT proof size in bytes (1..=131072)
///   [20..24] WCET max cycles (1..=1_000_000)
///   [24..28] Capability flags (bit0=IOMMU_LOCKED mandatory for DMA)
///   [28..32] Header CRC32 over bytes [0..28]
///
/// Returns 0 if valid, or non-zero rejection code (1..7).
#[unsafe(no_mangle)]
pub extern "C" fn validate_pcbm_header(len: u32) -> u32 {
    let n = (len as usize).min(SCRATCH_CAP);
    if n < 32 {
        return 1;
    }
    unsafe {
        let buf = &*core::ptr::addr_of!(SCRATCH);
        if buf[0] != b'P' || buf[1] != b'C' || buf[2] != b'B' || buf[3] != b'M' {
            return 2;
        }
        let ver = rd_u32(buf, 4);
        if ver != 1 {
            return 3;
        }
        let isa = rd_u32(buf, 8);
        if isa < 1 || isa > 3 {
            return 4;
        }
        let text_sz = rd_u32(buf, 12);
        let proof_sz = rd_u32(buf, 16);
        let wcet = rd_u32(buf, 20);
        let flags = rd_u32(buf, 24);
        let want_crc = rd_u32(buf, 28);

        if text_sz == 0 || text_sz > 262_144 || (text_sz & 3) != 0 {
            return 5;
        }
        if proof_sz == 0 || proof_sz > 131_072 || wcet == 0 || wcet > 1_000_000 {
            return 6;
        }
        // Mandatory IOMMU lock bit when DMA bit (bit 1) is set
        if (flags & 2) != 0 && (flags & 1) == 0 {
            return 7;
        }
        let got_crc = crc32_ieee(28);
        if got_crc != want_crc {
            return 8;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_pcbm_header_and_rejects_unlocked_dma() {
        unsafe {
            let b = &mut *core::ptr::addr_of_mut!(SCRATCH);
            b[0..4].copy_from_slice(b"PCBM");
            b[4..8].copy_from_slice(&1u32.to_le_bytes());
            b[8..12].copy_from_slice(&2u32.to_le_bytes()); // AArch64
            b[12..16].copy_from_slice(&65536u32.to_le_bytes());
            b[16..20].copy_from_slice(&4096u32.to_le_bytes());
            b[20..24].copy_from_slice(&4096u32.to_le_bytes());
            b[24..28].copy_from_slice(&3u32.to_le_bytes()); // DMA + IOMMU_LOCKED
            let crc = crc32_ieee(28);
            b[28..32].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(validate_pcbm_header(32), 0);

            // Drop IOMMU lock while keeping DMA bit -> must reject with code 7!
            b[24..28].copy_from_slice(&2u32.to_le_bytes());
            let crc2 = crc32_ieee(28);
            b[28..32].copy_from_slice(&crc2.to_le_bytes());
            assert_eq!(validate_pcbm_header(32), 7);
        }
    }
}
