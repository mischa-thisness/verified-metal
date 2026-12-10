//! Pure `#![no_std]` IEEE 802.3 CRC-32 (reflected polynomial `0xEDB8_8320`).
//!
//! Matches standard Ethernet / zlib / PNG CRC-32 byte-for-byte
//! (`crc32_ieee(b"123456789") == 0xCBF4_3926`).

const CRC32_POLY: u32 = 0xEDB8_8320;

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = CRC32_POLY ^ (c >> 1);
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

/// Streaming IEEE 802.3 CRC-32 hasher.
#[derive(Clone, Copy, Debug)]
pub struct Crc32Hasher {
    state: u32,
}

impl Crc32Hasher {
    /// Creates a new IEEE 802.3 CRC-32 hasher initialized to `0xFFFF_FFFF`.
    #[inline]
    pub const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    /// Feeds a byte slice into the running CRC-32 calculation.
    #[inline]
    pub fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.state;
        let mut i = 0;
        while i < bytes.len() {
            let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
            crc = CRC32_TABLE[idx] ^ (crc >> 8);
            i += 1;
        }
        self.state = crc;
    }

    /// Finalizes and returns the IEEE 802.3 CRC-32 checksum.
    #[inline]
    pub const fn finalize(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

impl Default for Crc32Hasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Computes the IEEE 802.3 CRC-32 checksum over `bytes`.
#[inline]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}
