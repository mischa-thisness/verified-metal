//! Built-in verified bare-metal RV64IM payload kernel and canonical memory map.
//!
//! 100% `#![no_std]` and `const fn`-compatible so `vm-stage0` embeds the exact
//! `.pcbm` v1 binary proved by `vm-isa-rv64::verify` with zero drift.

use vm_pcbm_format::{
    CAP_UART_MMIO, CAP_WX_STRICT, ISA_RV64GC, PCBM_HEADER_CRC_LEN, PCBM_HEADER_SIZE, PcbmHeader,
    PcbmSpec, crc32_ieee, crc32_ieee_two,
};

use crate::decode::{Instruction, encode_const, reg};
use crate::stage0_vcg::{
    STAGE0_VCG_CANONICAL_LRAT, STAGE0_VCG_CANONICAL_PACKED_CNF, STAGE0_VCG_NUM_CLAUSES,
    STAGE0_VCG_NUM_VARS, STAGE0_VCG_PACKED_CNF_LEN,
};

/// Stage-0 Monitor RAM physical base address (QEMU `virt` DRAM reset address).
pub const STAGE0_MONITOR_BASE: u64 = 0x8000_0000;
/// Stage-0 Monitor RAM window size (64 KiB, M-mode exclusive).
pub const STAGE0_MONITOR_SIZE: u64 = 0x0001_0000;

/// Isolated U-mode code window physical base (`R|X`, W^X locked).
pub const UMODE_CODE_BASE: u64 = 0x8002_0000;
/// Isolated U-mode code window size (64 KiB).
pub const UMODE_CODE_SIZE: u64 = 0x0001_0000;

/// Isolated U-mode static Arena physical base (`R|W`, W^X locked).
pub const UMODE_ARENA_BASE: u64 = 0x8003_0000;
/// Isolated U-mode static Arena size (64 KiB).
pub const UMODE_ARENA_SIZE: u64 = 0x0001_0000;

/// Authorized NS16550A UART0 MMIO base address (`R|W`, locked).
pub const UART0_MMIO_BASE: u64 = 0x1000_0000;
/// Authorized NS16550A UART0 MMIO window size (4 KiB).
pub const UART0_MMIO_SIZE: u64 = 0x0000_1000;

/// Unauthorized PMIC MMIO physical address used by adversarial mutant tests.
pub const ROGUE_PMIC_MMIO_BASE: u64 = 0x1001_0000;

/// Canonical U-mode exit `ECALL` ABI identifier loaded into `a7` (`x17`).
pub const PCBM_ECALL_EXIT: u64 = 93;

/// Number of 32-bit RV64IM instructions in [`verified_uart_packet_kernel_words`].
pub const KERNEL_INSN_COUNT: usize = 33;
/// Byte size of the verified RV64IM `.text` section (`132` bytes).
pub const KERNEL_TEXT_SIZE: usize = KERNEL_INSN_COUNT * 4;
/// Total encoded byte size of the embedded `.pcbm` v1 bundle (`72 + 132 = 204` bytes).
pub const KERNEL_PCBM_SIZE: usize = PCBM_HEADER_SIZE + KERNEL_TEXT_SIZE;
/// Byte size of the canonical VCG-bound `VMP1` proof container (`36 + 19 + 11 = 66` bytes).
pub const KERNEL_VMP_PROOF_SIZE: usize = 36 + STAGE0_VCG_PACKED_CNF_LEN + 11;
/// Total encoded byte size of the VCG+LRAT proof-carrying `.pcbm` v1 bundle (`72 + 132 + 66 = 270` bytes).
pub const KERNEL_VMP_PCBM_SIZE: usize = PCBM_HEADER_SIZE + KERNEL_TEXT_SIZE + KERNEL_VMP_PROOF_SIZE;

/// Instruction index of `ANDI t0, a0, 0x3F` (packet length clamp).
pub const KERNEL_CLAMP_INSN_IDX: usize = 2;
/// Instruction index of `LUI t3, 0x1000_0000` (authorized UART0 base).
pub const KERNEL_UART_BASE_INSN_IDX: usize = 22;

/// Expected serial output emitted by `verified_uart_packet_kernel`.
pub const EXPECTED_KERNEL_UART_OUTPUT: &[u8] = b"VM_PCBM_OK\n";

/// Canonical `.pcbm` v1 header specification for `verified_uart_packet_kernel`.
pub const fn verified_uart_packet_kernel_spec() -> PcbmSpec {
    PcbmSpec {
        isa_id: ISA_RV64GC,
        entry_offset: 0,
        wcet_cycles: 256,
        cap_flags: CAP_UART_MMIO | CAP_WX_STRICT,
        arena_base: UMODE_ARENA_BASE,
        arena_size: UMODE_ARENA_SIZE,
        mmio_base: UART0_MMIO_BASE,
        mmio_size: UART0_MMIO_SIZE,
    }
}

/// Assemble the real bare-metal RV64IM `verified_uart_packet_kernel` into 33 machine words:
///
/// 1. Clamps untrusted packet length `a0` into `[0, 63]` via `ANDI` and writes to the
///    tail of the static Arena (`0x8003_FFC0..=0x8003_FFFF`).
/// 2. Explicitly bounds-checks secondary header index `a1 < 128` via `BGEU` before
///    writing into `Arena[0x200 + a1]`.
/// 3. Stages `"VM_PCBM_OK\n"` into `Arena[0x100..0x10B]` and streams it byte-by-byte
///    to authorized NS16550A UART0 MMIO (`0x1000_0000`) via a statically bounded loop.
/// 4. Cleanly exits U-mode via authorized `ECALL` (`a7 = 93`, `a0 = 0`).
pub const fn verified_uart_packet_kernel_words() -> [u32; KERNEL_INSN_COUNT] {
    use Instruction::*;
    use reg::*;

    let insns: [Instruction; KERNEL_INSN_COUNT] = [
        // [0..1] Materialize 64-bit unsigned Arena base t1 = 0x0000_0000_8003_0000
        Lui { rd: T1, imm: 0x4001_8000 },
        Slli { rd: T1, rs1: T1, shamt: 1 },

        // [2] Clamp untrusted packet payload length a0 -> t0 in [0, 63]
        Andi { rd: T0, rs1: A0, imm: 0x3F },

        // [3..7] Store clamped payload byte at Arena[0xFFC0 + t0] in [0x8003_FFC0, 0x8003_FFFF]
        Lui { rd: T2, imm: 0x0001_0000 },
        Addi { rd: T2, rs1: T2, imm: -64 },
        Add { rd: T2, rs1: T1, rs2: T2 },
        Add { rd: T2, rs1: T2, rs2: T0 },
        Sb { rs1: T2, rs2: T0, imm: 0 },

        // [8..11] Explicit BGEU bounds-check on untrusted header index a1 < 128
        Addi { rd: T6, rs1: ZERO, imm: 128 },
        Bgeu { rs1: A1, rs2: T6, imm: 12 }, // if a1 >= 128 skip to [12]
        Add { rd: T2, rs1: T1, rs2: A1 },
        Sb { rs1: T2, rs2: T0, imm: 0x200 },

        // [12..21] Stage "VM_PCBM_OK\n" into Arena[0x100..0x10C]
        Addi { rd: S0, rs1: T1, imm: 0x100 },
        Lui { rd: T6, imm: 0x505F_5000 },
        Addi { rd: T6, rs1: T6, imm: -682 }, // 0x505F_4D56 = "VM_P"
        Sw { rs1: S0, rs2: T6, imm: 0 },
        Lui { rd: T6, imm: 0x5F4D_4000 },
        Addi { rd: T6, rs1: T6, imm: 0x243 }, // 0x5F4D_4243 = "CBM_"
        Sw { rs1: S0, rs2: T6, imm: 4 },
        Lui { rd: T6, imm: 0x000A_5000 },
        Addi { rd: T6, rs1: T6, imm: -1201 }, // 0x000A_4B4F = "OK\n\0"
        Sw { rs1: S0, rs2: T6, imm: 8 },

        // [22..24] Authorized UART0 base + counted loop setup (i = 0..11)
        Lui { rd: T3, imm: 0x1000_0000 },
        Addi { rd: T4, rs1: ZERO, imm: 0 },
        Addi { rd: T5, rs1: ZERO, imm: 11 },

        // [25..29] Bounded UART TX loop (exact 11 iterations)
        Add { rd: T2, rs1: S0, rs2: T4 },
        Lbu { rd: T6, rs1: T2, imm: 0 },
        Sb { rs1: T3, rs2: T6, imm: 0 },
        Addi { rd: T4, rs1: T4, imm: 1 },
        Bltu { rs1: T4, rs2: T5, imm: -16 }, // branch back to [25]

        // [30..32] Clean authorized U-mode ECALL termination
        Addi { rd: A7, rs1: ZERO, imm: PCBM_ECALL_EXIT as i32 },
        Addi { rd: A0, rs1: ZERO, imm: 0 },
        Ecall,
    ];

    let mut words = [0u32; KERNEL_INSN_COUNT];
    let mut i = 0;
    while i < KERNEL_INSN_COUNT {
        words[i] = encode_const(insns[i]);
        i += 1;
    }
    words
}

/// Encode `verified_uart_packet_kernel` as raw little-endian machine-code bytes.
pub const fn verified_uart_packet_kernel_text() -> [u8; KERNEL_TEXT_SIZE] {
    let words = verified_uart_packet_kernel_words();
    let mut out = [0u8; KERNEL_TEXT_SIZE];
    let mut i = 0;
    while i < KERNEL_INSN_COUNT {
        let le = words[i].to_le_bytes();
        out[i * 4] = le[0];
        out[i * 4 + 1] = le[1];
        out[i * 4 + 2] = le[2];
        out[i * 4 + 3] = le[3];
        i += 1;
    }
    out
}

/// Build the complete canonical `.pcbm` v1 binary for `verified_uart_packet_kernel`
/// at compile time (`const fn`), complete with valid IEEE 802.3 Header & Payload CRC32s.
pub const fn verified_uart_packet_kernel_pcbm() -> [u8; KERNEL_PCBM_SIZE] {
    let text = verified_uart_packet_kernel_text();
    let header = PcbmHeader::build_const(verified_uart_packet_kernel_spec(), &text, &[]);
    let hdr_bytes = header.to_le_bytes();

    let mut out = [0u8; KERNEL_PCBM_SIZE];
    let mut i = 0;
    while i < PCBM_HEADER_SIZE {
        out[i] = hdr_bytes[i];
        i += 1;
    }
    let mut j = 0;
    while j < KERNEL_TEXT_SIZE {
        out[PCBM_HEADER_SIZE + j] = text[j];
        j += 1;
    }
    out
}

/// Build the canonical 66-byte `VMP1` proof container binding `verified_uart_packet_kernel`'s
/// `.text` CRC32, `.pcbm` header-prefix CRC32, 19-byte Stage-0 VCG packed CNF, and 11-byte
/// binary `LRAT` proof at compile time (`const fn`).
pub const fn verified_uart_packet_kernel_vmp_proof() -> [u8; KERNEL_VMP_PROOF_SIZE] {
    let text = verified_uart_packet_kernel_text();
    let dummy_proof = [0u8; KERNEL_VMP_PROOF_SIZE];
    let pre_hdr = PcbmHeader::build_const(verified_uart_packet_kernel_spec(), &text, &dummy_proof);
    let pre_hdr_bytes = pre_hdr.to_le_bytes();

    let mut hdr_prefix = [0u8; PCBM_HEADER_CRC_LEN];
    let mut k = 0;
    while k < PCBM_HEADER_CRC_LEN {
        hdr_prefix[k] = pre_hdr_bytes[k];
        k += 1;
    }
    let text_crc = crc32_ieee(&text);
    let hdr_crc = crc32_ieee(&hdr_prefix);

    let mut vmp = [0u8; KERNEL_VMP_PROOF_SIZE];
    // [0..4] magic "VMP1", [4..6] version = 1, [6..8] flags = 0
    vmp[0] = b'V';
    vmp[1] = b'M';
    vmp[2] = b'P';
    vmp[3] = b'1';
    vmp[4] = 1;
    vmp[5] = 0;
    vmp[6] = 0;
    vmp[7] = 0;

    let nv = STAGE0_VCG_NUM_VARS.to_le_bytes();
    let nc = STAGE0_VCG_NUM_CLAUSES.to_le_bytes();
    let cl = (STAGE0_VCG_PACKED_CNF_LEN as u32).to_le_bytes();
    let ll = (STAGE0_VCG_CANONICAL_LRAT.len() as u32).to_le_bytes();
    let tc = text_crc.to_le_bytes();
    let hc = hdr_crc.to_le_bytes();

    let mut i = 0;
    while i < 4 {
        vmp[8 + i] = nv[i];
        vmp[12 + i] = nc[i];
        vmp[16 + i] = cl[i];
        vmp[20 + i] = ll[i];
        vmp[24 + i] = tc[i];
        vmp[28 + i] = hc[i];
        i += 1;
    }

    let mut c = 0;
    while c < STAGE0_VCG_PACKED_CNF_LEN {
        vmp[36 + c] = STAGE0_VCG_CANONICAL_PACKED_CNF[c];
        c += 1;
    }
    let mut l = 0;
    while l < STAGE0_VCG_CANONICAL_LRAT.len() {
        vmp[36 + STAGE0_VCG_PACKED_CNF_LEN + l] = STAGE0_VCG_CANONICAL_LRAT[l];
        l += 1;
    }

    let mut head32 = [0u8; 32];
    let mut h = 0;
    while h < 32 {
        head32[h] = vmp[h];
        h += 1;
    }
    let mut body = [0u8; STAGE0_VCG_PACKED_CNF_LEN + 11];
    let mut b = 0;
    while b < body.len() {
        body[b] = vmp[36 + b];
        b += 1;
    }
    let container_crc = crc32_ieee_two(&head32, &body).to_le_bytes();
    vmp[32] = container_crc[0];
    vmp[33] = container_crc[1];
    vmp[34] = container_crc[2];
    vmp[35] = container_crc[3];
    vmp
}

/// Build the complete proof-carrying `.pcbm` v1 bundle (`270` bytes: `72 B` header +
/// `132 B` RV64IM `.text` + `66 B` VCG-bound `VMP1` `LRAT` `.proof`) at compile time.
pub const fn verified_uart_packet_kernel_vmp_pcbm() -> [u8; KERNEL_VMP_PCBM_SIZE] {
    let text = verified_uart_packet_kernel_text();
    let proof = verified_uart_packet_kernel_vmp_proof();
    let header = PcbmHeader::build_const(verified_uart_packet_kernel_spec(), &text, &proof);
    let hdr_bytes = header.to_le_bytes();

    let mut out = [0u8; KERNEL_VMP_PCBM_SIZE];
    let mut i = 0;
    while i < PCBM_HEADER_SIZE {
        out[i] = hdr_bytes[i];
        i += 1;
    }
    let mut j = 0;
    while j < KERNEL_TEXT_SIZE {
        out[PCBM_HEADER_SIZE + j] = text[j];
        j += 1;
    }
    let mut p = 0;
    while p < KERNEL_VMP_PROOF_SIZE {
        out[PCBM_HEADER_SIZE + KERNEL_TEXT_SIZE + p] = proof[p];
        p += 1;
    }
    out
}
