#![forbid(unsafe_code)]

//! Built-in verified bare-metal AArch64 (`A64`) EL0 payload kernel and canonical EL2/Stage-2 map.
//!
//! 100% `#![no_std]` and `const fn`-compatible so bare-metal ARM64 / Apple Silicon `EL2`
//! Stage-0 monitors embed the exact `.pcbm` v1 binary proved by `vm-isa-aarch64::verify`
//! and `vm-isa-aarch64::stage0_vcg` with zero drift.

use vm_pcbm_format::{
    CAP_UART_MMIO, CAP_WX_STRICT, ISA_AARCH64, PCBM_HEADER_CRC_LEN, PCBM_HEADER_SIZE, PcbmHeader,
    PcbmSpec, crc32_ieee, crc32_ieee_two,
};

use crate::decode::{Cond, Instruction, encode_const, reg};
use crate::stage0_vcg::{
    STAGE0_VCG_CANONICAL_LRAT, STAGE0_VCG_CANONICAL_PACKED_CNF, STAGE0_VCG_NUM_CLAUSES,
    STAGE0_VCG_NUM_VARS, STAGE0_VCG_PACKED_CNF_LEN,
};

/// Stage-0 EL2 Monitor RAM physical base address (QEMU `virt` AArch64 DRAM base).
pub const STAGE0_EL2_MONITOR_BASE: u64 = 0x4000_0000;
/// Stage-0 EL2 Monitor RAM window size (64 KiB, EL2 exclusive, unmapped in `VTTBR_EL2`).
pub const STAGE0_EL2_MONITOR_SIZE: u64 = 0x0001_0000;

/// Isolated EL0 code window physical base (`R|X`, Stage-2 W^X locked).
pub const EL0_CODE_BASE: u64 = 0x4002_0000;
/// Isolated EL0 code window size (64 KiB).
pub const EL0_CODE_SIZE: u64 = 0x0001_0000;

/// Isolated EL0 static Arena physical base (`R|W`, Stage-2 W^X locked, `XN=1`).
pub const EL0_ARENA_BASE: u64 = 0x4003_0000;
/// Isolated EL0 static Arena size (64 KiB).
pub const EL0_ARENA_SIZE: u64 = 0x0001_0000;

/// Authorized ARM PL011 UART0 MMIO base address (`R|W`, Device-nGnRnE, `XN=1`).
pub const UART0_PL011_BASE: u64 = 0x0900_0000;
/// Authorized ARM PL011 UART0 MMIO window size (4 KiB).
pub const UART0_PL011_SIZE: u64 = 0x0000_1000;

/// Unauthorized PMIC/SMC MMIO physical address used by adversarial mutant tests.
pub const ROGUE_PMIC_MMIO_BASE: u64 = 0x0901_0000;

/// Canonical EL0 exit syscall ID loaded into `x8` prior to `SVC #0` (matches RV64 `a7 = 93`).
pub const PCBM_SVC_EXIT_SYSCALL: u64 = 93;

/// Number of 32-bit A64 instructions in [`verified_aarch64_uart_kernel_words`].
pub const KERNEL_INSN_COUNT: usize = 35;
/// Byte size of the verified A64 `.text` section (`140` bytes).
pub const KERNEL_TEXT_SIZE: usize = KERNEL_INSN_COUNT * 4;
/// Total encoded byte size of the bare `.pcbm` v1 bundle (`72 + 140 = 212` bytes).
pub const KERNEL_PCBM_SIZE: usize = PCBM_HEADER_SIZE + KERNEL_TEXT_SIZE;
/// Byte size of the canonical VCG-bound `VMP1` proof container (`36 + 19 + 11 = 66` bytes).
pub const KERNEL_VMP_PROOF_SIZE: usize = 36 + STAGE0_VCG_PACKED_CNF_LEN + 11;
/// Total encoded byte size of the VCG+LRAT proof-carrying `.pcbm` v1 bundle (`72 + 140 + 66 = 278` bytes).
pub const KERNEL_VMP_PCBM_SIZE: usize =
    PCBM_HEADER_SIZE + KERNEL_TEXT_SIZE + KERNEL_VMP_PROOF_SIZE;

/// Instruction index of `AND x10, x0, #0x3F` (packet length clamp).
pub const KERNEL_CLAMP_INSN_IDX: usize = 1;
/// Instruction index of `MOVZ x12, #0x0900, LSL #16` (authorized PL011 UART0 base).
pub const KERNEL_UART_BASE_INSN_IDX: usize = 22;

/// Expected serial output emitted by `verified_aarch64_uart_kernel`.
pub const EXPECTED_KERNEL_UART_OUTPUT: &[u8] = b"VM_PCBM_OK\n";

/// Canonical `.pcbm` v1 header specification for `verified_aarch64_uart_kernel`.
pub const fn verified_aarch64_uart_kernel_spec() -> PcbmSpec {
    PcbmSpec {
        isa_id: ISA_AARCH64,
        entry_offset: 0,
        wcet_cycles: 256,
        cap_flags: CAP_UART_MMIO | CAP_WX_STRICT,
        arena_base: EL0_ARENA_BASE,
        arena_size: EL0_ARENA_SIZE,
        mmio_base: UART0_PL011_BASE,
        mmio_size: UART0_PL011_SIZE,
    }
}

/// Assemble the real bare-metal ARMv8-A (`A64`) `verified_aarch64_uart_kernel` into 35 words:
///
/// 1. Clamps untrusted packet length `x0` into `[0, 63]` via `AND` + `CSDB` speculation barrier
///    and writes to the tail of the Stage-2 Arena (`0x4003_FFC0..=0x4003_FFFF`).
/// 2. Explicitly bounds-checks secondary header index `x1 < 128` via `CMP`/`B.HS` + `CSDB`
///    before writing into `Arena[0x200 + x1]`.
/// 3. Stages `"VM_PCBM_OK\n"` into `Arena[0x100..0x10B]` and streams it byte-by-byte to
///    authorized PL011 UART0 MMIO (`0x0900_0000`) via a statically counted 11-iteration loop.
/// 4. Executes `DSB SY` and cleanly exits EL0 via authorized `SVC #0` (`x8 = 93`, `x0 = 0`).
pub const fn verified_aarch64_uart_kernel_words() -> [u32; KERNEL_INSN_COUNT] {
    use Instruction::*;
    use reg::*;

    let insns: [Instruction; KERNEL_INSN_COUNT] = [
        // [0] Materialize 64-bit unsigned Arena base x9 = 0x0000_0000_4003_0000
        Movz { rd: X9, imm16: 0x4003, hw: 1 },

        // [1..2] Clamp untrusted packet payload length x0 -> x10 in [0, 63] + CSDB barrier
        AndImm { rd: X10, rn: X0, imm: 0x3F },
        Csdb,

        // [3..6] Store clamped payload byte at Arena[0xFFC0 + x10] in [0x4003_FFC0, 0x4003_FFFF]
        Movz { rd: X11, imm16: 0xFFC0, hw: 0 },
        AddReg { rd: X11, rn: X9, rm: X11 },
        AddReg { rd: X11, rn: X11, rm: X10 },
        Strb { rt: X10, rn: X11, offset: 0 },

        // [7..11] Explicit unsigned bounds-check on untrusted header index x1 < 128
        SubsImm { rd: XZR, rn: X1, imm12: 128, shift12: false },
        BCond { cond: Cond::Cs, imm19: 16 }, // if x1 >=u 128 skip to [12]
        Csdb,
        AddReg { rd: X11, rn: X9, rm: X1 },
        Strb { rt: X10, rn: X11, offset: 0x200 },

        // [12..21] Stage "VM_PCBM_OK\n" into Arena[0x100..0x10C]
        AddImm { rd: X19, rn: X9, imm12: 0x100, shift12: false },
        Movz { rd: X15, imm16: 0x4D56, hw: 0 },
        Movk { rd: X15, imm16: 0x505F, hw: 1 }, // 0x505F_4D56 = "VM_P"
        Strw { rt: X15, rn: X19, offset: 0 },
        Movz { rd: X15, imm16: 0x4243, hw: 0 },
        Movk { rd: X15, imm16: 0x5F4D, hw: 1 }, // 0x5F4D_4243 = "CBM_"
        Strw { rt: X15, rn: X19, offset: 4 },
        Movz { rd: X15, imm16: 0x4B4F, hw: 0 },
        Movk { rd: X15, imm16: 0x000A, hw: 1 }, // 0x000A_4B4F = "OK\n\0"
        Strw { rt: X15, rn: X19, offset: 8 },

        // [22..24] Authorized PL011 UART0 base (0x0900_0000) + counted loop setup (i = 0..11)
        Movz { rd: X12, imm16: 0x0900, hw: 1 },
        Movz { rd: X13, imm16: 0, hw: 0 },
        Movz { rd: X14, imm16: 11, hw: 0 },

        // [25..30] Bounded UART TX loop (exact 11 iterations)
        AddReg { rd: X11, rn: X19, rm: X13 },
        Ldrb { rt: X15, rn: X11, offset: 0 },
        Strb { rt: X15, rn: X12, offset: 0 },
        AddImm { rd: X13, rn: X13, imm12: 1, shift12: false },
        SubsReg { rd: XZR, rn: X13, rm: X14 },
        BCond { cond: Cond::Cc, imm19: -20 }, // B.LO back to [25]

        // [31..34] Domain-boundary DSB SY + clean authorized EL0 SVC termination
        DsbSy,
        Movz { rd: X8, imm16: PCBM_SVC_EXIT_SYSCALL as u16, hw: 0 },
        Movz { rd: X0, imm16: 0, hw: 0 },
        Svc { imm16: 0 },
    ];

    let mut words = [0u32; KERNEL_INSN_COUNT];
    let mut i = 0;
    while i < KERNEL_INSN_COUNT {
        words[i] = encode_const(insns[i]);
        i += 1;
    }
    words
}

/// Encode `verified_aarch64_uart_kernel` as raw little-endian A64 machine-code bytes.
pub const fn verified_aarch64_uart_kernel_text() -> [u8; KERNEL_TEXT_SIZE] {
    let words = verified_aarch64_uart_kernel_words();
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

/// Build the bare `.pcbm` v1 binary for `verified_aarch64_uart_kernel` at compile time (`const fn`).
pub const fn verified_aarch64_uart_kernel_pcbm() -> [u8; KERNEL_PCBM_SIZE] {
    let text = verified_aarch64_uart_kernel_text();
    let header = PcbmHeader::build_const(verified_aarch64_uart_kernel_spec(), &text, &[]);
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

/// Build the canonical 66-byte `VMP1` proof container binding `verified_aarch64_uart_kernel`'s
/// `.text` CRC32, `.pcbm` header-prefix CRC32, 19-byte Stage-0 VCG packed CNF, and 11-byte
/// binary `LRAT` proof at compile time (`const fn`).
pub const fn verified_aarch64_uart_kernel_vmp_proof() -> [u8; KERNEL_VMP_PROOF_SIZE] {
    let text = verified_aarch64_uart_kernel_text();
    let dummy_proof = [0u8; KERNEL_VMP_PROOF_SIZE];
    let pre_hdr =
        PcbmHeader::build_const(verified_aarch64_uart_kernel_spec(), &text, &dummy_proof);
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

/// Build the complete proof-carrying AArch64 `.pcbm` v1 bundle (`278` bytes: `72 B` header +
/// `140 B` A64 `.text` + `66 B` VCG-bound `VMP1` `LRAT` `.proof`) at compile time (`const fn`).
pub const fn verified_aarch64_uart_kernel_vmp_pcbm() -> [u8; KERNEL_VMP_PCBM_SIZE] {
    let text = verified_aarch64_uart_kernel_text();
    let proof = verified_aarch64_uart_kernel_vmp_proof();
    let header = PcbmHeader::build_const(verified_aarch64_uart_kernel_spec(), &text, &proof);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage0_vcg::emit_aarch64_stage0_vcg_packed_cnf;
    use stage0_lrat_check::vmp::{
        VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf,
    };
    use vm_pcbm_format::PcbmBundle;

    #[test]
    fn embedded_aarch64_vmp_pcbm_passes_stage0_vcg_and_rejects_dummy_cnf_forgery() {
        let raw = verified_aarch64_uart_kernel_vmp_pcbm();
        let bundle = PcbmBundle::parse(&raw).expect("canonical AArch64 VMP .pcbm must parse");
        assert_eq!(bundle.header.isa_id, ISA_AARCH64);
        assert_eq!(bundle.text.len(), KERNEL_TEXT_SIZE);
        assert_eq!(bundle.proof.len(), KERNEL_VMP_PROOF_SIZE);

        let mut expected_cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
        let (num_vars, num_clauses, cnf_len) = emit_aarch64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            EL0_CODE_BASE,
            STAGE0_EL2_MONITOR_BASE,
            STAGE0_EL2_MONITOR_SIZE,
            &mut expected_cnf,
        )
        .expect("Stage-0 AArch64 VCG must discharge all 6 kernel invariants");
        assert_eq!((num_vars, num_clauses, cnf_len), (6, 7, 19));

        let text_crc = crc32_ieee(bundle.text);
        let hdr_crc = crc32_ieee(&raw[..PCBM_HEADER_CRC_LEN]);

        let hdr = verify_vmp_container_against_vcg_cnf(
            bundle.proof,
            text_crc,
            hdr_crc,
            num_vars,
            &expected_cnf[..cnf_len],
        )
        .expect("embedded AArch64 VMP1 proof must pass Stage-0 VCG-bound LRAT gate");
        assert_eq!(hdr.num_orig_clauses, 7);

        // Negative control: forged dummy-UNSAT CNF `[[1], [-1]]` with exact text_crc,
        // hdr_crc, and num_vars=6 MUST fail deterministically with ExpectedCnfMismatch!
        let dummy_clauses: [&[i32]; 2] = [&[1], &[-1]];
        let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
        let mut forged = [0u8; 96];
        let forged_len = encode_vmp_into(
            num_vars,
            &dummy_clauses,
            &dummy_lrat,
            text_crc,
            hdr_crc,
            &mut forged,
        )
        .expect("encode forged VMP1");

        assert_eq!(
            verify_vmp_container_against_vcg_cnf(
                &forged[..forged_len],
                text_crc,
                hdr_crc,
                num_vars,
                &expected_cnf[..cnf_len],
            ),
            Err(VmpError::ExpectedCnfMismatch)
        );
    }
}
