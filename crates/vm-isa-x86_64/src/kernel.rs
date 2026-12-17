#![forbid(unsafe_code)]

//! Built-in verified bare-metal x86-64 constant-time DMA/VMX micro-kernel `.pcbm` v1 payload
//! and canonical 4KB `EPT` + `VT-d` memory map.
//!
//! 100% `#![no_std]` and `const fn`-compatible so Stage-0 VMX monitors embed the exact
//! `.pcbm` v1 binary proved by `vm-isa-x86_64::verify` and `vm-isa-x86_64::stage0_vcg`.

#[cfg(any(feature = "std", test))]
extern crate std;

use vm_pcbm_format::{
    CAP_DMA_ENABLED, CAP_IOMMU_LOCKED, CAP_UART_MMIO, CAP_WX_STRICT, ISA_X86_64,
    PCBM_HEADER_CRC_LEN, PCBM_HEADER_SIZE, PcbmHeader, PcbmSpec, crc32_ieee, crc32_ieee_two,
};

use crate::decode::{Cond, Instruction, encode_const, reg};
use crate::stage0_vcg::{
    STAGE0_VCG_CANONICAL_LRAT, STAGE0_VCG_CANONICAL_PACKED_CNF, STAGE0_VCG_NUM_CLAUSES,
    STAGE0_VCG_NUM_VARS, STAGE0_VCG_PACKED_CNF_LEN,
};

/// Stage-0 VMX-Root Monitor RAM physical base (`0x2000_0000`, 64 KiB, unmapped in EPT & VT-d).
pub const STAGE0_VMX_MONITOR_BASE: u64 = 0x2000_0000;
/// Stage-0 VMX-Root Monitor RAM size (64 KiB).
pub const STAGE0_VMX_MONITOR_SIZE: u64 = 0x0001_0000;

/// Isolated VMX guest code window physical base (`16 × 4KB` EPT pages, `R|X`, W^X locked).
pub const GUEST_CODE_BASE: u64 = 0x2002_0000;
/// Isolated VMX guest code window size (64 KiB).
pub const GUEST_CODE_SIZE: u64 = 0x0001_0000;

/// Isolated VMX guest data Arena physical base (`16 × 4KB` EPT pages, `R|W`, `X=0`, W^X locked).
pub const GUEST_ARENA_BASE: u64 = 0x2003_0000;
/// Isolated VMX guest data Arena size (64 KiB).
pub const GUEST_ARENA_SIZE: u64 = 0x0001_0000;

/// Locked Intel `VT-d` SLPT DMA aperture (`8 × 4KB` locked DMA pages inside the guest Arena).
pub const VTD_DMA_BASE: u64 = 0x2003_8000;
/// Locked Intel `VT-d` SLPT DMA aperture size (32 KiB).
pub const VTD_DMA_SIZE: u64 = 0x0000_8000;

/// Authorized MMIO console & DMA doorbell aperture (`1 × 4KB` EPT page, `UC`, `R|W`, `X=0`).
pub const UART_MMIO_BASE: u64 = 0xFEE0_0000;
/// Authorized MMIO aperture size (4 KiB).
pub const UART_MMIO_SIZE: u64 = 0x0000_1000;
/// MMIO offset of the VT-d DMA submission doorbell register inside [`UART_MMIO_BASE`].
pub const DMA_DOORBELL_OFFSET: u64 = 0x0010;

/// Unauthorized LAPIC / VT-d root register MMIO window used by adversarial mutant tests.
pub const ROGUE_MMIO_BASE: u64 = 0xFEE1_0000;

/// Canonical guest `VMCALL` exit syscall ID loaded into `RAX` (matches RV64 `a7 = 93` & ARM64 `x8 = 93`).
pub const PCBM_VMCALL_EXIT_SYSCALL: u64 = 93;

/// Number of real x86-64 instructions in [`verified_x86_64_dma_vmx_kernel_insns`].
pub const KERNEL_INSN_COUNT: usize = 53;

/// Exact 4-byte-aligned `.text` byte size (`316` bytes: `313` instruction bytes + `3` NOP padding bytes).
pub const KERNEL_TEXT_SIZE: usize = 316;

/// Total encoded byte size of the bare `.pcbm` v1 bundle (`72 + 316 = 388` bytes).
pub const KERNEL_PCBM_SIZE: usize = PCBM_HEADER_SIZE + KERNEL_TEXT_SIZE;

/// Byte size of the canonical VCG-bound `VMP1` proof container (`36 + 19 + 11 = 66` bytes).
pub const KERNEL_VMP_PROOF_SIZE: usize = 36 + STAGE0_VCG_PACKED_CNF_LEN + 11;

/// Total encoded byte size of the VCG+LRAT proof-carrying `.pcbm` v1 bundle (`72 + 316 + 66 = 454` bytes).
pub const KERNEL_VMP_PCBM_SIZE: usize =
    PCBM_HEADER_SIZE + KERNEL_TEXT_SIZE + KERNEL_VMP_PROOF_SIZE;

// Canonical instruction indices for deterministic mutant synthesis tests:
/// Index of `CMOVA R9, R8` (constant-time secret clamp).
pub const KERNEL_CMOV_INSN_IDX: usize = 3;
/// Index of `AND R11, 0x3F` (untrusted index clamp).
pub const KERNEL_CLAMP_INSN_IDX: usize = 7;
/// Index of `LFENCE` immediately following `JAE` bounds check.
pub const KERNEL_LFENCE_BOUNDS_INSN_IDX: usize = 10;
/// Index of `LFENCE` immediately following untrusted `LOAD64` DMA descriptor read.
pub const KERNEL_LFENCE_LOAD_INSN_IDX: usize = 13;
/// Index of `MOV R14, VTD_DMA_BASE + 0x100` (VT-d DMA buffer GPA).
pub const KERNEL_DMA_GPA_INSN_IDX: usize = 22;
/// Index of `MOV RDX, UART_MMIO_BASE` (authorized MMIO console/doorbell base).
pub const KERNEL_MMIO_BASE_INSN_IDX: usize = 26;
/// Index of `MFENCE` before VT-d DMA doorbell `STORE32`.
pub const KERNEL_MFENCE_DMA_INSN_IDX: usize = 27;

/// Expected serial output emitted by `verified_x86_64_dma_vmx_kernel`.
pub const EXPECTED_KERNEL_UART_OUTPUT: &[u8] = b"VM_PCBM_OK\n";

/// Canonical `.pcbm` v1 header specification for `verified_x86_64_dma_vmx_kernel`.
pub const fn verified_x86_64_dma_vmx_kernel_spec() -> PcbmSpec {
    PcbmSpec {
        isa_id: ISA_X86_64,
        entry_offset: 0,
        wcet_cycles: 256,
        cap_flags: CAP_IOMMU_LOCKED | CAP_DMA_ENABLED | CAP_UART_MMIO | CAP_WX_STRICT,
        arena_base: GUEST_ARENA_BASE,
        arena_size: GUEST_ARENA_SIZE,
        mmio_base: UART_MMIO_BASE,
        mmio_size: UART_MMIO_SIZE,
    }
}

/// Canonical instruction stream of `verified_x86_64_dma_vmx_kernel` (53 x86-64 instructions):
///
/// 1. Branchless constant-time secret clamping on `RDI` via `CMP` + `CMOVA` + `XOR` (zero secret `Jcc`).
/// 2. Untrusted `RSI` clamp + bounds check (`JAE`) + Spectre-v1 `LFENCE` + `VT-d` DMA descriptor
///    `LOAD64` + post-load `LFENCE` + bounded Arena write + fixed-address secret write (`Arena[0x200]`).
/// 3. Stages bounded `VT-d` DMA descriptor `(0x2003_8100, 64)` inside locked `VT-d` SLPT, issues
///    `MFENCE`, and rings DMA doorbell (`UART_MMIO_BASE + 0x10`).
/// 4. Stages `"VM_PCBM_OK\n"` and transmits 11 bytes via a Spectre-v1 `LFENCE`-hardened counted loop.
/// 5. Executes `MFENCE`, scrubs secret `RDI` (`XOR RDI, RDI`), and exits via `VMCALL` (`RAX = 93`).
pub const fn verified_x86_64_dma_vmx_kernel_insns() -> [Instruction; KERNEL_INSN_COUNT] {
    use Instruction::*;
    use reg::*;

    let mut insns = [
        // [0..4] Constant-time branchless secret clamp on RDI via CMOVA (zero secret Jcc!)
        MovImm32 { dst: R8, imm: 0xFF },
        MovReg { dst: R9, src: RDI },
        CmpReg { lhs: R9, rhs: R8 },
        Cmov { cond: Cond::A, dst: R9, src: R8 },
        XorImm { dst: R9, imm: 0x5A },

        // [5..10] Untrusted index RSI clamp + bounds check + mandatory Spectre-v1 LFENCE
        MovImm64 { dst: R10, imm: GUEST_ARENA_BASE },
        MovReg { dst: R11, src: RSI },
        AndImm { dst: R11, imm: 0x3F },
        CmpImm { lhs: R11, imm: 64 },
        JccRel32 { cond: Cond::Ae, rel: 0 }, // patched below -> [19]
        Lfence,

        // [11..18] Read untrusted VT-d DMA descriptor + mandatory post-load LFENCE + bounded Arena store
        MovImm64 { dst: R12, imm: VTD_DMA_BASE },
        Load64 { dst: R13, base: R12, disp: 0 },
        Lfence,
        AndImm { dst: R13, imm: 0x3F },
        MovReg { dst: R14, src: R10 },
        AddImm { dst: R14, imm: 0x1000 },
        AddReg { dst: R14, src: R11 },
        Store8 { base: R14, disp: 0, src: R11 },

        // [19..20] Taken target of JAE: Spectre-v1 LFENCE + constant-time fixed-address blinded store
        Lfence,
        Store8 { base: R10, disp: 0x200, src: R9 },

        // [21..29] Stage bounded VT-d DMA descriptor (0x2003_8100, 64B) + MFENCE + DMA doorbell
        MovImm64 { dst: R12, imm: VTD_DMA_BASE },
        MovImm64 { dst: R14, imm: VTD_DMA_BASE + 0x100 },
        Store64 { base: R12, disp: 0x10, src: R14 },
        MovImm32 { dst: R15, imm: 64 },
        Store64 { base: R12, disp: 0x18, src: R15 },
        MovImm64 { dst: RDX, imm: UART_MMIO_BASE },
        Mfence,
        MovImm32 { dst: RAX, imm: 1 },
        Store32 { base: RDX, disp: DMA_DOORBELL_OFFSET as i32, src: RAX },

        // [30..39] Stage "VM_PCBM_OK\n" in Arena[0x100..0x10B] + counted loop setup (i = 0..11)
        MovReg { dst: RBP, src: R10 },
        AddImm { dst: RBP, imm: 0x100 },
        MovImm32 { dst: RAX, imm: 0x505F_4D56 },
        Store32 { base: RBP, disp: 0, src: RAX },
        MovImm32 { dst: RAX, imm: 0x5F4D_4243 },
        Store32 { base: RBP, disp: 4, src: RAX },
        MovImm32 { dst: RAX, imm: 0x000A_4B4F },
        Store32 { base: RBP, disp: 8, src: RAX },
        MovImm32 { dst: RCX, imm: 0 },
        MovImm32 { dst: RBX, imm: 11 },

        // [40..48] Spectre-v1 LFENCE-hardened counted UART TX loop (exact 11 iterations)
        Lfence,
        MovReg { dst: R14, src: RBP },
        AddReg { dst: R14, src: RCX },
        Load8 { dst: RAX, base: R14, disp: 0 },
        Lfence,
        Store8 { base: RDX, disp: 0, src: RAX },
        AddImm { dst: RCX, imm: 1 },
        CmpReg { lhs: RCX, rhs: RBX },
        JccRel32 { cond: Cond::B, rel: 0 }, // patched below -> [40]

        // [49..52] Domain-boundary MFENCE + secret RDI scrub + clean authorized VMCALL exit
        Mfence,
        XorReg { dst: RDI, src: RDI },
        MovImm32 { dst: RAX, imm: PCBM_VMCALL_EXIT_SYSCALL as i32 },
        Vmcall,
    ];

    // Compute exact byte offsets in `const fn` so relative branch displacements are guaranteed exact!
    let mut offsets = [0usize; KERNEL_INSN_COUNT + 1];
    let mut i = 0;
    while i < KERNEL_INSN_COUNT {
        let enc = encode_const(insns[i]);
        offsets[i + 1] = offsets[i] + (enc.len as usize);
        i += 1;
    }

    // Patch [9] JAE -> [19]
    let rel_jae = (offsets[19] as i64 - offsets[10] as i64) as i32;
    insns[9] = JccRel32 {
        cond: Cond::Ae,
        rel: rel_jae,
    };

    // Patch [48] JB -> [40]
    let rel_jb = (offsets[40] as i64 - offsets[49] as i64) as i32;
    insns[48] = JccRel32 {
        cond: Cond::B,
        rel: rel_jb,
    };

    insns
}

/// Assemble an instruction slice into 4-byte-aligned x86-64 `.text` bytes (`NOP`-padded).
#[cfg(any(feature = "std", test))]
pub fn assemble_x86_64_text(insns: &[Instruction]) -> std::vec::Vec<u8> {
    let mut out = std::vec::Vec::with_capacity(insns.len() * 8);
    for &inst in insns {
        let enc = encode_const(inst);
        out.extend_from_slice(enc.as_slice());
    }
    while (out.len() & 3) != 0 {
        out.push(0x90); // NOP padding for 4-byte .pcbm v1 alignment
    }
    out
}

/// Encode `verified_x86_64_dma_vmx_kernel` as raw 4-byte-aligned x86-64 `.text` bytes (`const fn`).
pub const fn verified_x86_64_dma_vmx_kernel_text() -> [u8; KERNEL_TEXT_SIZE] {
    let insns = verified_x86_64_dma_vmx_kernel_insns();
    let mut out = [0x90u8; KERNEL_TEXT_SIZE]; // Pre-filled with NOP (0x90) for alignment padding
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < KERNEL_INSN_COUNT {
        let enc = encode_const(insns[i]);
        let mut j = 0usize;
        while j < (enc.len as usize) {
            out[pos] = enc.bytes[j];
            pos += 1;
            j += 1;
        }
        i += 1;
    }
    assert!(pos <= KERNEL_TEXT_SIZE && KERNEL_TEXT_SIZE - pos < 4);
    out
}

/// Build the bare `.pcbm` v1 binary for `verified_x86_64_dma_vmx_kernel` at compile time (`const fn`).
pub const fn verified_x86_64_dma_vmx_kernel_pcbm() -> [u8; KERNEL_PCBM_SIZE] {
    let text = verified_x86_64_dma_vmx_kernel_text();
    let header = PcbmHeader::build_const(verified_x86_64_dma_vmx_kernel_spec(), &text, &[]);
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

/// Build the canonical 66-byte `VMP1` proof container binding `verified_x86_64_dma_vmx_kernel`'s
/// `.text` CRC32, `.pcbm` header-prefix CRC32, 19-byte Stage-0 VCG packed CNF, and 11-byte
/// binary `LRAT` proof at compile time (`const fn`).
pub const fn verified_x86_64_dma_vmx_kernel_vmp_proof() -> [u8; KERNEL_VMP_PROOF_SIZE] {
    let text = verified_x86_64_dma_vmx_kernel_text();
    let dummy_proof = [0u8; KERNEL_VMP_PROOF_SIZE];
    let pre_hdr =
        PcbmHeader::build_const(verified_x86_64_dma_vmx_kernel_spec(), &text, &dummy_proof);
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

/// Build the complete proof-carrying x86-64 `.pcbm` v1 bundle (`454` bytes: `72 B` header +
/// `316 B` x86-64 `.text` + `66 B` VCG-bound `VMP1` `LRAT` `.proof`) at compile time (`const fn`).
pub const fn verified_x86_64_dma_vmx_kernel_vmp_pcbm() -> [u8; KERNEL_VMP_PCBM_SIZE] {
    let text = verified_x86_64_dma_vmx_kernel_text();
    let proof = verified_x86_64_dma_vmx_kernel_vmp_proof();
    let header = PcbmHeader::build_const(verified_x86_64_dma_vmx_kernel_spec(), &text, &proof);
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
    use crate::stage0_vcg::emit_x86_64_stage0_vcg_packed_cnf;
    use stage0_lrat_check::vmp::{
        VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf,
    };
    use vm_pcbm_format::PcbmBundle;

    #[test]
    fn embedded_x86_64_vmp_pcbm_passes_stage0_vcg_and_rejects_dummy_cnf_forgery() {
        let raw = verified_x86_64_dma_vmx_kernel_vmp_pcbm();
        let bundle = PcbmBundle::parse(&raw).expect("canonical x86_64 VMP .pcbm must parse");
        assert_eq!(bundle.header.isa_id, ISA_X86_64);
        assert_eq!(bundle.text.len(), KERNEL_TEXT_SIZE);
        assert_eq!(bundle.proof.len(), KERNEL_VMP_PROOF_SIZE);

        let mut expected_cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
        let (num_vars, num_clauses, cnf_len) = emit_x86_64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            &mut expected_cnf,
        )
        .expect("Stage-0 x86_64 VCG must discharge all 6 kernel invariants");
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
        .expect("embedded x86_64 VMP1 proof must pass Stage-0 VCG-bound LRAT gate");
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
        .expect("encode forged x86_64 VMP1");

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
