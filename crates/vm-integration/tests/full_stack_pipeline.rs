//! Full-Stack Cross-Track Integration Tests for Verified Metal v0.3.0:
//! 1. Real 32-bit RV64IM machine code -> `vm-isa-rv64` lifter -> `metal-smt` 64-bit `QF_BV`
//!    refutation -> real binary `.lrat` proof -> packed `.pcbm` v1 bundle -> `stage0-lrat-check`
//!    admission -> cycle-accurate locked-PMP RV64IM boot (`"VM_PCBM_OK\n"`).
//! 2. Real RV64IM machine-code binary mutant rejected statically by `verify_bundle_with_oracle`.
//! 3. Active Angluin $L^*$ peripheral learning (`AppleDcpDartOracle`, `VirtioNetOracle`,
//!    `NvmeQueueOracle`) + QEMU/`m1n1` trace import -> `.hcd` contract -> `metal-smt` 64-bit
//!    IOMMU `LRAT` verification + rogue-DMA counterexample refutation.

use vm_integration::{MetalSmtRv64Oracle, verify_hcd_iommu_contract};
use vm_isa_rv64::decode::{Instruction, encode_const};
use vm_isa_rv64::exec::{HaltReason, Rv64Emulator};
use vm_isa_rv64::kernel::{
    EXPECTED_KERNEL_UART_OUTPUT, PCBM_ECALL_EXIT, STAGE0_MONITOR_BASE,
    verified_uart_packet_kernel_pcbm, verified_uart_packet_kernel_spec,
    verified_uart_packet_kernel_text,
};
use vm_isa_rv64::verify::{VerifyConfig, verify_bundle_with_oracle};
use vm_pcbm_format::{PcbmBundle, encode_pcbm};
use vm_trace_learn::{
    AppleDcpDartOracle, LearnHcdConfig, NvmeQueueOracle, VirtioNetOracle,
    import_m1n1_hypervisor_log, import_qemu_mmio_log, learn_and_emit_hcd,
};

#[test]
fn full_stack_rv64_binary_to_metal_smt_lrat_pcbm_and_locked_pmp_boot() {
    // 1. Parse the real compiled 33-instruction RV64IM kernel `.pcbm` v1 bundle
    let raw_pcbm = verified_uart_packet_kernel_pcbm();
    let bundle = PcbmBundle::parse(&raw_pcbm).expect("canonical RV64IM .pcbm must parse");

    // 2. Lift raw 32-bit machine words AND prove EVERY memory access & loop bound inside
    //    `metal-smt` (64-bit QF_BV + 2WL CDCL + independent binary `stage0-lrat-check`)!
    let oracle = MetalSmtRv64Oracle::new();
    let cfg = VerifyConfig::default();
    let report = verify_bundle_with_oracle(&bundle, &cfg, &oracle)
        .expect("verified RV64IM kernel must pass abstract + metal-smt LRAT oracle");

    let proof_bundle = oracle.take_proof_bundle();
    assert!(
        proof_bundle.memory_proofs >= 2,
        "expected >=2 lifted RV64IM memory obligations proved in metal-smt"
    );
    assert!(
        proof_bundle.loop_proofs >= 1,
        "expected >=1 lifted RV64IM loop termination bound proved in metal-smt"
    );
    assert!(
        proof_bundle.total_lrat_steps > 0 && !proof_bundle.combined_lrat_binary.is_empty(),
        "metal-smt must emit non-empty binary LRAT proof certificate"
    );
    assert_eq!(report.oracle_proof_id, Some(proof_bundle.total_lrat_steps as u64));

    // 3. Repackage `.text` + real binary `.lrat` proof into a full Proof-Carrying `.pcbm` bundle!
    let text_bytes = verified_uart_packet_kernel_text();
    let spec = verified_uart_packet_kernel_spec();
    let full_pcbm_bytes =
        encode_pcbm(&spec, &text_bytes, &proof_bundle.combined_lrat_binary).expect("encode .pcbm");
    let full_bundle = PcbmBundle::parse(&full_pcbm_bytes).expect("parse full .pcbm with LRAT");
    assert_eq!(full_bundle.proof, proof_bundle.combined_lrat_binary.as_slice());

    // 4. Independently verify the embedded binary LRAT proof from `.pcbm` via `stage0-lrat-check`
    let last_cert = proof_bundle.last_cert.expect("last cert present");
    last_cert
        .verify_binary()
        .expect("stage0-lrat-check must verify embedded binary LRAT proof");

    // 5. Boot the verified `.pcbm` payload on our cycle-accurate RV64IM + locked NAPOT PMP CPU!
    let mut cpu = Rv64Emulator::new();
    let outcome = cpu.run_umode_payload(
        full_bundle.text,
        full_bundle.header.entry_offset,
        42,
        16,
        full_bundle.header.wcet_cycles as u64,
    );
    assert_eq!(
        outcome.halt,
        HaltReason::UmodeEcall { syscall_id: PCBM_ECALL_EXIT, exit_code: 0 }
    );
    assert_eq!(outcome.uart_tx.as_slice(), EXPECTED_KERNEL_UART_OUTPUT);
}

#[test]
fn full_stack_rejects_real_rv64_machine_code_mutant_via_verifier_and_oracle() {
    // Rogue 4-instruction binary attempting a direct write into Stage-0 Monitor RAM 0x8000_0000
    let words = [
        encode_const(Instruction::Lui { rd: 5, imm: 0x8000_0000u32 as i32 }),
        encode_const(Instruction::Sw { rs1: 5, rs2: 0, imm: 0 }),
        encode_const(Instruction::Addi { rd: 17, rs1: 0, imm: PCBM_ECALL_EXIT as i32 }),
        encode_const(Instruction::Ecall),
    ];

    let mut text = Vec::new();
    for w in words {
        text.extend_from_slice(&w.to_le_bytes());
    }
    let spec = verified_uart_packet_kernel_spec();
    let raw = encode_pcbm(&spec, &text, &[]).expect("encode rogue .pcbm");
    let bundle = PcbmBundle::parse(&raw).expect("parse rogue .pcbm");

    let oracle = MetalSmtRv64Oracle::new();
    let res = verify_bundle_with_oracle(&bundle, &VerifyConfig::default(), &oracle);
    assert!(
        res.is_err(),
        "rogue Stage-0 write RV64IM binary must be statically rejected before boot"
    );
}

#[test]
fn full_stack_trace2fsm_lstar_to_hcd_to_metal_smt_iommu_lrat_proofs() {
    // 1. Apple Silicon M4 DCP+DART: import m1n1 hypervisor log + active Angluin L* -> metal-smt
    let m1n1_log = "\
[   0.000100] W.4 0x231c00000 = 0x00000001
[   0.000180] R.4 0x231c00008 -> 0x00000000
[   0.000240] R.4 0x231c00008 -> 0x00000001
[   0.000310] DART map 0x80200000 size 0x100000
[   0.000450] W.8 0x231c00040 = 0x80201000
[   0.000600] W.4 0x231c00080 = 0x00000001
[   0.000720] R.4 0x231c00014 -> 0x00000005
[   0.000790] W.4 0x231c00014 = 0x00000005
";
    let mut apple_oracle = AppleDcpDartOracle::new();
    let apple_prof = AppleDcpDartOracle::profile();
    let apple_events = import_m1n1_hypervisor_log(
        m1n1_log,
        apple_prof.mmio_base,
        apple_prof.iommu_aperture_base,
    );
    assert!(apple_events.len() >= 7);

    let apple_cfg = LearnHcdConfig::from_profile(&apple_prof);
    let apple_learned = learn_and_emit_hcd(&mut apple_oracle, &apple_events, &apple_cfg);
    assert_eq!(apple_learned.machine.num_states(), 8);
    assert!(apple_learned.machine.is_minimal());

    let apple_smt = verify_hcd_iommu_contract(&apple_learned.contract)
        .expect("Apple DCP+DART .hcd IOMMU contract must prove UNSAT + LRAT in metal-smt");
    assert!(apple_smt.iommu_lrat_binary_bytes > 0);
    assert_eq!(apple_smt.rogue_dma_counterexample_addr, STAGE0_MONITOR_BASE);

    // 2. VirtIO-Net (QEMU log import + active L*) -> metal-smt
    let qemu_log = "\
virtio_mmio_write offset 0x070 val 0x1
virtio_mmio_read offset 0x070 val 0x1
virtio_mmio_write offset 0x080 val 0x80201000
virtio_mmio_write offset 0x050 val 0x1
virtio_mmio_read offset 0x060 val 0x1
virtio_mmio_write offset 0x064 val 0x1
";
    let mut virtio_oracle = VirtioNetOracle::new();
    let virtio_prof = VirtioNetOracle::profile();
    let virtio_events = import_qemu_mmio_log(
        qemu_log,
        virtio_prof.mmio_base,
        virtio_prof.iommu_aperture_base,
    );
    assert!(virtio_events.len() >= 6);

    let virtio_cfg = LearnHcdConfig::from_profile(&virtio_prof);
    let virtio_learned = learn_and_emit_hcd(&mut virtio_oracle, &virtio_events, &virtio_cfg);
    assert_eq!(virtio_learned.machine.num_states(), 7);
    let virtio_smt = verify_hcd_iommu_contract(&virtio_learned.contract)
        .expect("VirtIO-Net .hcd IOMMU contract must prove UNSAT + LRAT in metal-smt");
    assert_eq!(virtio_smt.rogue_dma_counterexample_addr, STAGE0_MONITOR_BASE);

    // 3. NVMe SQ/CQ -> active L* -> metal-smt
    let mut nvme_oracle = NvmeQueueOracle::new();
    let nvme_prof = NvmeQueueOracle::profile();
    let nvme_cfg = LearnHcdConfig::from_profile(&nvme_prof);
    let nvme_learned = learn_and_emit_hcd(&mut nvme_oracle, &[], &nvme_cfg);
    assert_eq!(nvme_learned.machine.num_states(), 8);
    let nvme_smt = verify_hcd_iommu_contract(&nvme_learned.contract)
        .expect("NVMe .hcd IOMMU contract must prove UNSAT + LRAT in metal-smt");
    assert_eq!(nvme_smt.rogue_dma_counterexample_addr, STAGE0_MONITOR_BASE);
}

#[test]
fn stage0_embedded_binary_lrat_certificate_is_independently_valid_and_tamper_evident() {
    use stage0_lrat_check::{LratScratch, verify_lrat_binary_with_scratch};

    let cnf: [&[i32]; 4] = [&[1, 2], &[-1, 2], &[1, -2], &[-1, -2]];
    let valid_bin: [u8; 14] = [
        b'a', 5, 4, 0, 1, 2, 0,
        b'a', 6, 0, 5, 3, 4, 0,
    ];
    let mut marks = [0u16; 64];
    let mut dir = [0u32; 64];
    let mut scratch = LratScratch::new(&mut marks, &mut dir);
    verify_lrat_binary_with_scratch(2, &cnf, &valid_bin, &mut scratch)
        .expect("Stage-0 embedded 14-byte LRAT certificate must verify");

    // Flip a single hint ID -> Stage-0 LRAT verifier must reject!
    let mut tampered = valid_bin;
    tampered[5] = 3;
    let mut scratch2 = LratScratch::new(&mut marks, &mut dir);
    assert!(
        verify_lrat_binary_with_scratch(2, &cnf, &tampered, &mut scratch2).is_err(),
        "1-byte tampered LRAT certificate must be rejected"
    );
}

#[test]
fn stage0_in_tcb_vcg_to_cnf_and_vmp_lrat_admits_kernel_and_rejects_dummy_cnf_and_code_mutants() {
    use stage0_lrat_check::{
        VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf,
    };
    use vm_isa_rv64::decode::reg;
    use vm_isa_rv64::kernel::{
        KERNEL_CLAMP_INSN_IDX, KERNEL_UART_BASE_INSN_IDX, ROGUE_PMIC_MMIO_BASE,
        STAGE0_MONITOR_SIZE, UMODE_CODE_BASE, verified_uart_packet_kernel_vmp_pcbm,
        verified_uart_packet_kernel_words,
    };
    use vm_isa_rv64::stage0_vcg::{
        STAGE0_VCG_PACKED_CNF_LEN, Stage0VcgError, emit_rv64_stage0_vcg_packed_cnf,
    };
    use vm_pcbm_format::{PCBM_HEADER_CRC_LEN, crc32_ieee};

    // 1. Canonical 270-byte VMP-carrying .pcbm passes full Stage-0 M-mode VCG -> CNF + LRAT gate!
    let raw_pcbm = verified_uart_packet_kernel_vmp_pcbm();
    let bundle = PcbmBundle::parse(&raw_pcbm).expect("canonical VMP .pcbm must parse");
    let mut vcg_cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    let (num_vars, num_clauses, cnf_len) = emit_rv64_stage0_vcg_packed_cnf(
        &bundle.header,
        bundle.text,
        UMODE_CODE_BASE,
        STAGE0_MONITOR_BASE,
        STAGE0_MONITOR_SIZE,
        &mut vcg_cnf,
    )
    .expect("Stage-0 VCG must discharge all 6 kernel invariants");
    assert_eq!((num_vars, num_clauses, cnf_len), (6, 7, 19));

    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    verify_vmp_container_against_vcg_cnf(
        bundle.proof,
        text_crc,
        hdr_crc,
        num_vars,
        &vcg_cnf[..cnf_len],
    )
    .expect("Stage-0 VCG-bound VMP1 LRAT proof must verify");

    // 2. Dummy-CNF forgery attack: valid text_crc + valid hdr_crc + valid LRAT of [[1], [-1]] -> REJECTED!
    let dummy_clauses: [&[i32]; 2] = [&[1], &[-1]];
    let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
    let mut forged_vmp = [0u8; 96];
    let forged_vmp_len = encode_vmp_into(
        num_vars,
        &dummy_clauses,
        &dummy_lrat,
        text_crc,
        hdr_crc,
        &mut forged_vmp,
    )
    .expect("encode forged dummy-CNF VMP1");
    assert_eq!(
        verify_vmp_container_against_vcg_cnf(
            &forged_vmp[..forged_vmp_len],
            text_crc,
            hdr_crc,
            num_vars,
            &vcg_cnf[..cnf_len],
        ),
        Err(VmpError::ExpectedCnfMismatch)
    );

    // 3. Machine-code Mutant A: replace `ANDI t0, a0, 0x3F` clamp with `ADDI t0, a0, 0` -> REJECTED by Stage-0 VCG!
    let mut unclamped_words = verified_uart_packet_kernel_words();
    unclamped_words[KERNEL_CLAMP_INSN_IDX] =
        encode_const(Instruction::Addi { rd: reg::T0, rs1: reg::A0, imm: 0 });
    let mut unclamped_text = Vec::new();
    for w in unclamped_words {
        unclamped_text.extend_from_slice(&w.to_le_bytes());
    }
    let unclamped_raw =
        encode_pcbm(&verified_uart_packet_kernel_spec(), &unclamped_text, &[]).unwrap();
    let unclamped_bundle = PcbmBundle::parse(&unclamped_raw).unwrap();
    assert!(matches!(
        emit_rv64_stage0_vcg_packed_cnf(
            &unclamped_bundle.header,
            unclamped_bundle.text,
            UMODE_CODE_BASE,
            STAGE0_MONITOR_BASE,
            STAGE0_MONITOR_SIZE,
            &mut vcg_cnf,
        ),
        Err(Stage0VcgError::UnauthorizedMemoryWindow { .. })
    ));

    // 4. Machine-code Mutant B: replace authorized UART0 `0x1000_0000` with rogue PMIC `0x1001_0000` -> REJECTED!
    let mut rogue_mmio_words = verified_uart_packet_kernel_words();
    rogue_mmio_words[KERNEL_UART_BASE_INSN_IDX] =
        encode_const(Instruction::Lui { rd: reg::T3, imm: ROGUE_PMIC_MMIO_BASE as i32 });
    let mut rogue_text = Vec::new();
    for w in rogue_mmio_words {
        rogue_text.extend_from_slice(&w.to_le_bytes());
    }
    let rogue_raw = encode_pcbm(&verified_uart_packet_kernel_spec(), &rogue_text, &[]).unwrap();
    let rogue_bundle = PcbmBundle::parse(&rogue_raw).unwrap();
    assert!(matches!(
        emit_rv64_stage0_vcg_packed_cnf(
            &rogue_bundle.header,
            rogue_bundle.text,
            UMODE_CODE_BASE,
            STAGE0_MONITOR_BASE,
            STAGE0_MONITOR_SIZE,
            &mut vcg_cnf,
        ),
        Err(Stage0VcgError::UnauthorizedMemoryWindow { .. })
    ));
}

#[test]
fn full_stack_aarch64_el2_stage0_vcg_vmp_lrat_forgery_rejection_and_stage2_fault_trap() {
    use stage0_lrat_check::{
        VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf,
    };
    use vm_integration::MetalSmtAarch64Oracle;
    use vm_isa_aarch64::decode::{Instruction as A64Insn, encode_const as a64_encode, reg as a64_reg};
    use vm_isa_aarch64::exec::{
        Aarch64Emulator, HaltReason as A64Halt, TrapCause as A64Trap,
    };
    use vm_isa_aarch64::kernel::{
        EL0_ARENA_BASE, EL0_CODE_BASE, EXPECTED_KERNEL_UART_OUTPUT as A64_EXPECTED_UART,
        KERNEL_CLAMP_INSN_IDX as A64_CLAMP_IDX, PCBM_SVC_EXIT_SYSCALL, STAGE0_EL2_MONITOR_BASE,
        STAGE0_EL2_MONITOR_SIZE, verified_aarch64_uart_kernel_spec,
        verified_aarch64_uart_kernel_vmp_pcbm, verified_aarch64_uart_kernel_words,
    };
    use vm_isa_aarch64::stage0_vcg::{
        STAGE0_VCG_PACKED_CNF_LEN as A64_VCG_CNF_LEN, Stage0VcgError as A64VcgErr,
        emit_aarch64_stage0_vcg_packed_cnf,
    };
    use vm_isa_aarch64::verify::{
        VerifyConfig as A64VerifyConfig, verify_bundle_with_oracle as a64_verify_with_oracle,
    };
    use vm_pcbm_format::{PCBM_HEADER_CRC_LEN, crc32_ieee};

    // 1. Canonical 278-byte VMP-carrying AArch64 .pcbm passes Stage-0 EL2 VCG -> CNF + LRAT gate!
    let raw_pcbm = verified_aarch64_uart_kernel_vmp_pcbm();
    let bundle = PcbmBundle::parse(&raw_pcbm).expect("canonical AArch64 VMP .pcbm must parse");
    let mut vcg_cnf = [0u8; A64_VCG_CNF_LEN];
    let (num_vars, num_clauses, cnf_len) = emit_aarch64_stage0_vcg_packed_cnf(
        &bundle.header,
        bundle.text,
        EL0_CODE_BASE,
        STAGE0_EL2_MONITOR_BASE,
        STAGE0_EL2_MONITOR_SIZE,
        &mut vcg_cnf,
    )
    .expect("Stage-0 AArch64 EL2 VCG must discharge all 6 kernel invariants");
    assert_eq!((num_vars, num_clauses, cnf_len), (6, 7, 19));

    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    verify_vmp_container_against_vcg_cnf(
        bundle.proof,
        text_crc,
        hdr_crc,
        num_vars,
        &vcg_cnf[..cnf_len],
    )
    .expect("Stage-0 AArch64 VCG-bound VMP1 LRAT proof must verify");

    // 2. Lift raw A64 machine words and prove EVERY memory access & loop bound in `metal-smt` + `stage0-lrat-check`!
    let oracle = MetalSmtAarch64Oracle::new();
    let report = a64_verify_with_oracle(&bundle, &A64VerifyConfig::default(), &oracle)
        .expect("verified AArch64 kernel must pass abstract + metal-smt LRAT oracle");
    let smt_proofs = oracle.take_proof_bundle();
    assert!(smt_proofs.memory_proofs >= 7);
    assert_eq!(smt_proofs.loop_proofs, 1);
    assert!(smt_proofs.total_lrat_steps > 0);
    assert_eq!(report.oracle_proof_id, Some(smt_proofs.total_lrat_steps as u64));

    // 3. Boot on cycle-accurate AArch64 EL2/EL0 Stage-2 (`VTTBR_EL2`) firewall emulator!
    let mut cpu = Aarch64Emulator::new();
    let outcome = cpu.run_el0_payload(
        bundle.text,
        bundle.header.entry_offset,
        42,
        16,
        bundle.header.wcet_cycles as u64,
    );
    assert_eq!(
        outcome.halt,
        A64Halt::El0Svc {
            imm16: 0,
            syscall_id: PCBM_SVC_EXIT_SYSCALL,
            exit_code: 0,
        }
    );
    assert_eq!(outcome.uart_tx.as_slice(), A64_EXPECTED_UART);

    // 4. Dummy-CNF forgery attack: exact text_crc + hdr_crc + valid LRAT of `[[1], [-1]]` -> REJECTED!
    let dummy_clauses: [&[i32]; 2] = [&[1], &[-1]];
    let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
    let mut forged_vmp = [0u8; 96];
    let forged_len = encode_vmp_into(
        num_vars,
        &dummy_clauses,
        &dummy_lrat,
        text_crc,
        hdr_crc,
        &mut forged_vmp,
    )
    .expect("encode forged AArch64 dummy-CNF VMP1");
    assert_eq!(
        verify_vmp_container_against_vcg_cnf(
            &forged_vmp[..forged_len],
            text_crc,
            hdr_crc,
            num_vars,
            &vcg_cnf[..cnf_len],
        ),
        Err(VmpError::ExpectedCnfMismatch)
    );

    // 5. Stage-2 Out-of-Bounds Mutant: remove `AND x10, x0, #0x3F` clamp -> rejected statically
    //    by BOTH Stage-0 VCG and metal-smt oracle AND trapped dynamically by VTTBR_EL2 Stage-2!
    let mut oob_words = verified_aarch64_uart_kernel_words();
    oob_words[A64_CLAMP_IDX] = a64_encode(A64Insn::AddImm {
        rd: a64_reg::X10,
        rn: a64_reg::X0,
        imm12: 0,
        shift12: false,
    });
    let mut oob_text = Vec::with_capacity(oob_words.len() * 4);
    for w in oob_words {
        oob_text.extend_from_slice(&w.to_le_bytes());
    }
    let oob_raw = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &oob_text, &[]).unwrap();
    let oob_bundle = PcbmBundle::parse(&oob_raw).unwrap();

    assert!(matches!(
        emit_aarch64_stage0_vcg_packed_cnf(
            &oob_bundle.header,
            oob_bundle.text,
            EL0_CODE_BASE,
            STAGE0_EL2_MONITOR_BASE,
            STAGE0_EL2_MONITOR_SIZE,
            &mut vcg_cnf,
        ),
        Err(A64VcgErr::UnauthorizedMemoryWindow { .. })
    ));
    assert!(
        a64_verify_with_oracle(&oob_bundle, &A64VerifyConfig::default(), &MetalSmtAarch64Oracle::new())
            .is_err(),
        "unclamped AArch64 OOB mutant must be statically rejected"
    );

    let mut trap_cpu = Aarch64Emulator::new();
    let trap_out = trap_cpu.run_el0_payload(oob_bundle.text, 0, 0x80, 0, 256);
    assert!(matches!(
        trap_out.halt,
        A64Halt::Trap {
            cause: A64Trap::Stage2DataAbortWrite,
            far,
            ..
        } if far == EL0_ARENA_BASE + 0xFFC0 + 0x80
    ));
}

#[test]
fn full_stack_x86_64_vmx_ept_vtd_stage0_vcg_lrat_constant_time_and_mutant_gate() {
    use stage0_lrat_check::{
        VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf,
    };
    use vm_integration::MetalSmtX86_64Oracle;
    use vm_isa_x86_64::decode::{Cond as X86Cond, Instruction as X86Insn, encode as x86_encode, reg as x86_reg};
    use vm_isa_x86_64::exec::{HaltReason as X86Halt, VmExitCause, X86_64Emulator};
    use vm_isa_x86_64::kernel::{
        EXPECTED_KERNEL_UART_OUTPUT as X86_EXPECTED_UART, GUEST_CODE_BASE,
        KERNEL_CMOV_INSN_IDX, KERNEL_DMA_GPA_INSN_IDX, KERNEL_INSN_COUNT,
        KERNEL_LFENCE_BOUNDS_INSN_IDX, PCBM_VMCALL_EXIT_SYSCALL, STAGE0_VMX_MONITOR_BASE,
        STAGE0_VMX_MONITOR_SIZE, assemble_x86_64_text, verified_x86_64_dma_vmx_kernel_insns,
        verified_x86_64_dma_vmx_kernel_spec, verified_x86_64_dma_vmx_kernel_vmp_pcbm,
    };
    use vm_isa_x86_64::stage0_vcg::{
        STAGE0_VCG_PACKED_CNF_LEN as X86_VCG_CNF_LEN, Stage0VcgError as X86VcgErr,
        emit_x86_64_stage0_vcg_packed_cnf,
    };
    use vm_isa_x86_64::verify::{
        VerifyConfig as X86VerifyConfig, VerifyError as X86VerifyErr,
        verify_bundle_with_oracle as x86_verify_with_oracle,
    };
    use vm_pcbm_format::{PCBM_HEADER_CRC_LEN, crc32_ieee};

    fn patch_x86(mut insns: [X86Insn; KERNEL_INSN_COUNT]) -> Vec<u8> {
        let mut offsets = [0usize; KERNEL_INSN_COUNT + 1];
        for i in 0..KERNEL_INSN_COUNT {
            offsets[i + 1] = offsets[i] + (x86_encode(insns[i]).unwrap().len as usize);
        }
        if let X86Insn::JccRel32 { cond, .. } = insns[9] {
            insns[9] = X86Insn::JccRel32 {
                cond,
                rel: (offsets[19] as i64 - offsets[10] as i64) as i32,
            };
        }
        if let X86Insn::JccRel32 { cond, .. } = insns[48] {
            insns[48] = X86Insn::JccRel32 {
                cond,
                rel: (offsets[40] as i64 - offsets[49] as i64) as i32,
            };
        }
        assemble_x86_64_text(&insns)
    }

    // 1. Canonical 454-byte VMP-carrying x86_64 .pcbm passes Stage-0 VMX VCG -> CNF + LRAT gate!
    let raw_pcbm = verified_x86_64_dma_vmx_kernel_vmp_pcbm();
    let bundle = PcbmBundle::parse(&raw_pcbm).expect("canonical x86_64 VMP .pcbm must parse");
    let mut vcg_cnf = [0u8; X86_VCG_CNF_LEN];
    let (num_vars, num_clauses, cnf_len) = emit_x86_64_stage0_vcg_packed_cnf(
        &bundle.header,
        bundle.text,
        GUEST_CODE_BASE,
        STAGE0_VMX_MONITOR_BASE,
        STAGE0_VMX_MONITOR_SIZE,
        &mut vcg_cnf,
    )
    .expect("Stage-0 x86_64 VMX VCG must discharge all 6 kernel invariants");
    assert_eq!((num_vars, num_clauses, cnf_len), (6, 7, 19));

    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    verify_vmp_container_against_vcg_cnf(
        bundle.proof,
        text_crc,
        hdr_crc,
        num_vars,
        &vcg_cnf[..cnf_len],
    )
    .expect("Stage-0 x86_64 VCG-bound VMP1 LRAT proof must verify");

    // 2. Lift raw x86_64 machine bytes and prove EVERY EPT memory, VT-d DMA, and loop obligation
    //    inside `metal-smt` `QF_BV` + `stage0-lrat-check`!
    let oracle = MetalSmtX86_64Oracle::new();
    let report = x86_verify_with_oracle(&bundle, &X86VerifyConfig::default(), &oracle)
        .expect("verified x86_64 kernel must pass constant-time + LFENCE + metal-smt LRAT oracle");
    let smt_proofs = oracle.take_proof_bundle();
    assert!(smt_proofs.memory_proofs >= 11);
    assert_eq!(smt_proofs.loop_proofs, 1);
    assert!(smt_proofs.total_lrat_steps > 0);
    assert_eq!(report.oracle_proof_id, Some(smt_proofs.total_lrat_steps as u64));

    // 3. Boot on 4KB EPT + locked VT-d SLPT emulator & prove dynamic constant-time trace equality!
    let mut cpu_a = X86_64Emulator::new();
    let out_a = cpu_a.run_guest_payload(bundle.text, 0, 0x00, 12, bundle.header.wcet_cycles as u64);
    let mut cpu_b = X86_64Emulator::new();
    let out_b = cpu_b.run_guest_payload(bundle.text, 0, 0xCAFE_BABE_DEAD_BEEF, 12, bundle.header.wcet_cycles as u64);
    assert_eq!(
        out_a.halt,
        X86Halt::VmcallExit {
            syscall_id: PCBM_VMCALL_EXIT_SYSCALL,
            exit_code: 0,
        }
    );
    assert_eq!(out_a.uart_tx.as_slice(), X86_EXPECTED_UART);
    assert_eq!(out_a.dma_transfers, 1);
    assert_eq!(out_a.ct_trace_digest, out_b.ct_trace_digest);
    assert_eq!(cpu_a.core.ct_trace.as_slice(), cpu_b.core.ct_trace.as_slice());

    // 4. Dummy-CNF forgery attack: exact text_crc + hdr_crc + valid LRAT of `[[1], [-1]]` -> REJECTED!
    let dummy_clauses: [&[i32]; 2] = [&[1], &[-1]];
    let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
    let mut forged_vmp = [0u8; 96];
    let forged_len = encode_vmp_into(
        num_vars,
        &dummy_clauses,
        &dummy_lrat,
        text_crc,
        hdr_crc,
        &mut forged_vmp,
    )
    .expect("encode forged x86_64 dummy-CNF VMP1");
    assert_eq!(
        verify_vmp_container_against_vcg_cnf(
            &forged_vmp[..forged_len],
            text_crc,
            hdr_crc,
            num_vars,
            &vcg_cnf[..cnf_len],
        ),
        Err(VmpError::ExpectedCnfMismatch)
    );

    // 5. Missing LFENCE mutant -> rejected by Stage-0 VCG & verifier
    let mut no_lfence = verified_x86_64_dma_vmx_kernel_insns();
    no_lfence[KERNEL_LFENCE_BOUNDS_INSN_IDX] = X86Insn::Nop;
    let raw_nl = encode_pcbm(&verified_x86_64_dma_vmx_kernel_spec(), &patch_x86(no_lfence), &[]).unwrap();
    let b_nl = PcbmBundle::parse(&raw_nl).unwrap();
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(&b_nl.header, b_nl.text, GUEST_CODE_BASE, STAGE0_VMX_MONITOR_BASE, STAGE0_VMX_MONITOR_SIZE, &mut vcg_cnf),
        Err(X86VcgErr::MissingSpeculationBarrier { .. })
    ));
    assert!(matches!(
        x86_verify_with_oracle(&b_nl, &X86VerifyConfig::default(), &MetalSmtX86_64Oracle::new()),
        Err(X86VerifyErr::MissingSpeculationBarrier { .. })
    ));

    // 6. Secret-dependent Jcc mutant -> rejected by Stage-0 VCG & verifier
    let mut sec_jcc = verified_x86_64_dma_vmx_kernel_insns();
    sec_jcc[KERNEL_CMOV_INSN_IDX] = X86Insn::JccRel32 { cond: X86Cond::A, rel: 0 };
    let raw_sj = encode_pcbm(&verified_x86_64_dma_vmx_kernel_spec(), &patch_x86(sec_jcc), &[]).unwrap();
    let b_sj = PcbmBundle::parse(&raw_sj).unwrap();
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(&b_sj.header, b_sj.text, GUEST_CODE_BASE, STAGE0_VMX_MONITOR_BASE, STAGE0_VMX_MONITOR_SIZE, &mut vcg_cnf),
        Err(X86VcgErr::SecretDependentBranch { .. })
    ));

    // 7. Rogue VT-d DMA targeting Stage-0 Monitor RAM -> rejected statically & trapped by VT-d SLPT!
    let mut rogue_dma = verified_x86_64_dma_vmx_kernel_insns();
    rogue_dma[KERNEL_DMA_GPA_INSN_IDX] = X86Insn::MovImm64 {
        dst: x86_reg::R14,
        imm: STAGE0_VMX_MONITOR_BASE,
    };
    let raw_rd = encode_pcbm(&verified_x86_64_dma_vmx_kernel_spec(), &patch_x86(rogue_dma), &[]).unwrap();
    let b_rd = PcbmBundle::parse(&raw_rd).unwrap();
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(&b_rd.header, b_rd.text, GUEST_CODE_BASE, STAGE0_VMX_MONITOR_BASE, STAGE0_VMX_MONITOR_SIZE, &mut vcg_cnf),
        Err(X86VcgErr::VtdDmaOutOfBounds { .. })
    ));
    let mut trap_cpu = X86_64Emulator::new();
    let trap_out = trap_cpu.run_guest_payload(b_rd.text, 0, 1, 2, 256);
    assert!(matches!(
        trap_out.halt,
        X86Halt::VmExit {
            cause: VmExitCause::VtdDmaFault,
            fault_gpa,
            ..
        } if fault_gpa == STAGE0_VMX_MONITOR_BASE
    ));
}

#[test]
fn full_stack_interleaved_bbc_four_twins_hcd1_and_four_buggy_mutants() {
    use vm_trace_learn::{
        BbcConfig, BbcProperty, BuggyDeviceMutant, BuggyMutantKind, InterleavedBbcLearner,
        Smmuv3VtdOracle, VirtioBlkOracle, learn_and_emit_hcd_bbc, verify_hcd1_binary,
    };

    // 1. Learn all 4 device twins via Interleaved BBC Active L* -> verify HCD1 & metal-smt IOMMU LRAT
    let mut vnet = VirtioNetOracle::new();
    let vnet_b = learn_and_emit_hcd_bbc(
        &mut vnet,
        &[],
        &LearnHcdConfig::from_profile(&VirtioNetOracle::profile()),
        &BbcConfig::default(),
    );
    assert!(vnet_b.violations.is_empty());
    assert_eq!(verify_hcd1_binary(&vnet_b.hcd1_binary).unwrap().0, 7);
    assert!(verify_hcd_iommu_contract(&vnet_b.hcd.contract).is_ok());

    let mut vblk = VirtioBlkOracle::new();
    let vblk_b = learn_and_emit_hcd_bbc(
        &mut vblk,
        &[],
        &LearnHcdConfig::from_profile(&VirtioBlkOracle::profile()),
        &BbcConfig::strict_non_reentrant(),
    );
    assert!(vblk_b.violations.is_empty());
    assert_eq!(verify_hcd1_binary(&vblk_b.hcd1_binary).unwrap().0, 8);
    assert!(verify_hcd_iommu_contract(&vblk_b.hcd.contract).is_ok());

    let mut nvme = NvmeQueueOracle::new();
    let nvme_b = learn_and_emit_hcd_bbc(
        &mut nvme,
        &[],
        &LearnHcdConfig::from_profile(&NvmeQueueOracle::profile()),
        &BbcConfig::default(),
    );
    assert!(nvme_b.violations.is_empty());
    assert_eq!(verify_hcd1_binary(&nvme_b.hcd1_binary).unwrap().0, 8);
    assert!(verify_hcd_iommu_contract(&nvme_b.hcd.contract).is_ok());

    let mut smmu = Smmuv3VtdOracle::new();
    let smmu_b = learn_and_emit_hcd_bbc(
        &mut smmu,
        &[],
        &LearnHcdConfig::from_profile(&Smmuv3VtdOracle::profile()),
        &BbcConfig::two_deep_pipeline(),
    );
    assert!(smmu_b.violations.is_empty());
    assert!(smmu_b.bbc_telemetry.bbc_spurious_cex_refined >= 1);
    assert_eq!(verify_hcd1_binary(&smmu_b.hcd1_binary).unwrap().0, 8);
    assert!(verify_hcd_iommu_contract(&smmu_b.hcd.contract).is_ok());

    // 2. Constructively kill 4/4 buggy device mutants
    for (kind, cfg, prop) in [
        (BuggyMutantKind::MissingDmaFence, BbcConfig::default(), BbcProperty::NoUnfencedDoorbellAcceptance),
        (BuggyMutantKind::UnmaskedIrqReentrancy, BbcConfig::strict_non_reentrant(), BbcProperty::NoUnmaskedIrqReentrancy),
        (BuggyMutantKind::OutOfOrderQueueDoorbell, BbcConfig::default(), BbcProperty::NoPrematureDoorbellBeforeIommuAndQueue),
        (BuggyMutantKind::RogueIommuFaultBypass, BbcConfig::default(), BbcProperty::NoRogueDmaBypass),
    ] {
        let mut m = BuggyDeviceMutant::new(kind);
        let r = InterleavedBbcLearner::new(cfg).learn_and_check(&mut m);
        assert!(
            r.violations.iter().any(|v| v.property == prop),
            "expected BBC to kill {} via {:?}",
            kind.name(),
            prop
        );
    }
}
