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
