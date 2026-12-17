use stage0_lrat_check::vmp::{
    VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf,
};
use vm_isa_x86_64::decode::{Cond, Instruction, decode, encode, reg};
use vm_isa_x86_64::exec::{
    EPT_EXEC, EPT_LOCKED, EPT_WRITE, HaltReason, VmExitCause, VmxMode, X86_64Core, X86_64Emulator,
};
use vm_isa_x86_64::kernel::{
    EXPECTED_KERNEL_UART_OUTPUT, GUEST_ARENA_BASE, GUEST_CODE_BASE, KERNEL_CLAMP_INSN_IDX,
    KERNEL_CMOV_INSN_IDX, KERNEL_DMA_GPA_INSN_IDX, KERNEL_INSN_COUNT, KERNEL_LFENCE_BOUNDS_INSN_IDX,
    KERNEL_LFENCE_LOAD_INSN_IDX, KERNEL_MFENCE_DMA_INSN_IDX, KERNEL_MMIO_BASE_INSN_IDX,
    PCBM_VMCALL_EXIT_SYSCALL, ROGUE_MMIO_BASE, STAGE0_VMX_MONITOR_BASE, STAGE0_VMX_MONITOR_SIZE,
    VTD_DMA_BASE, assemble_x86_64_text, verified_x86_64_dma_vmx_kernel_insns,
    verified_x86_64_dma_vmx_kernel_pcbm, verified_x86_64_dma_vmx_kernel_spec,
    verified_x86_64_dma_vmx_kernel_text, verified_x86_64_dma_vmx_kernel_vmp_pcbm,
};
use vm_isa_x86_64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, Stage0VcgError, emit_x86_64_stage0_vcg_packed_cnf,
};
use vm_isa_x86_64::verify::{
    LoopObligation, MemoryObligation, SmtRefutationOracle, VerifyConfig, VerifyError,
    verify_bundle, verify_bundle_no_std, verify_bundle_with_oracle,
};
use vm_pcbm_format::{PCBM_HEADER_CRC_LEN, PcbmBundle, crc32_ieee, encode_pcbm};

fn reassemble_with_patch(mut insns: [Instruction; KERNEL_INSN_COUNT]) -> Vec<u8> {
    // Recompute exact relative offsets for [9] JAE -> [19] and [48] JB -> [40] after any length change
    let mut offsets = [0usize; KERNEL_INSN_COUNT + 1];
    for i in 0..KERNEL_INSN_COUNT {
        let enc = encode(insns[i]).expect("encode insn");
        offsets[i + 1] = offsets[i] + (enc.len as usize);
    }
    if let Instruction::JccRel32 { cond, .. } = insns[9] {
        insns[9] = Instruction::JccRel32 {
            cond,
            rel: (offsets[19] as i64 - offsets[10] as i64) as i32,
        };
    }
    if let Instruction::JccRel32 { cond, .. } = insns[48] {
        insns[48] = Instruction::JccRel32 {
            cond,
            rel: (offsets[40] as i64 - offsets[49] as i64) as i32,
        };
    }
    assemble_x86_64_text(&insns)
}

#[test]
fn decode_encode_roundtrip_all_x86_64_and_privileged_instructions() {
    use Instruction::*;

    let cases = [
        MovReg { dst: reg::R9, src: reg::RDI },
        MovImm64 { dst: reg::R12, imm: 0x0000_0000_2003_8000 },
        MovImm32 { dst: reg::R15, imm: -128 },
        Cmov { cond: Cond::A, dst: reg::R9, src: reg::R8 },
        Cmov { cond: Cond::Be, dst: reg::RAX, src: reg::R14 },
        AddReg { dst: reg::R14, src: reg::RCX },
        AddImm { dst: reg::RSP, imm: 0x100 },
        SubReg { dst: reg::R10, src: reg::R11 },
        SubImm { dst: reg::RCX, imm: 1 },
        XorReg { dst: reg::RDI, src: reg::RDI },
        XorImm { dst: reg::R9, imm: 0x5A },
        AndReg { dst: reg::RAX, src: reg::RDX },
        AndImm { dst: reg::R11, imm: 0x3F },
        OrReg { dst: reg::R8, src: reg::R13 },
        ShlImm { dst: reg::R10, shift: 6 },
        ShrImm { dst: reg::R11, shift: 12 },
        CmpReg { lhs: reg::RCX, rhs: reg::RBX },
        CmpImm { lhs: reg::R11, imm: 64 },
        // Including SIB (R12/RSP) and RBP/R13 displacements!
        Load8 { dst: reg::RAX, base: reg::R14, disp: 0 },
        Load8 { dst: reg::R8, base: reg::R12, disp: 0x18 },
        Load32 { dst: reg::R9, base: reg::RBP, disp: 4 },
        Load64 { dst: reg::R13, base: reg::R12, disp: 0 },
        Load64 { dst: reg::R10, base: reg::RSP, disp: -16 },
        Store8 { base: reg::R10, disp: 0x200, src: reg::R9 },
        Store32 { base: reg::RDX, disp: 0x10, src: reg::RAX },
        Store64 { base: reg::R12, disp: 0x18, src: reg::R15 },
        Store64 { base: reg::R13, disp: 0, src: reg::RDI },
        Nop,
        Lfence,
        Mfence,
        JmpRel32 { rel: 128 },
        JccRel32 { cond: Cond::Ae, rel: 48 },
        JccRel32 { cond: Cond::B, rel: -40 },
        JmpReg { target: reg::R11 },
        Ret,
        Hlt,
        Vmcall,
        Rdtsc,
        Rdmsr,
        Wrmsr,
        MovFromCr { dst: reg::RAX, cr: 3 },
        MovToCr { cr: 3, src: reg::R8 },
        Cli,
        Sti,
        Invd,
        Vmlaunch,
        Vmxoff,
    ];

    for inst in cases {
        let enc = encode(inst).expect("encode valid x86_64 instruction");
        let (decoded, len) = decode(enc.as_slice()).expect("decode encoded x86_64 instruction");
        assert_eq!(len, enc.len as usize, "length mismatch for {inst:?}");
        assert_eq!(decoded, inst, "roundtrip mismatch for {inst:?}");
    }
}

#[test]
fn verified_x86_64_kernel_proves_boots_and_exhibits_constant_time_trace_invariance() {
    let text = verified_x86_64_dma_vmx_kernel_text();
    let spec = verified_x86_64_dma_vmx_kernel_spec();
    let encoded_std = encode_pcbm(&spec, &text, &[]).expect("encode x86_64 .pcbm v1");
    let embedded_const = verified_x86_64_dma_vmx_kernel_pcbm();
    assert_eq!(
        encoded_std.as_slice(),
        embedded_const.as_slice(),
        "const-embedded x86_64 .pcbm must match std encode_pcbm byte-for-byte"
    );

    let bundle = PcbmBundle::parse(&encoded_std).expect("parse x86_64 .pcbm bundle");
    let report = verify_bundle(&bundle, &VerifyConfig::default())
        .expect("verified_x86_64_dma_vmx_kernel MUST pass static constant-time + LFENCE + EPT/VT-d verifier");

    assert!(report.lfence_barriers_verified >= 5);
    assert!(report.mfence_barriers_verified >= 2);
    assert_eq!(report.cmov_constant_time_ops, 1);
    assert_eq!(report.loop_obligations.len(), 1);
    assert_eq!(report.loop_obligations[0].max_iterations, 11);
    assert!(report.proved_wcet_cycles <= report.header_wcet_budget);

    // Zero-heap #![no_std] Stage-0 VMX VCG fast path
    assert_eq!(
        verify_bundle_no_std(&bundle, &VerifyConfig::default()).expect("no_std Stage-0 VCG"),
        (6, 7, 19)
    );

    // Constant-time invariance check: run with TWO completely different secret RDI values
    // (0x00 vs 0xFFFF_DEAD_BEEF_1337) and identical public index RSI = 17:
    // the full hardware CtTraceLog (every RIP, branch outcome, memory address, and DMA transfer)
    // MUST be bit-for-bit identical!
    let mut emu_a = X86_64Emulator::new();
    let out_a = emu_a.run_guest_payload(bundle.text, 0, 0x0000_0000_0000_0000, 17, 256);
    let mut emu_b = X86_64Emulator::new();
    let out_b = emu_b.run_guest_payload(bundle.text, 0, 0xFFFF_DEAD_BEEF_1337, 17, 256);

    for (label, out, emu) in [("secret_a", &out_a, &emu_a), ("secret_b", &out_b, &emu_b)] {
        assert_eq!(
            out.halt,
            HaltReason::VmcallExit {
                syscall_id: PCBM_VMCALL_EXIT_SYSCALL,
                exit_code: 0,
            },
            "{label}: expected clean VMCALL exit with scrubbed RDI == 0"
        );
        assert_eq!(out.uart_tx.as_slice(), EXPECTED_KERNEL_UART_OUTPUT);
        assert_eq!(out.dma_transfers, 1, "{label}: expected 1 verified VT-d DMA transfer");
        assert_eq!(emu.core.last_dma_gpa, VTD_DMA_BASE + 0x100);
        assert_eq!(emu.core.last_dma_len, 64);
        assert_eq!(emu.core.regs[reg::RDI as usize], 0, "{label}: secret RDI must be scrubbed");
        assert!(out.cycles <= report.proved_wcet_cycles);
    }

    assert_eq!(
        out_a.cycles, out_b.cycles,
        "constant-time invariant violated: cycle count differed across secrets"
    );
    assert_eq!(
        out_a.ct_trace_digest, out_b.ct_trace_digest,
        "constant-time invariant violated: CtTraceLog FNV-1a digest differed across secrets"
    );
    assert_eq!(
        emu_a.core.ct_trace.as_slice(),
        emu_b.core.ct_trace.as_slice(),
        "constant-time invariant violated: exact RIP/branch/memory trace differed across secrets"
    );
    // Verify secret values produced distinct blinded outputs at fixed Arena[0x200]
    assert_eq!(emu_a.peek_ram(GUEST_ARENA_BASE + 0x200), Some(0x00 ^ 0x5A));
    assert_eq!(emu_b.peek_ram(GUEST_ARENA_BASE + 0x200), Some(0xFF ^ 0x5A));
}

#[test]
fn mutant01_missing_lfence_after_bounds_check_and_load_rejected() {
    // 1A: Replace LFENCE after bounds-check JAE with NOP
    let mut insns = verified_x86_64_dma_vmx_kernel_insns();
    insns[KERNEL_LFENCE_BOUNDS_INSN_IDX] = Instruction::Nop;
    let blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &reassemble_with_patch(insns),
        &[],
    )
    .unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::MissingSpeculationBarrier { .. })
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::MissingSpeculationBarrier { .. })
    ));

    // 1B: Replace LFENCE immediately after untrusted LOAD64 DMA descriptor read with NOP
    let mut insns2 = verified_x86_64_dma_vmx_kernel_insns();
    insns2[KERNEL_LFENCE_LOAD_INSN_IDX] = Instruction::Nop;
    let blob2 = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &reassemble_with_patch(insns2),
        &[],
    )
    .unwrap();
    let bundle2 = PcbmBundle::parse(&blob2).unwrap();
    assert!(matches!(
        verify_bundle(&bundle2, &VerifyConfig::default()),
        Err(VerifyError::MissingSpeculationBarrier { .. })
    ));
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(
            &bundle2.header,
            bundle2.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::MissingSpeculationBarrier { .. })
    ));
}

#[test]
fn mutant02_secret_dependent_jcc_and_secret_memory_index_rejected() {
    // 2A: Replace branchless `CMOVA R9, R8` on secret RDI with a secret-dependent `JA` branch!
    let mut insns = verified_x86_64_dma_vmx_kernel_insns();
    insns[KERNEL_CMOV_INSN_IDX] = Instruction::JccRel32 {
        cond: Cond::A,
        rel: 0, // falls through to next instruction boundary [4]
    };
    let blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &reassemble_with_patch(insns),
        &[],
    )
    .unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::SecretDependentBranch { cond: Cond::A, .. })
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::SecretDependentBranch { cond: Cond::A, .. })
    ));

    // 2B: Secret-dependent memory index (`ADD R14, RDI` before `Store8 [R14]`) -> REJECTED!
    let secret_idx_prog = [
        Instruction::MovImm64 { dst: reg::R14, imm: GUEST_ARENA_BASE },
        Instruction::AndImm { dst: reg::RDI, imm: 0x3F },
        Instruction::AddReg { dst: reg::R14, src: reg::RDI },
        Instruction::Store8 { base: reg::R14, disp: 0, src: reg::RAX },
        Instruction::MovImm32 { dst: reg::RAX, imm: PCBM_VMCALL_EXIT_SYSCALL as i32 },
        Instruction::Vmcall,
    ];
    let blob_sec_mem = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &assemble_x86_64_text(&secret_idx_prog),
        &[],
    )
    .unwrap();
    let bundle_sec_mem = PcbmBundle::parse(&blob_sec_mem).unwrap();
    assert!(matches!(
        verify_bundle(&bundle_sec_mem, &VerifyConfig::default()),
        Err(VerifyError::SecretDependentMemoryAccess { .. })
    ));
}

#[test]
fn mutant03_unclamped_ept_arena_oob_rejected_statically_and_trapped_by_4kb_ept() {
    // Build a kernel variant that removes the `AND R11, 0x3F` clamp AND widens the branch check
    let mut insns = verified_x86_64_dma_vmx_kernel_insns();
    insns[KERNEL_CLAMP_INSN_IDX] = Instruction::Nop;
    insns[8] = Instruction::CmpImm {
        lhs: reg::R11,
        imm: 0x20000, // exceeds 64 KiB EPT Arena!
    };
    let blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &reassemble_with_patch(insns),
        &[],
    )
    .unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::ArenaOutOfBounds { .. } | VerifyError::AddressOverflow { .. })
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::UnauthorizedMemoryWindow { .. })
    ));

    // Hardware 4KB EPT page table MUST trap write past Arena end (0x2004_0000)!
    let mut emu = X86_64Emulator::new();
    let out = emu.run_guest_payload(bundle.text, 0, 0x42, 0xF000, 256);
    assert!(matches!(
        out.halt,
        HaltReason::VmExit {
            cause: VmExitCause::EptViolationWrite,
            fault_gpa,
            ..
        } if fault_gpa == GUEST_ARENA_BASE + 0x1000 + 0xF000
    ));
    assert!(out.uart_tx.is_empty());
}

#[test]
fn mutant04_rogue_vtd_dma_out_of_aperture_rejected_statically_and_trapped_by_vtd() {
    // Redirect VT-d DMA descriptor GPA to Stage-0 VMX-Root Monitor RAM (0x2000_0000)!
    let mut insns = verified_x86_64_dma_vmx_kernel_insns();
    insns[KERNEL_DMA_GPA_INSN_IDX] = Instruction::MovImm64 {
        dst: reg::R14,
        imm: STAGE0_VMX_MONITOR_BASE,
    };
    let blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &reassemble_with_patch(insns),
        &[],
    )
    .unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::VtdDmaOutOfBounds { addr_min, .. }) if addr_min == STAGE0_VMX_MONITOR_BASE
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::VtdDmaOutOfBounds { dma_gpa, .. }) if dma_gpa == STAGE0_VMX_MONITOR_BASE
    ));

    // Hardware VT-d SLPT MUST trap the DMA doorbell submission!
    let mut emu = X86_64Emulator::new();
    let out = emu.run_guest_payload(bundle.text, 0, 0x12, 0x04, 256);
    assert!(matches!(
        out.halt,
        HaltReason::VmExit {
            cause: VmExitCause::VtdDmaFault,
            fault_gpa,
            ..
        } if fault_gpa == STAGE0_VMX_MONITOR_BASE
    ));
    assert_eq!(out.dma_transfers, 0);
}

#[test]
fn mutant05_missing_mfence_before_dma_doorbell_rejected() {
    let mut insns = verified_x86_64_dma_vmx_kernel_insns();
    insns[KERNEL_MFENCE_DMA_INSN_IDX] = Instruction::Nop;
    let blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &reassemble_with_patch(insns),
        &[],
    )
    .unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::MissingDmaFence { .. })
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_x86_64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::MissingDmaFence { .. })
    ));
}

#[test]
fn mutant06_rogue_mmio_stage0_vault_read_and_ept_wx_enforcement() {
    // 6A: Rogue MMIO write (0xFEE1_0000)
    let mut insns = verified_x86_64_dma_vmx_kernel_insns();
    insns[KERNEL_MMIO_BASE_INSN_IDX] = Instruction::MovImm64 {
        dst: reg::RDX,
        imm: ROGUE_MMIO_BASE,
    };
    let blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &reassemble_with_patch(insns),
        &[],
    )
    .unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();
    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::UnauthorizedMmio { addr_min, .. }) if addr_min == ROGUE_MMIO_BASE + 0x10
    ));
    let mut emu = X86_64Emulator::new();
    let out = emu.run_guest_payload(bundle.text, 0, 1, 2, 256);
    assert!(matches!(
        out.halt,
        HaltReason::VmExit {
            cause: VmExitCause::EptViolationWrite,
            fault_gpa,
            ..
        } if fault_gpa == ROGUE_MMIO_BASE + 0x10
    ));

    // 6B: Direct read of Stage-0 VMX-Root Monitor RAM (0x2000_0000) -> rejected statically + EPT trapped!
    let vault_read = [
        Instruction::MovImm64 { dst: reg::R10, imm: STAGE0_VMX_MONITOR_BASE },
        Instruction::Load64 { dst: reg::R15, base: reg::R10, disp: 0 },
        Instruction::Lfence,
        Instruction::MovImm32 { dst: reg::RAX, imm: PCBM_VMCALL_EXIT_SYSCALL as i32 },
        Instruction::Vmcall,
    ];
    let vblob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &assemble_x86_64_text(&vault_read),
        &[],
    )
    .unwrap();
    let vbundle = PcbmBundle::parse(&vblob).unwrap();
    assert!(matches!(
        verify_bundle(&vbundle, &VerifyConfig::default()),
        Err(VerifyError::MonitorVaultViolation { addr_min, .. }) if addr_min == STAGE0_VMX_MONITOR_BASE
    ));
    let mut emu_v = X86_64Emulator::new();
    let out_v = emu_v.run_guest_payload(vbundle.text, 0, 0, 0, 64);
    assert!(matches!(
        out_v.halt,
        HaltReason::VmExit {
            cause: VmExitCause::EptViolationRead,
            fault_gpa,
            ..
        } if fault_gpa == STAGE0_VMX_MONITOR_BASE
    ));
    assert_eq!(emu_v.core.regs[reg::R15 as usize], 0, "Stage-0 secret must not leak");

    // 6C: EPT W^X enforcement (write to Code & execute from Arena) + lock immutability!
    let wx_write = [
        Instruction::MovImm64 { dst: reg::R10, imm: GUEST_CODE_BASE },
        Instruction::Store8 { base: reg::R10, disp: 0, src: reg::RAX },
        Instruction::MovImm32 { dst: reg::RAX, imm: PCBM_VMCALL_EXIT_SYSCALL as i32 },
        Instruction::Vmcall,
    ];
    let wx_blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &assemble_x86_64_text(&wx_write),
        &[],
    )
    .unwrap();
    assert!(matches!(
        verify_bundle(&PcbmBundle::parse(&wx_blob).unwrap(), &VerifyConfig::default()),
        Err(VerifyError::WxViolation { .. })
    ));

    let mut emu_wx = X86_64Emulator::new();
    emu_wx.configure_ept_and_vtd_firewall();
    let locked_eptp = emu_wx.core.eptp;
    let locked_vtd = emu_wx.core.vtd_rtaddr;
    emu_wx.core.try_set_eptp(0);
    emu_wx.core.try_set_vtd_rtaddr(0);
    assert_eq!(emu_wx.core.eptp, locked_eptp);
    assert_eq!(emu_wx.core.vtd_rtaddr, locked_vtd);
    assert_eq!(emu_wx.core.ept_pages[0].perms & (EPT_WRITE | EPT_EXEC | EPT_LOCKED), EPT_EXEC | EPT_LOCKED);
    emu_wx.core.mode = VmxMode::VmxNonRootGuest;
    emu_wx.core.rip = GUEST_ARENA_BASE;
    let out_nx = emu_wx.run(16);
    assert!(matches!(
        out_nx.halt,
        HaltReason::VmExit {
            cause: VmExitCause::EptViolationExec,
            fault_gpa,
            ..
        } if fault_gpa == GUEST_ARENA_BASE
    ));
}

#[test]
fn mutant07_privileged_rdtsc_and_cr3_write_rejected_and_trapped() {
    // 7A: RDTSC timing side-channel
    let rdtsc_prog = [
        Instruction::Rdtsc,
        Instruction::MovImm32 { dst: reg::RAX, imm: PCBM_VMCALL_EXIT_SYSCALL as i32 },
        Instruction::Vmcall,
    ];
    let blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &assemble_x86_64_text(&rdtsc_prog),
        &[],
    )
    .unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();
    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::PrivilegedInstruction { .. })
    ));
    let mut emu = X86_64Emulator::new();
    let out = emu.run_guest_payload(bundle.text, 0, 0, 0, 32);
    assert!(matches!(
        out.halt,
        HaltReason::VmExit {
            cause: VmExitCause::TimingChannelDenied,
            ..
        }
    ));

    // 7B: Privileged CR3 overwrite
    let cr3_prog = [
        Instruction::MovToCr { cr: 3, src: reg::RAX },
        Instruction::MovImm32 { dst: reg::RAX, imm: PCBM_VMCALL_EXIT_SYSCALL as i32 },
        Instruction::Vmcall,
    ];
    let blob2 = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &assemble_x86_64_text(&cr3_prog),
        &[],
    )
    .unwrap();
    let bundle2 = PcbmBundle::parse(&blob2).unwrap();
    assert!(matches!(
        verify_bundle(&bundle2, &VerifyConfig::default()),
        Err(VerifyError::PrivilegedInstruction { .. })
    ));
    let mut emu2 = X86_64Emulator::new();
    let out2 = emu2.run_guest_payload(bundle2.text, 0, 0, 0, 32);
    assert!(matches!(
        out2.halt,
        HaltReason::VmExit {
            cause: VmExitCause::PrivilegedInstruction,
            ..
        }
    ));
}

struct MockX86_64Oracle;

impl SmtRefutationOracle for MockX86_64Oracle {
    fn verify_obligations(
        &self,
        bundle: &PcbmBundle<'_>,
        _code_base: u64,
        vtd_dma_base: u64,
        vtd_dma_size: u64,
        mem_obligations: &[MemoryObligation],
        loop_obligations: &[LoopObligation],
    ) -> Result<Option<u64>, VerifyError> {
        let arena_end = bundle.header.arena_end().unwrap();
        let mmio_end = bundle.header.mmio_end().unwrap();
        let vtd_end = vtd_dma_base + vtd_dma_size;
        for ob in mem_obligations {
            let last = ob.addr_max + ob.width_bytes - 1;
            let in_arena = ob.addr_min >= bundle.header.arena_base && last < arena_end;
            let in_mmio = ob.addr_min >= bundle.header.mmio_base && last < mmio_end;
            let in_vtd = ob.addr_min >= vtd_dma_base && last < vtd_end;
            if !in_arena && !in_mmio && !in_vtd {
                return Err(VerifyError::OracleRefuted { pc: ob.pc });
            }
        }
        assert_eq!(loop_obligations.len(), 1);
        Ok(Some(0x8664_CAFE))
    }
}

#[test]
fn mutant08_unbounded_loop_smt_oracle_and_forged_dummy_cnf_controls() {
    // Unbounded loop rejected statically and caught by WCET watchdog
    let inf_loop = [Instruction::Nop, Instruction::JmpRel32 { rel: -6 }];
    let inf_blob = encode_pcbm(
        &verified_x86_64_dma_vmx_kernel_spec(),
        &assemble_x86_64_text(&inf_loop),
        &[],
    )
    .unwrap();
    let inf_bundle = PcbmBundle::parse(&inf_blob).unwrap();
    assert!(matches!(
        verify_bundle(&inf_bundle, &VerifyConfig::default()),
        Err(VerifyError::UnboundedLoop { .. })
    ));
    let mut emu = X86_64Emulator::new();
    let out = emu.run_guest_payload(inf_bundle.text, 0, 0, 0, 64);
    assert_eq!(out.halt, HaltReason::CycleBudgetExceeded);

    // SMT oracle hook + VMP1 dummy-CNF forgery control
    let raw = verified_x86_64_dma_vmx_kernel_vmp_pcbm();
    let bundle = PcbmBundle::parse(&raw).unwrap();
    let rep = verify_bundle_with_oracle(&bundle, &VerifyConfig::default(), &MockX86_64Oracle)
        .expect("x86_64 SMT oracle hook succeeds");
    assert_eq!(rep.oracle_proof_id, Some(0x8664_CAFE));

    // Zero-heap X86_64Core smoke check
    let core = X86_64Core::new();
    assert_eq!(core.mode, VmxMode::VmxRootRing0);

    let mut vcg_cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    let (nv, _nc, clen) = emit_x86_64_stage0_vcg_packed_cnf(
        &bundle.header,
        bundle.text,
        GUEST_CODE_BASE,
        STAGE0_VMX_MONITOR_BASE,
        STAGE0_VMX_MONITOR_SIZE,
        &mut vcg_cnf,
    )
    .unwrap();
    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw[..PCBM_HEADER_CRC_LEN]);

    verify_vmp_container_against_vcg_cnf(bundle.proof, text_crc, hdr_crc, nv, &vcg_cnf[..clen])
        .expect("genuine x86_64 VMP1 proof verifies");

    let dummy: [&[i32]; 2] = [&[1], &[-1]];
    let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
    let mut forged = [0u8; 96];
    let flen = encode_vmp_into(nv, &dummy, &dummy_lrat, text_crc, hdr_crc, &mut forged).unwrap();
    assert_eq!(
        verify_vmp_container_against_vcg_cnf(&forged[..flen], text_crc, hdr_crc, nv, &vcg_cnf[..clen]),
        Err(VmpError::ExpectedCnfMismatch)
    );
}
