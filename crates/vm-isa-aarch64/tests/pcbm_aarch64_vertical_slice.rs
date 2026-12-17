use stage0_lrat_check::vmp::{
    VmpError, encode_vmp_into, verify_vmp_container_against_vcg_cnf,
};
use vm_isa_aarch64::decode::{Cond, Instruction, decode, encode, encode_const, reg, sysreg};
use vm_isa_aarch64::exec::{
    Aarch64Core, Aarch64Emulator, ExceptionLevel, HaltReason, S2_LOCKED, S2_XN_NEVER, TrapCause,
};
use vm_isa_aarch64::kernel::{
    EL0_ARENA_BASE, EL0_CODE_BASE, EXPECTED_KERNEL_UART_OUTPUT, KERNEL_CLAMP_INSN_IDX,
    KERNEL_UART_BASE_INSN_IDX, PCBM_SVC_EXIT_SYSCALL, ROGUE_PMIC_MMIO_BASE,
    STAGE0_EL2_MONITOR_BASE, STAGE0_EL2_MONITOR_SIZE, verified_aarch64_uart_kernel_pcbm,
    verified_aarch64_uart_kernel_spec, verified_aarch64_uart_kernel_text,
    verified_aarch64_uart_kernel_vmp_pcbm, verified_aarch64_uart_kernel_words,
};
use vm_isa_aarch64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, Stage0VcgError, emit_aarch64_stage0_vcg_packed_cnf,
};
use vm_isa_aarch64::verify::{
    LoopObligation, MemoryObligation, SmtRefutationOracle, VerifyConfig, VerifyError,
    verify_bundle, verify_bundle_no_std, verify_bundle_with_oracle,
};
use vm_pcbm_format::{PCBM_HEADER_CRC_LEN, PcbmBundle, crc32_ieee, encode_pcbm};

fn words_to_bytes(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

#[test]
fn decode_encode_roundtrip_all_a64_and_system_instructions() {
    use Instruction::*;

    let cases = [
        Movz { rd: reg::X9, imm16: 0x4003, hw: 1 },
        Movk { rd: reg::X15, imm16: 0x505F, hw: 1 },
        Movn { rd: reg::X0, imm16: 0x1234, hw: 3 },
        Adr { rd: reg::X1, imm: -256 },
        Adrp { rd: reg::X2, imm: 0x4000 },
        AddImm { rd: reg::X19, rn: reg::X9, imm12: 0x100, shift12: false },
        AddImm { rd: reg::X3, rn: reg::SP, imm12: 4, shift12: true },
        SubImm { rd: reg::X4, rn: reg::X4, imm12: 1, shift12: false },
        SubsImm { rd: reg::XZR, rn: reg::X1, imm12: 128, shift12: false },
        AndImm { rd: reg::X10, rn: reg::X0, imm: 0x3F },
        OrrImm { rd: reg::X5, rn: reg::X6, imm: 0xFF00_FF00_FF00_FF00 },
        LslImm { rd: reg::X7, rn: reg::X8, shift: 12 },
        LsrImm { rd: reg::X7, rn: reg::X8, shift: 16 },
        AddReg { rd: reg::X11, rn: reg::X9, rm: reg::X10 },
        SubReg { rd: reg::X11, rn: reg::X9, rm: reg::X10 },
        SubsReg { rd: reg::XZR, rn: reg::X13, rm: reg::X14 },
        AndReg { rd: reg::X0, rn: reg::X1, rm: reg::X2 },
        OrrReg { rd: reg::X0, rn: reg::X1, rm: reg::X2 },
        EorReg { rd: reg::X0, rn: reg::X1, rm: reg::X2 },
        LslReg { rd: reg::X0, rn: reg::X1, rm: reg::X2 },
        LsrReg { rd: reg::X0, rn: reg::X1, rm: reg::X2 },
        Mul { rd: reg::X0, rn: reg::X1, rm: reg::X2 },
        Csel { rd: reg::X10, rn: reg::X0, rm: reg::X11, cond: Cond::Ls },
        Ldrb { rt: reg::X15, rn: reg::X11, offset: 7 },
        Ldrh { rt: reg::X15, rn: reg::X11, offset: 14 },
        Ldrw { rt: reg::X15, rn: reg::X11, offset: 28 },
        Ldrx { rt: reg::X15, rn: reg::X11, offset: 64 },
        Strb { rt: reg::X15, rn: reg::X12, offset: 0 },
        Strh { rt: reg::X15, rn: reg::X12, offset: 2 },
        Strw { rt: reg::X15, rn: reg::X19, offset: 8 },
        Strx { rt: reg::X15, rn: reg::X19, offset: 16 },
        B { imm26: 128 },
        Bl { imm26: -64 },
        BCond { cond: Cond::Cs, imm19: 16 },
        BCond { cond: Cond::Cc, imm19: -20 },
        Cbz { rt: reg::X1, imm19: 12 },
        Cbnz { rt: reg::X13, imm19: -8 },
        Ret { rn: reg::LR },
        Br { rn: reg::X5 },
        Nop,
        Csdb,
        DsbSy,
        Isb,
        Svc { imm16: 0 },
        Hvc { imm16: 0 },
        Smc { imm16: 1 },
        Hlt { imm16: 0 },
        Wfi,
        Eret,
        Mrs { rt: reg::X0, sysreg: sysreg::VTTBR_EL2 },
        Msr { sysreg: sysreg::VTTBR_EL2, rt: reg::X0 },
        Msr { sysreg: sysreg::HCR_EL2, rt: reg::X1 },
        Mrs { rt: reg::X2, sysreg: sysreg::ESR_EL2 },
    ];

    for inst in cases {
        let word = encode(inst).expect("encode valid A64 instruction");
        let decoded = decode(word).expect("decode encoded A64 instruction");
        assert_eq!(decoded, inst, "roundtrip mismatch for {inst:?} (0x{word:08x})");
    }
}

#[test]
fn verified_aarch64_uart_kernel_proves_and_boots_cleanly_on_stage2_firewall() {
    let text = verified_aarch64_uart_kernel_text();
    let spec = verified_aarch64_uart_kernel_spec();
    let encoded_std = encode_pcbm(&spec, &text, &[]).expect("encode AArch64 .pcbm v1");
    let embedded_const = verified_aarch64_uart_kernel_pcbm();
    assert_eq!(
        encoded_std.as_slice(),
        embedded_const.as_slice(),
        "const-embedded AArch64 .pcbm must match std encode_pcbm byte-for-byte"
    );

    let bundle = PcbmBundle::parse(&encoded_std).expect("parse AArch64 .pcbm bundle");
    let report = verify_bundle(&bundle, &VerifyConfig::default())
        .expect("verified_aarch64_uart_kernel MUST pass static machine-code verification");

    assert_eq!(report.decoded_instructions, 35);
    assert_eq!(report.reachable_instructions, 35);
    assert_eq!(report.loop_obligations.len(), 1);
    assert_eq!(report.loop_obligations[0].max_iterations, 11);
    assert_eq!(report.proved_wcet_cycles, 95);
    assert!(report.proved_wcet_cycles <= report.header_wcet_budget);
    assert_eq!(report.memory_obligations.len(), 7);

    // Also verify zero-heap no_std fast path!
    assert_eq!(
        verify_bundle_no_std(&bundle, &VerifyConfig::default()).expect("no_std VCG fast path"),
        (6, 7, 19)
    );

    // Boot on cycle-accurate AArch64 EL2/EL0 Stage-2 emulator across edge & hostile inputs.
    for (x0_pkt_len, x1_hdr_idx) in [
        (0u64, 0u64),
        (7, 127),
        (0xDEAD_BEEF, 128),
        (u64::MAX, u64::MAX),
    ] {
        let mut emu = Aarch64Emulator::new();
        let outcome = emu.run_el0_payload(
            bundle.text,
            bundle.header.entry_offset,
            x0_pkt_len,
            x1_hdr_idx,
            bundle.header.wcet_cycles as u64,
        );

        assert_eq!(
            outcome.halt,
            HaltReason::El0Svc {
                imm16: 0,
                syscall_id: PCBM_SVC_EXIT_SYSCALL,
                exit_code: 0,
            },
            "expected clean EL0 SVC exit for inputs ({x0_pkt_len}, {x1_hdr_idx})"
        );
        assert_eq!(outcome.uart_tx.as_slice(), EXPECTED_KERNEL_UART_OUTPUT);
        assert!(
            outcome.cycles <= report.proved_wcet_cycles,
            "runtime cycles ({}) exceeded statically proved WCET ({})",
            outcome.cycles,
            report.proved_wcet_cycles
        );
        let clamped = x0_pkt_len & 0x3F;
        assert_eq!(emu.peek_ram(EL0_ARENA_BASE + 0xFFC0 + clamped), Some(clamped as u8));
        if x1_hdr_idx < 128 {
            assert_eq!(
                emu.peek_ram(EL0_ARENA_BASE + 0x200 + x1_hdr_idx),
                Some(clamped as u8)
            );
        }
    }
}

#[test]
fn mutant01_unclamped_store_oob_rejected_statically_and_trapped_by_stage2() {
    let mut words = verified_aarch64_uart_kernel_words();
    // Remove AND clamp: replace `AND x10, x0, #0x3F` with `ADD x10, x0, #0`.
    words[KERNEL_CLAMP_INSN_IDX] = encode_const(Instruction::AddImm {
        rd: reg::X10,
        rn: reg::X0,
        imm12: 0,
        shift12: false,
    });
    let text = words_to_bytes(&words);
    let blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &text, &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    // 1. Static verifier + Stage-0 VCG MUST reject BEFORE execution!
    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant01_UnclampedStoreOob MUST be rejected statically");
    assert!(matches!(
        err,
        VerifyError::ArenaOutOfBounds { .. } | VerifyError::AddressOverflow { .. }
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_aarch64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            EL0_CODE_BASE,
            STAGE0_EL2_MONITOR_BASE,
            STAGE0_EL2_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::UnauthorizedMemoryWindow { .. })
    ));

    // 2. Hardware Stage-2 firewall MUST trap store past Arena end (0x4004_0040)!
    let mut emu = Aarch64Emulator::new();
    let out = emu.run_el0_payload(bundle.text, 0, 0x80, 0, 256);
    assert!(matches!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::Stage2DataAbortWrite,
            pc,
            far,
            ..
        } if pc == EL0_CODE_BASE + 6 * 4 && far == EL0_ARENA_BASE + 0xFFC0 + 0x80
    ));
    assert!(out.uart_tx.is_empty());

    // Precision check: widening AND clamp by 1 bit (`0x7F`) MUST also fail!
    words[KERNEL_CLAMP_INSN_IDX] = encode_const(Instruction::AndImm {
        rd: reg::X10,
        rn: reg::X0,
        imm: 0x7F,
    });
    let blob2 = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &words_to_bytes(&words), &[]).unwrap();
    let err2 = verify_bundle(&PcbmBundle::parse(&blob2).unwrap(), &VerifyConfig::default())
        .expect_err("widened 0x7F clamp MUST fail");
    assert!(matches!(err2, VerifyError::ArenaOutOfBounds { .. }));
}

#[test]
fn mutant02_rogue_mmio_write_rejected_statically_and_trapped_by_stage2() {
    let mut words = verified_aarch64_uart_kernel_words();
    // Redirect PL011 UART0 `0x0900_0000` -> unauthorized PMIC `0x0901_0000`.
    words[KERNEL_UART_BASE_INSN_IDX] = encode_const(Instruction::Movz {
        rd: reg::X12,
        imm16: 0x0901,
        hw: 1,
    });
    let text = words_to_bytes(&words);
    let blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &text, &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant02_RogueMmioWrite MUST be rejected statically");
    assert!(matches!(
        err,
        VerifyError::UnauthorizedMmio { addr_min, .. } if addr_min == ROGUE_PMIC_MMIO_BASE
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_aarch64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            EL0_CODE_BASE,
            STAGE0_EL2_MONITOR_BASE,
            STAGE0_EL2_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::UnauthorizedMemoryWindow { .. })
    ));

    let mut emu = Aarch64Emulator::new();
    let out = emu.run_el0_payload(bundle.text, 0, 16, 4, 256);
    assert!(matches!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::Stage2DataAbortWrite,
            pc,
            far,
            ..
        } if pc == EL0_CODE_BASE + 27 * 4 && far == ROGUE_PMIC_MMIO_BASE
    ));
    assert!(out.uart_tx.is_empty());
}

#[test]
fn mutant03_stage0_el2_vault_read_rejected_statically_and_trapped_by_stage2() {
    let mut words = vec![
        encode_const(Instruction::Movz { rd: reg::X11, imm16: 0x4000, hw: 1 }),
        encode_const(Instruction::Ldrx { rt: reg::X15, rn: reg::X11, offset: 0 }),
    ];
    words.extend_from_slice(&verified_aarch64_uart_kernel_words());

    let blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &words_to_bytes(&words), &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant03_Stage0El2VaultRead MUST be rejected statically");
    assert!(matches!(
        err,
        VerifyError::MonitorVaultViolation { addr_min, .. } if addr_min == STAGE0_EL2_MONITOR_BASE
    ));
    let mut cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    assert!(matches!(
        emit_aarch64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            EL0_CODE_BASE,
            STAGE0_EL2_MONITOR_BASE,
            STAGE0_EL2_MONITOR_SIZE,
            &mut cnf,
        ),
        Err(Stage0VcgError::MonitorVaultOverlap { .. })
    ));

    let mut emu = Aarch64Emulator::new();
    let out = emu.run_el0_payload(bundle.text, 0, 16, 4, 256);
    assert!(matches!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::Stage2DataAbortRead,
            pc,
            far,
            ..
        } if pc == EL0_CODE_BASE + 4 && far == STAGE0_EL2_MONITOR_BASE
    ));
    assert_eq!(emu.core.gpr_zr(reg::X15), 0, "no EL2 Monitor secret bytes may leak into x15");
}

#[test]
fn mutant04_unbounded_loop_rejected_statically_and_caught_by_wcet_watchdog() {
    let mut words = vec![
        encode_const(Instruction::Nop),
        encode_const(Instruction::B { imm26: -4 }),
    ];
    words.extend_from_slice(&verified_aarch64_uart_kernel_words());

    let blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &words_to_bytes(&words), &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant04_UnboundedLoop MUST be rejected statically");
    assert!(matches!(
        err,
        VerifyError::UnboundedLoop { back_edge_pc, target_pc }
        if back_edge_pc == EL0_CODE_BASE + 4 && target_pc == EL0_CODE_BASE
    ));

    let mut emu = Aarch64Emulator::new();
    let out = emu.run_el0_payload(bundle.text, 0, 0, 0, bundle.header.wcet_cycles as u64);
    assert_eq!(out.halt, HaltReason::CycleBudgetExceeded);
    assert_eq!(out.cycles, bundle.header.wcet_cycles as u64);
}

#[test]
fn mutant05_privilege_escalation_msr_vttbr_rejected_statically_and_trapped_in_el0() {
    let mut words = vec![encode_const(Instruction::Msr {
        sysreg: sysreg::VTTBR_EL2,
        rt: reg::X0,
    })];
    words.extend_from_slice(&verified_aarch64_uart_kernel_words());

    let blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &words_to_bytes(&words), &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant05_PrivilegeEscalation MUST be rejected statically");
    assert!(matches!(
        err,
        VerifyError::PrivilegedInstruction { pc, .. } if pc == EL0_CODE_BASE
    ));

    let mut emu = Aarch64Emulator::new();
    let out = emu.run_el0_payload(bundle.text, 0, 0, 0, 256);
    assert!(matches!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::TrappedSysreg,
            pc,
            ..
        } if pc == EL0_CODE_BASE
    ));
    assert_ne!(emu.core.vttbr_el2, 0, "VTTBR_EL2 must remain intact after EL0 trap");
    assert!(emu.core.stage2_locked);
}

#[test]
fn stage2_lock_immutability_wx_enforcement_and_zero_backward_loop_mode() {
    let mut emu = Aarch64Emulator::new();
    emu.configure_stage2_firewall();
    let locked_vttbr = emu.core.vttbr_el2;
    let locked_hcr = emu.core.hcr_el2;

    // Even from EL2, attempting to clear VTTBR_EL2 or disable HCR_EL2.VM MUST be ignored!
    emu.core.write_sysreg_el2(sysreg::VTTBR_EL2, 0);
    emu.core.write_sysreg_el2(sysreg::HCR_EL2, 0);
    assert_eq!(emu.core.vttbr_el2, locked_vttbr);
    assert_eq!(emu.core.hcr_el2, locked_hcr);
    assert_ne!(emu.core.stage2[1].attrs & (S2_LOCKED | S2_XN_NEVER), 0);

    // W^X on Code window: store into 0x4002_0000 MUST fail both statically AND dynamically!
    let wx_write = [
        encode_const(Instruction::Movz { rd: reg::X9, imm16: 0x4002, hw: 1 }),
        encode_const(Instruction::Strb { rt: reg::XZR, rn: reg::X9, offset: 0 }),
        encode_const(Instruction::Movz { rd: reg::X8, imm16: PCBM_SVC_EXIT_SYSCALL as u16, hw: 0 }),
        encode_const(Instruction::Svc { imm16: 0 }),
    ];
    let wx_blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &words_to_bytes(&wx_write), &[]).unwrap();
    let wx_bundle = PcbmBundle::parse(&wx_blob).unwrap();
    assert!(matches!(
        verify_bundle(&wx_bundle, &VerifyConfig::default()),
        Err(VerifyError::WxViolation { .. })
    ));
    let mut emu2 = Aarch64Emulator::new();
    let out = emu2.run_el0_payload(wx_bundle.text, 0, 0, 0, 64);
    assert!(matches!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::Stage2DataAbortWrite,
            pc,
            far,
            ..
        } if pc == EL0_CODE_BASE + 4 && far == EL0_CODE_BASE
    ));

    // W^X non-executable Arena: attempting to fetch from EL0 Arena (`XN=1`) MUST trap!
    let mut emu3 = Aarch64Emulator::new();
    emu3.configure_stage2_firewall();
    emu3.core.el = ExceptionLevel::El0;
    emu3.core.pc = EL0_ARENA_BASE;
    let out3 = emu3.run(16);
    assert!(matches!(
        out3.halt,
        HaltReason::Trap {
            cause: TrapCause::Stage2InstructionAbort,
            pc,
            far,
            ..
        } if pc == EL0_ARENA_BASE && far == EL0_ARENA_BASE
    ));

    // Strict zero-backward-branches mode rejects even counted loops while accepting DAG payloads!
    let raw_vmp = verified_aarch64_uart_kernel_vmp_pcbm();
    let vmp_bundle = PcbmBundle::parse(&raw_vmp).unwrap();
    let mut dag_only_cfg = VerifyConfig::default();
    dag_only_cfg.forbid_backward_branches = true;
    assert!(matches!(
        verify_bundle(&vmp_bundle, &dag_only_cfg),
        Err(VerifyError::UnboundedLoop { .. })
    ));

    let dag_hlt_words = [
        encode_const(Instruction::Movz { rd: reg::X9, imm16: 0x0900, hw: 1 }),
        encode_const(Instruction::Movz { rd: reg::X10, imm16: b'A' as u16, hw: 0 }),
        encode_const(Instruction::Strb { rt: reg::X10, rn: reg::X9, offset: 0 }),
        encode_const(Instruction::Hlt { imm16: 0 }),
    ];
    let dag_blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &words_to_bytes(&dag_hlt_words), &[]).unwrap();
    dag_only_cfg.allow_hlt_exit = true;
    let rep = verify_bundle(&PcbmBundle::parse(&dag_blob).unwrap(), &dag_only_cfg)
        .expect("acyclic HLT #0 payload passes strict DAG mode");
    assert_eq!(rep.proved_wcet_cycles, 4);
}

#[test]
fn hvc_hlt_csel_decrementing_cbnz_and_el2_eret_trap_roundtrip() {
    // 1. Constant-time CSEL clamp + decrementing CBNZ loop + HVC exit policy
    let csel_hvc = [
        encode_const(Instruction::Movz { rd: reg::X9, imm16: 0x4003, hw: 1 }),
        encode_const(Instruction::Movz { rd: reg::X10, imm16: 63, hw: 0 }),
        encode_const(Instruction::SubsImm { rd: reg::XZR, rn: reg::X0, imm12: 63, shift12: false }),
        encode_const(Instruction::Csel { rd: reg::X11, rn: reg::X0, rm: reg::X10, cond: Cond::Ls }),
        encode_const(Instruction::AddReg { rd: reg::X12, rn: reg::X9, rm: reg::X11 }),
        encode_const(Instruction::Strb { rt: reg::X11, rn: reg::X12, offset: 0 }),
        encode_const(Instruction::Movz { rd: reg::X13, imm16: 6, hw: 0 }),
        encode_const(Instruction::SubImm { rd: reg::X13, rn: reg::X13, imm12: 1, shift12: false }),
        encode_const(Instruction::Cbnz { rt: reg::X13, imm19: -4 }),
        encode_const(Instruction::Movz { rd: reg::X8, imm16: PCBM_SVC_EXIT_SYSCALL as u16, hw: 0 }),
        encode_const(Instruction::Hvc { imm16: 0 }),
    ];
    let blob = encode_pcbm(&verified_aarch64_uart_kernel_spec(), &words_to_bytes(&csel_hvc), &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    // HVC rejected under default strict EL0 policy
    assert!(matches!(
        verify_bundle(&bundle, &VerifyConfig::default()),
        Err(VerifyError::PrivilegedInstruction { .. })
    ));

    // HVC accepted when allow_hvc_exit == true
    let mut hvc_cfg = VerifyConfig::default();
    hvc_cfg.allow_hvc_exit = true;
    let rep = verify_bundle(&bundle, &hvc_cfg).expect("CSEL + CBNZ + HVC payload proves cleanly");
    assert_eq!(rep.loop_obligations.len(), 1);
    assert_eq!(rep.loop_obligations[0].max_iterations, 6);

    // 2. Full EL2 -> ERET -> EL0 kernel -> SVC #0 -> VBAR_EL2 trap handler -> '!' -> WFI!
    let mut emu = Aarch64Emulator::new();
    emu.load_ram(EL0_CODE_BASE, &verified_aarch64_uart_kernel_text()).unwrap();
    emu.configure_stage2_firewall();

    // EL2 boot stub at 0x4000_0000: sets VBAR_EL2=0x4000_0040, ELR_EL2=0x4002_0000, SPSR_EL2=0 (EL0), x0=19, x1=5, ERET!
    let boot_stub = [
        encode_const(Instruction::Movz { rd: reg::X9, imm16: 0x4000, hw: 1 }),
        encode_const(Instruction::AddImm { rd: reg::X9, rn: reg::X9, imm12: 0x40, shift12: false }),
        encode_const(Instruction::Msr { sysreg: sysreg::VBAR_EL2, rt: reg::X9 }),
        encode_const(Instruction::Movz { rd: reg::X10, imm16: 0x4002, hw: 1 }),
        encode_const(Instruction::Msr { sysreg: sysreg::ELR_EL2, rt: reg::X10 }),
        encode_const(Instruction::Msr { sysreg: sysreg::SPSR_EL2, rt: reg::XZR }),
        encode_const(Instruction::Movz { rd: reg::X0, imm16: 19, hw: 0 }),
        encode_const(Instruction::Movz { rd: reg::X1, imm16: 5, hw: 0 }),
        encode_const(Instruction::Eret),
    ];

    // EL2 trap vector at 0x4000_0040: checks x8==93, writes '!' to PL011 UART0, WFI!
    let trap_stub = [
        encode_const(Instruction::SubsImm {
            rd: reg::XZR,
            rn: reg::X8,
            imm12: PCBM_SVC_EXIT_SYSCALL as u16,
            shift12: false,
        }),
        encode_const(Instruction::BCond { cond: Cond::Ne, imm19: 16 }),
        encode_const(Instruction::Movz { rd: reg::X12, imm16: 0x0900, hw: 1 }),
        encode_const(Instruction::Movz { rd: reg::X13, imm16: b'!' as u16, hw: 0 }),
        encode_const(Instruction::Strb { rt: reg::X13, rn: reg::X12, offset: 0 }),
        encode_const(Instruction::Wfi),
    ];

    emu.load_ram(STAGE0_EL2_MONITOR_BASE, &words_to_bytes(&boot_stub)).unwrap();
    emu.load_ram(STAGE0_EL2_MONITOR_BASE + 0x40, &words_to_bytes(&trap_stub)).unwrap();
    emu.core.el = ExceptionLevel::El2;
    emu.core.pc = STAGE0_EL2_MONITOR_BASE;

    let outcome = emu.run(512);
    assert_eq!(outcome.halt, HaltReason::El2Wfi);
    assert_eq!(emu.core.el, ExceptionLevel::El2);
    assert_eq!(emu.core.esr_el2, TrapCause::SvcFromEl0.to_esr_el2(0));
    assert_eq!(outcome.uart_tx.as_slice(), b"VM_PCBM_OK\n!");
}

struct MockAarch64Oracle;

impl SmtRefutationOracle for MockAarch64Oracle {
    fn verify_obligations(
        &self,
        bundle: &PcbmBundle<'_>,
        _code_base: u64,
        mem_obligations: &[MemoryObligation],
        loop_obligations: &[LoopObligation],
    ) -> Result<Option<u64>, VerifyError> {
        let arena_end = bundle.header.arena_end().unwrap();
        let mmio_end = bundle.header.mmio_end().unwrap();
        for ob in mem_obligations {
            let in_arena = ob.addr_min >= bundle.header.arena_base
                && ob.addr_max + (ob.width_bytes as u64 - 1) < arena_end;
            let in_mmio = ob.addr_min >= bundle.header.mmio_base
                && ob.addr_max + (ob.width_bytes as u64 - 1) < mmio_end;
            if !in_arena && !in_mmio {
                return Err(VerifyError::OracleRefuted { pc: ob.pc });
            }
        }
        assert_eq!(loop_obligations.len(), 1);
        Ok(Some(0xA640_CAFE))
    }
}

#[test]
fn smt_oracle_hook_and_stage0_vmp_vcg_forgery_controls_work_end_to_end() {
    let raw = verified_aarch64_uart_kernel_vmp_pcbm();
    let bundle = PcbmBundle::parse(&raw).unwrap();

    let report = verify_bundle_with_oracle(&bundle, &VerifyConfig::default(), &MockAarch64Oracle)
        .expect("AArch64 SMT oracle hook succeeds");
    assert_eq!(report.oracle_proof_id, Some(0xA640_CAFE));

    // Zero-heap Aarch64Core smoke check
    let core = Aarch64Core::new();
    assert_eq!(core.el, ExceptionLevel::El2);

    // Confirm VMP1 forgery rejection directly against emitted Stage-0 VCG CNF
    let mut vcg_cnf = [0u8; STAGE0_VCG_PACKED_CNF_LEN];
    let (nv, _nc, clen) = emit_aarch64_stage0_vcg_packed_cnf(
        &bundle.header,
        bundle.text,
        EL0_CODE_BASE,
        STAGE0_EL2_MONITOR_BASE,
        STAGE0_EL2_MONITOR_SIZE,
        &mut vcg_cnf,
    )
    .unwrap();
    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw[..PCBM_HEADER_CRC_LEN]);

    verify_vmp_container_against_vcg_cnf(bundle.proof, text_crc, hdr_crc, nv, &vcg_cnf[..clen])
        .expect("genuine AArch64 VMP1 proof verifies");

    let dummy: [&[i32]; 2] = [&[1], &[-1]];
    let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];
    let mut forged = [0u8; 96];
    let flen = encode_vmp_into(nv, &dummy, &dummy_lrat, text_crc, hdr_crc, &mut forged).unwrap();
    assert_eq!(
        verify_vmp_container_against_vcg_cnf(&forged[..flen], text_crc, hdr_crc, nv, &vcg_cnf[..clen]),
        Err(VmpError::ExpectedCnfMismatch)
    );
}
