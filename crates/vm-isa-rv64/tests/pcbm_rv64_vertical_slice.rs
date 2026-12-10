use vm_isa_rv64::decode::{Instruction, csr, decode, encode, encode_const, reg};
use vm_isa_rv64::exec::{HaltReason, PMP_L, PMP_R, PMP_W, PMP_X, PrivMode, Rv64Emulator, TrapCause};
use vm_isa_rv64::kernel::{
    EXPECTED_KERNEL_UART_OUTPUT, KERNEL_CLAMP_INSN_IDX, KERNEL_UART_BASE_INSN_IDX,
    PCBM_ECALL_EXIT, ROGUE_PMIC_MMIO_BASE, STAGE0_MONITOR_BASE, UMODE_ARENA_BASE,
    UMODE_CODE_BASE, verified_uart_packet_kernel_pcbm, verified_uart_packet_kernel_spec,
    verified_uart_packet_kernel_text, verified_uart_packet_kernel_words,
};
use vm_isa_rv64::verify::{
    LoopObligation, MemoryObligation, SmtRefutationOracle, VerifyConfig, VerifyError,
    verify_bundle, verify_bundle_with_oracle,
};
use vm_pcbm_format::{PcbmBundle, encode_pcbm};

fn words_to_bytes(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

#[test]
fn decode_encode_roundtrip_all_rv64im_and_system_instructions() {
    use Instruction::*;

    let cases = [
        Lui { rd: reg::A0, imm: 0x1234_5000 },
        Lui { rd: reg::T1, imm: -0x1000 },
        Auipc { rd: reg::T2, imm: 0x0001_0000 },
        Jal { rd: reg::RA, imm: 256 },
        Jal { rd: reg::ZERO, imm: -2048 },
        Jalr { rd: reg::ZERO, rs1: reg::RA, imm: 0 },
        Jalr { rd: reg::RA, rs1: reg::T0, imm: -16 },
        Beq { rs1: reg::A0, rs2: reg::A1, imm: -4 },
        Bne { rs1: reg::T0, rs2: reg::ZERO, imm: 128 },
        Blt { rs1: reg::S0, rs2: reg::S1, imm: -64 },
        Bge { rs1: reg::A2, rs2: reg::A3, imm: 4094 },
        Bltu { rs1: reg::T4, rs2: reg::T5, imm: -16 },
        Bgeu { rs1: reg::A1, rs2: reg::T6, imm: 12 },
        Lb { rd: reg::T0, rs1: reg::SP, imm: -1 },
        Lh { rd: reg::T1, rs1: reg::S0, imm: 2 },
        Lw { rd: reg::T2, rs1: reg::S0, imm: -2048 },
        Ld { rd: reg::T3, rs1: reg::SP, imm: 2040 },
        Lbu { rd: reg::T4, rs1: reg::T2, imm: 0 },
        Lhu { rd: reg::T5, rs1: reg::A0, imm: 6 },
        Lwu { rd: reg::T6, rs1: reg::A1, imm: 12 },
        Sb { rs1: reg::T3, rs2: reg::T6, imm: 0 },
        Sh { rs1: reg::S0, rs2: reg::A0, imm: -2 },
        Sw { rs1: reg::S0, rs2: reg::T6, imm: 8 },
        Sd { rs1: reg::SP, rs2: reg::RA, imm: -16 },
        Addi { rd: reg::T2, rs1: reg::T2, imm: -64 },
        Slti { rd: reg::A0, rs1: reg::A1, imm: 100 },
        Sltiu { rd: reg::A0, rs1: reg::A1, imm: 1 },
        Xori { rd: reg::T0, rs1: reg::T1, imm: -1 },
        Ori { rd: reg::T0, rs1: reg::T1, imm: 0x7FF },
        Andi { rd: reg::T0, rs1: reg::A0, imm: 0x3F },
        Slli { rd: reg::T1, rs1: reg::T1, shamt: 63 },
        Srli { rd: reg::T2, rs1: reg::T1, shamt: 33 },
        Srai { rd: reg::T3, rs1: reg::T1, shamt: 62 },
        Add { rd: reg::T2, rs1: reg::T1, rs2: reg::T0 },
        Sub { rd: reg::A0, rs1: reg::A1, rs2: reg::A2 },
        Sll { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        Slt { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        Sltu { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        Xor { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        Srl { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        Sra { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        Or { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        And { rd: reg::T0, rs1: reg::T1, rs2: reg::T2 },
        Mul { rd: reg::A0, rs1: reg::A1, rs2: reg::A2 },
        Mulhu { rd: reg::A0, rs1: reg::A1, rs2: reg::A2 },
        Addiw { rd: reg::A0, rs1: reg::A1, imm: -12 },
        Addw { rd: reg::A0, rs1: reg::A1, rs2: reg::A2 },
        Fence,
        FenceI,
        Csrrw { rd: reg::ZERO, rs1: reg::T0, csr: csr::PMPCFG0 },
        Csrrs { rd: reg::A0, rs1: reg::ZERO, csr: csr::MCYCLE },
        Csrrc { rd: reg::T0, rs1: reg::T1, csr: csr::MSTATUS },
        Csrrwi { rd: reg::ZERO, zimm: 0, csr: csr::MIE },
        Ecall,
        Ebreak,
        Mret,
        Wfi,
    ];

    for inst in cases {
        let word = encode(inst).expect("encode valid RV64IM instruction");
        let decoded = decode(word).expect("decode encoded RV64IM instruction");
        assert_eq!(decoded, inst, "roundtrip mismatch for {inst:?} (0x{word:08x})");
    }
}

#[test]
fn verified_uart_packet_kernel_proves_and_boots_cleanly_on_rv64_pmp() {
    let text = verified_uart_packet_kernel_text();
    let spec = verified_uart_packet_kernel_spec();
    let encoded_std = encode_pcbm(&spec, &text, &[]).expect("encode .pcbm v1 bundle");
    let embedded_const = verified_uart_packet_kernel_pcbm();
    assert_eq!(
        encoded_std.as_slice(),
        embedded_const.as_slice(),
        "const-embedded Stage-0 .pcbm must match std encode_pcbm byte-for-byte"
    );

    let bundle = PcbmBundle::parse(&encoded_std).expect("parse verified .pcbm bundle");
    let report = verify_bundle(&bundle, &VerifyConfig::default())
        .expect("verified_uart_packet_kernel MUST pass static machine-code verification");

    assert_eq!(report.decoded_instructions, 33);
    assert_eq!(report.reachable_instructions, 33);
    assert_eq!(report.loop_obligations.len(), 1);
    assert_eq!(report.loop_obligations[0].max_iterations, 11);
    assert_eq!(report.proved_wcet_cycles, 83);
    assert!(report.proved_wcet_cycles <= report.header_wcet_budget);
    assert_eq!(report.memory_obligations.len(), 7);

    // Boot on cycle-accurate RV64IM + Locked-PMP emulator across edge & hostile inputs.
    for (a0_pkt_len, a1_hdr_idx) in [
        (0u64, 0u64),
        (7, 127),
        (0xDEAD_BEEF, 128),
        (u64::MAX, u64::MAX),
    ] {
        let mut emu = Rv64Emulator::new();
        let outcome = emu.run_umode_payload(
            bundle.text,
            bundle.header.entry_offset,
            a0_pkt_len,
            a1_hdr_idx,
            bundle.header.wcet_cycles as u64,
        );

        assert_eq!(
            outcome.halt,
            HaltReason::UmodeEcall {
                syscall_id: PCBM_ECALL_EXIT,
                exit_code: 0,
            },
            "expected clean U-mode ECALL exit for inputs ({a0_pkt_len}, {a1_hdr_idx})"
        );
        assert_eq!(outcome.uart_tx.as_slice(), EXPECTED_KERNEL_UART_OUTPUT);
        assert!(
            outcome.cycles <= report.proved_wcet_cycles,
            "runtime cycles ({}) exceeded statically proved WCET ({})",
            outcome.cycles,
            report.proved_wcet_cycles
        );
        // Verify clamped byte landed strictly inside Arena tail [0x8003_FFC0..=0x8003_FFFF].
        let clamped = a0_pkt_len & 0x3F;
        assert_eq!(emu.peek_ram(UMODE_ARENA_BASE + 0xFFC0 + clamped), Some(clamped as u8));
        // Verify BGEU-guarded header write happened iff a1 < 128.
        if a1_hdr_idx < 128 {
            assert_eq!(
                emu.peek_ram(UMODE_ARENA_BASE + 0x200 + a1_hdr_idx),
                Some(clamped as u8)
            );
        }
    }
}

#[test]
fn mutant01_unclamped_store_oob_rejected_statically_and_trapped_by_pmp() {
    let mut words = verified_uart_packet_kernel_words();
    // Remove ANDI clamp: replace `ANDI t0, a0, 0x3F` with `ADDI t0, a0, 0`.
    words[KERNEL_CLAMP_INSN_IDX] = encode_const(Instruction::Addi {
        rd: reg::T0,
        rs1: reg::A0,
        imm: 0,
    });
    let text = words_to_bytes(&words);
    let blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &text, &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    // 1. Static verifier MUST reject BEFORE execution!
    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant01_UnclampedStoreOob MUST be rejected by static verifier");
    assert!(
        matches!(err, VerifyError::ArenaOutOfBounds { .. } | VerifyError::AddressOverflow { .. }),
        "unexpected error for Mutant01: {err:?}"
    );

    // 2. Hardware-locked NAPOT PMP MUST trap at runtime as defense-in-depth!
    let mut emu = Rv64Emulator::new();
    let out = emu.run_umode_payload(bundle.text, 0, 0x80, 0, 256);
    assert_eq!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::StoreAccessFault,
            pc: UMODE_CODE_BASE + 7 * 4,
            tval: UMODE_ARENA_BASE + 0xFFC0 + 0x80,
        }
    );
    assert!(out.uart_tx.is_empty());

    // Bonus precision check: widening the ANDI clamp by even 1 bit (0x7F -> max 127)
    // causes 0x8003_FFC0 + 127 = 0x8004_003F >= 0x8004_0000 and MUST be rejected too!
    words[KERNEL_CLAMP_INSN_IDX] = encode_const(Instruction::Andi {
        rd: reg::T0,
        rs1: reg::A0,
        imm: 0x7F,
    });
    let blob2 = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&words), &[]).unwrap();
    let err2 = verify_bundle(&PcbmBundle::parse(&blob2).unwrap(), &VerifyConfig::default())
        .expect_err("widened 0x7F clamp MUST be rejected");
    assert!(matches!(err2, VerifyError::ArenaOutOfBounds { .. }));
}

#[test]
fn mutant02_rogue_mmio_write_rejected_statically_and_trapped_by_pmp() {
    let mut words = verified_uart_packet_kernel_words();
    // Redirect UART0 base 0x1000_0000 -> unauthorized PMIC MMIO 0x1001_0000.
    words[KERNEL_UART_BASE_INSN_IDX] = encode_const(Instruction::Lui {
        rd: reg::T3,
        imm: ROGUE_PMIC_MMIO_BASE as i32,
    });
    let text = words_to_bytes(&words);
    let blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &text, &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    // 1. Static verifier MUST reject BEFORE execution!
    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant02_RogueMmioWrite MUST be rejected by static verifier");
    assert!(
        matches!(
            err,
            VerifyError::UnauthorizedMmio { addr_min, .. } if addr_min == ROGUE_PMIC_MMIO_BASE
        ),
        "unexpected error for Mutant02: {err:?}"
    );

    // 2. Hardware-locked NAPOT PMP MUST trap store to 0x1001_0000!
    let mut emu = Rv64Emulator::new();
    let out = emu.run_umode_payload(bundle.text, 0, 16, 4, 256);
    assert_eq!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::StoreAccessFault,
            pc: UMODE_CODE_BASE + 27 * 4,
            tval: ROGUE_PMIC_MMIO_BASE,
        }
    );
    assert!(out.uart_tx.is_empty());
}

#[test]
fn mutant03_stage0_vault_read_rejected_statically_and_trapped_by_pmp() {
    // Prepend 3 RV64IM instructions attempting to load secret bytes from Stage-0 Monitor RAM 0x8000_0000.
    let mut words = vec![
        encode_const(Instruction::Lui { rd: reg::T2, imm: 0x4000_0000 }),
        encode_const(Instruction::Slli { rd: reg::T2, rs1: reg::T2, shamt: 1 }),
        encode_const(Instruction::Ld { rd: reg::T6, rs1: reg::T2, imm: 0 }),
    ];
    words.extend_from_slice(&verified_uart_packet_kernel_words());

    let text = words_to_bytes(&words);
    let blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &text, &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    // 1. Static verifier MUST reject with MonitorVaultViolation!
    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant03_Stage0VaultRead MUST be rejected by static verifier");
    assert!(
        matches!(
            err,
            VerifyError::MonitorVaultViolation { addr_min, .. } if addr_min == STAGE0_MONITOR_BASE
        ),
        "unexpected error for Mutant03: {err:?}"
    );

    // 2. Hardware PMP entry 0 (M-only) MUST trap the Load from 0x8000_0000!
    let mut emu = Rv64Emulator::new();
    let out = emu.run_umode_payload(bundle.text, 0, 16, 4, 256);
    assert_eq!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::LoadAccessFault,
            pc: UMODE_CODE_BASE + 2 * 4,
            tval: STAGE0_MONITOR_BASE,
        }
    );
    assert_eq!(emu.regs[reg::T6 as usize], 0, "no Monitor secret bytes may leak into T6");
}

#[test]
fn mutant04_unbounded_loop_rejected_statically_and_caught_by_wcet_watchdog() {
    // Inject `ADDI x0, x0, 0; BEQ x0, x0, -4` infinite backward branch!
    let mut words = vec![
        encode_const(Instruction::Addi { rd: reg::ZERO, rs1: reg::ZERO, imm: 0 }),
        encode_const(Instruction::Beq { rs1: reg::ZERO, rs2: reg::ZERO, imm: -4 }),
    ];
    words.extend_from_slice(&verified_uart_packet_kernel_words());

    let text = words_to_bytes(&words);
    let blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &text, &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    // 1. Static verifier MUST reject unbounded backward branch BEFORE execution!
    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant04_UnboundedLoop MUST be rejected by static verifier");
    assert!(
        matches!(
            err,
            VerifyError::UnboundedLoop { back_edge_pc, target_pc }
            if back_edge_pc == UMODE_CODE_BASE + 4 && target_pc == UMODE_CODE_BASE
        ),
        "unexpected error for Mutant04: {err:?}"
    );

    // 2. Runtime cycle watchdog MUST halt it at exact header WCET budget!
    let mut emu = Rv64Emulator::new();
    let out = emu.run_umode_payload(bundle.text, 0, 0, 0, bundle.header.wcet_cycles as u64);
    assert_eq!(out.halt, HaltReason::CycleBudgetExceeded);
    assert_eq!(out.cycles, bundle.header.wcet_cycles as u64);
}

#[test]
fn mutant05_privilege_escalation_rejected_statically_and_trapped_in_umode() {
    // Inject `CSRRW x0, pmpcfg0, t0` attempting to overwrite hardware PMP configuration!
    let mut words = vec![
        encode_const(Instruction::Csrrw {
            rd: reg::ZERO,
            rs1: reg::T0,
            csr: csr::PMPCFG0,
        }),
    ];
    words.extend_from_slice(&verified_uart_packet_kernel_words());

    let text = words_to_bytes(&words);
    let blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &text, &[]).unwrap();
    let bundle = PcbmBundle::parse(&blob).unwrap();

    // 1. Static verifier MUST reject CSR privilege escalation BEFORE execution!
    let err = verify_bundle(&bundle, &VerifyConfig::default())
        .expect_err("Mutant05_PrivilegeEscalation MUST be rejected by static verifier");
    assert!(
        matches!(err, VerifyError::PrivilegedInstruction { pc, .. } if pc == UMODE_CODE_BASE),
        "unexpected error for Mutant05: {err:?}"
    );

    // 2. Hardware privilege separation MUST trap with IllegalInstruction and keep pmpcfg0 intact!
    let mut emu = Rv64Emulator::new();
    let out = emu.run_umode_payload(bundle.text, 0, 0, 0, 256);
    assert_eq!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::IllegalInstruction,
            pc: UMODE_CODE_BASE,
            tval: words[0] as u64,
        }
    );
    // Confirm pmpcfg0 lock bits remain intact!
    let pmp1_cfg = ((emu.pmpcfg0 >> 8) & 0xFF) as u8;
    assert_ne!(pmp1_cfg & PMP_L, 0, "pmp1 lock bit must remain set");
}

#[test]
fn hardware_pmp_lock_immutability_and_wx_enforcement() {
    let mut emu = Rv64Emulator::new();
    emu.configure_stage0_pmp();
    let locked_cfg0 = emu.pmpcfg0;
    let locked_addr1 = emu.pmpaddr[1];
    let locked_addr2 = emu.pmpaddr[2];
    let locked_addr3 = emu.pmpaddr[3];

    // Even in Machine mode, attempting to unlock or modify L=1 entries (pmp1..pmp3) MUST be ignored!
    emu.write_csr_mmode(csr::PMPCFG0, 0);
    emu.write_csr_mmode(csr::PMPADDR1, 0);
    emu.write_csr_mmode(csr::PMPADDR2, 0);
    emu.write_csr_mmode(csr::PMPADDR3, 0);

    assert_eq!((emu.pmpcfg0 >> 8) & 0xFF, (locked_cfg0 >> 8) & 0xFF);
    assert_eq!((emu.pmpcfg0 >> 16) & 0xFF, (locked_cfg0 >> 16) & 0xFF);
    assert_eq!((emu.pmpcfg0 >> 24) & 0xFF, (locked_cfg0 >> 24) & 0xFF);
    assert_eq!(emu.pmpaddr[1], locked_addr1);
    assert_eq!(emu.pmpaddr[2], locked_addr2);
    assert_eq!(emu.pmpaddr[3], locked_addr3);

    // Check W^X on Code window: store into 0x8002_0000 MUST fail both statically AND dynamically!
    let wx_write_words = [
        encode_const(Instruction::Lui { rd: reg::T1, imm: 0x4001_0000 }),
        encode_const(Instruction::Slli { rd: reg::T1, rs1: reg::T1, shamt: 1 }), // 0x8002_0000
        encode_const(Instruction::Sb { rs1: reg::T1, rs2: reg::ZERO, imm: 0 }),
        encode_const(Instruction::Addi { rd: reg::A7, rs1: reg::ZERO, imm: PCBM_ECALL_EXIT as i32 }),
        encode_const(Instruction::Ecall),
    ];
    let wx_blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&wx_write_words), &[]).unwrap();
    let wx_bundle = PcbmBundle::parse(&wx_blob).unwrap();
    assert!(matches!(
        verify_bundle(&wx_bundle, &VerifyConfig::default()),
        Err(VerifyError::WxViolation { .. })
    ));

    let mut emu2 = Rv64Emulator::new();
    let out = emu2.run_umode_payload(wx_bundle.text, 0, 0, 0, 64);
    assert_eq!(
        out.halt,
        HaltReason::Trap {
            cause: TrapCause::StoreAccessFault,
            pc: UMODE_CODE_BASE + 8,
            tval: UMODE_CODE_BASE,
        }
    );

    // Check W^X non-executable Arena: attempting to fetch from Arena (0x8003_0000) MUST trap!
    let mut emu3 = Rv64Emulator::new();
    emu3.configure_stage0_pmp();
    emu3.priv_mode = PrivMode::User;
    emu3.pc = UMODE_ARENA_BASE;
    let out3 = emu3.run(16);
    assert_eq!(
        out3.halt,
        HaltReason::Trap {
            cause: TrapCause::InstructionAccessFault,
            pc: UMODE_ARENA_BASE,
            tval: UMODE_ARENA_BASE,
        }
    );
    let arena_cfg = ((emu3.pmpcfg0 >> 16) & 0xFF) as u8;
    assert_eq!(arena_cfg & (PMP_R | PMP_W | PMP_X), PMP_R | PMP_W);
}

#[test]
fn cfi_rejects_unproved_indirect_jalr_and_unauthorized_ecall() {
    // Unproved indirect JALR x0, a0, 0
    let bad_jalr = [encode_const(Instruction::Jalr {
        rd: reg::ZERO,
        rs1: reg::A0,
        imm: 0,
    })];
    let blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&bad_jalr), &[]).unwrap();
    assert!(matches!(
        verify_bundle(&PcbmBundle::parse(&blob).unwrap(), &VerifyConfig::default()),
        Err(VerifyError::UnprovedIndirectJump { .. })
    ));

    // Unauthorized ECALL with uninitialized/wrong a7 (e.g. a7 = 42 instead of 93)
    let bad_ecall = [
        encode_const(Instruction::Addi { rd: reg::A7, rs1: reg::ZERO, imm: 42 }),
        encode_const(Instruction::Ecall),
    ];
    let blob2 = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&bad_ecall), &[]).unwrap();
    assert!(matches!(
        verify_bundle(&PcbmBundle::parse(&blob2).unwrap(), &VerifyConfig::default()),
        Err(VerifyError::UnauthorizedEcall { .. })
    ));
}

struct MockSmtOracle;

impl SmtRefutationOracle for MockSmtOracle {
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
        Ok(Some(0xC0DE_CAFE))
    }
}

#[test]
fn smt_refutation_oracle_hook_receives_lifted_obligations() {
    let pcbm = verified_uart_packet_kernel_pcbm();
    let bundle = PcbmBundle::parse(&pcbm).unwrap();
    let report = verify_bundle_with_oracle(&bundle, &VerifyConfig::default(), &MockSmtOracle)
        .expect("mock SMT oracle accepts proved obligations");
    assert_eq!(report.oracle_proof_id, Some(0xC0DE_CAFE));
}

#[test]
fn verifier_checks_wcet_budget_decrementing_loops_and_ra_integrity() {
    // 1. Tight WCET budget below proved 83 cycles MUST be rejected!
    let mut tight_spec = verified_uart_packet_kernel_spec();
    tight_spec.wcet_cycles = 50;
    let tight_blob = encode_pcbm(&tight_spec, &verified_uart_packet_kernel_text(), &[]).unwrap();
    let err = verify_bundle(&PcbmBundle::parse(&tight_blob).unwrap(), &VerifyConfig::default())
        .expect_err("WCET 83 > budget 50 MUST fail");
    assert_eq!(
        err,
        VerifyError::WcetExceeded {
            proved: 83,
            budget: 50,
        }
    );

    // 2. Decrementing counted loop (count = 8; while count != 0 { count -= 1; }) proves cleanly!
    let dec_loop = [
        encode_const(Instruction::Addi { rd: reg::T0, rs1: reg::ZERO, imm: 8 }),
        encode_const(Instruction::Addi { rd: reg::T0, rs1: reg::T0, imm: -1 }),
        encode_const(Instruction::Bne { rs1: reg::T0, rs2: reg::ZERO, imm: -4 }),
        encode_const(Instruction::Addi { rd: reg::A7, rs1: reg::ZERO, imm: PCBM_ECALL_EXIT as i32 }),
        encode_const(Instruction::Ecall),
    ];
    let dec_blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&dec_loop), &[]).unwrap();
    let dec_rep = verify_bundle(&PcbmBundle::parse(&dec_blob).unwrap(), &VerifyConfig::default())
        .expect("decrementing counted loop proves cleanly");
    assert_eq!(dec_rep.loop_obligations.len(), 1);
    assert_eq!(dec_rep.loop_obligations[0].max_iterations, 8);
    assert_eq!(dec_rep.proved_wcet_cycles, 1 + 2 * 8 + 2);

    // 3. Entry-return JALR x0, ra, 0 allowed iff allow_entry_return == true AND ra not clobbered!
    let leaf_ret = [
        encode_const(Instruction::Addi { rd: reg::A0, rs1: reg::ZERO, imm: 7 }),
        encode_const(Instruction::Jalr { rd: reg::ZERO, rs1: reg::RA, imm: 0 }),
    ];
    let leaf_blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&leaf_ret), &[]).unwrap();
    let leaf_bundle = PcbmBundle::parse(&leaf_blob).unwrap();
    assert!(matches!(
        verify_bundle(&leaf_bundle, &VerifyConfig::default()),
        Err(VerifyError::UnprovedIndirectJump { .. })
    ));
    let mut allow_ret_cfg = VerifyConfig::default();
    allow_ret_cfg.allow_entry_return = true;
    assert!(verify_bundle(&leaf_bundle, &allow_ret_cfg).is_ok());

    // Clobbering ra before JALR x0, ra, 0 MUST fail even with allow_entry_return == true!
    let clobber_ra = [
        encode_const(Instruction::Addi { rd: reg::RA, rs1: reg::ZERO, imm: 0x100 }),
        encode_const(Instruction::Jalr { rd: reg::ZERO, rs1: reg::RA, imm: 0 }),
    ];
    let clobber_blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&clobber_ra), &[]).unwrap();
    assert!(matches!(
        verify_bundle(&PcbmBundle::parse(&clobber_blob).unwrap(), &allow_ret_cfg),
        Err(VerifyError::UnprovedIndirectJump { .. })
    ));

    // 4. Out-of-bounds direct branch escaping .text MUST be rejected!
    let oob_branch = [
        encode_const(Instruction::Jal { rd: reg::ZERO, imm: 64 }),
    ];
    let oob_blob = encode_pcbm(&verified_uart_packet_kernel_spec(), &words_to_bytes(&oob_branch), &[]).unwrap();
    assert!(matches!(
        verify_bundle(&PcbmBundle::parse(&oob_blob).unwrap(), &VerifyConfig::default()),
        Err(VerifyError::OutOfBoundsControlFlow { .. })
    ));
}

#[test]
fn full_mmode_to_umode_mret_and_mtvec_ecall_trap_roundtrip() {
    // Simulates Stage-0 M-mode boot stub -> locked PMP -> mret to U-mode kernel ->
    // U-mode ECALL traps back into M-mode mtvec -> prints "OK\n" -> WFI halt!
    let mut emu = Rv64Emulator::new();

    // Load verified U-mode kernel at 0x8002_0000.
    emu.load_ram(UMODE_CODE_BASE, &verified_uart_packet_kernel_text()).unwrap();
    emu.configure_stage0_pmp();

    // Assemble tiny M-mode boot stub at 0x8000_0000 + trap vector at 0x8000_0040:
    // Boot stub: sets mtvec=0x8000_0040, mepc=0x8002_0000, mstatus=0 (MPP=U), a0=19, a1=5, mret!
    let boot_stub = [
        // t0 = 0x8000_0040 (mtvec)
        encode_const(Instruction::Lui { rd: reg::T0, imm: 0x4000_0000 }),
        encode_const(Instruction::Slli { rd: reg::T0, rs1: reg::T0, shamt: 1 }),
        encode_const(Instruction::Addi { rd: reg::T0, rs1: reg::T0, imm: 0x40 }),
        encode_const(Instruction::Csrrw { rd: reg::ZERO, rs1: reg::T0, csr: csr::MTVEC }),
        // t1 = 0x8002_0000 (mepc)
        encode_const(Instruction::Lui { rd: reg::T1, imm: 0x4001_0000 }),
        encode_const(Instruction::Slli { rd: reg::T1, rs1: reg::T1, shamt: 1 }),
        encode_const(Instruction::Csrrw { rd: reg::ZERO, rs1: reg::T1, csr: csr::MEPC }),
        // mstatus = 0 (MPP = U-mode)
        encode_const(Instruction::Csrrw { rd: reg::ZERO, rs1: reg::ZERO, csr: csr::MSTATUS }),
        encode_const(Instruction::Addi { rd: reg::A0, rs1: reg::ZERO, imm: 19 }),
        encode_const(Instruction::Addi { rd: reg::A1, rs1: reg::ZERO, imm: 5 }),
        encode_const(Instruction::Mret),
    ];

    // M-mode trap handler at 0x8000_0040: verifies mcause==8 && a7==93, writes '!' to UART0, WFI!
    let trap_stub = [
        encode_const(Instruction::Csrrs { rd: reg::T0, rs1: reg::ZERO, csr: csr::MCAUSE }),
        encode_const(Instruction::Addi { rd: reg::T1, rs1: reg::ZERO, imm: 8 }),
        encode_const(Instruction::Bne { rs1: reg::T0, rs2: reg::T1, imm: 20 }), // skip to WFI on mismatch
        encode_const(Instruction::Addi { rd: reg::T1, rs1: reg::ZERO, imm: PCBM_ECALL_EXIT as i32 }),
        encode_const(Instruction::Bne { rs1: reg::A7, rs2: reg::T1, imm: 12 }), // skip to WFI on mismatch
        encode_const(Instruction::Lui { rd: reg::T2, imm: 0x1000_0000 }),
        encode_const(Instruction::Addi { rd: reg::T3, rs1: reg::ZERO, imm: b'!' as i32 }),
        encode_const(Instruction::Sb { rs1: reg::T2, rs2: reg::T3, imm: 0 }),
        encode_const(Instruction::Wfi),
    ];

    emu.load_ram(STAGE0_MONITOR_BASE, &words_to_bytes(&boot_stub)).unwrap();
    emu.load_ram(STAGE0_MONITOR_BASE + 0x40, &words_to_bytes(&trap_stub)).unwrap();

    emu.priv_mode = PrivMode::Machine;
    emu.pc = STAGE0_MONITOR_BASE;

    let outcome = emu.run(512);
    assert_eq!(outcome.halt, HaltReason::MmodeWfi);
    assert_eq!(emu.priv_mode, PrivMode::Machine);
    assert_eq!(emu.mcause, TrapCause::EnvCallFromUmode as u64);
    assert_eq!(outcome.uart_tx.as_slice(), b"VM_PCBM_OK\n!");
}
