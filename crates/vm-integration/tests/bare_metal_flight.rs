//! Bare-Metal Closed-Loop Control Flight Integration Suite (`4D CartPole` & `6D Planar Quadrotor`).
//!
//! Verifies end-to-end zero-trust proof-carrying control on `vm-isa-rv64` & `vm-isa-aarch64`:
//! 1. Exact SHA-256 & IEEE CRC32 parity with `physproof-forge` (`1,106 B` CartPole RV64IM,
//!    `1,318 B` Quadrotor RV64IM, `1,450 B` Quadrotor AArch64).
//! 2. Full Stage-0 VCG + `stage0-lrat-check` admission (`STAGE0_VCG_OK -> STAGE0_LRAT_OK`).
//! 3. Deterministic pre-flight rejection of `1-LSB` Q4.11 weight-tampered, `1-bit` `.text`-flipped,
//!    and dummy-CNF forged payloads (`PayloadCrcMismatch`, `TextBindingMismatch`, `ExpectedCnfMismatch`).
//! 4. 100-step closed-loop bare-metal flight proving strict Lyapunov contraction into the certified
//!    trap ball (`V_100 <= V_trap`), bit-for-bit cross-ISA parity (RV64IM == AArch64), zero PMP/Stage-2
//!    violations, intact Monitor RAM vault, and physical divergence when Stage-0 is bypassed on a
//!    tampered payload!

use stage0_lrat_check::{VmpError, encode_vmp_into};
use vm_integration::flight::{
    CARTPOLE4D_C_TRAP_Q20, CARTPOLE4D_INIT_STATE_Q20, CARTPOLE4D_RV64IM_CRC32,
    CARTPOLE4D_RV64IM_HEADER_CRC32, CARTPOLE4D_RV64IM_PAYLOAD_CRC32, CARTPOLE4D_RV64IM_PCBM,
    CARTPOLE4D_RV64IM_SHA256, CARTPOLE4D_SUBLEVEL_C_Q20, QUADROTOR6D_AARCH64_CRC32,
    QUADROTOR6D_AARCH64_HEADER_CRC32, QUADROTOR6D_AARCH64_PAYLOAD_CRC32, QUADROTOR6D_AARCH64_PCBM,
    QUADROTOR6D_AARCH64_SHA256, QUADROTOR6D_C_TRAP_Q20, QUADROTOR6D_INIT_STATE_Q20,
    QUADROTOR6D_RV64IM_CRC32, QUADROTOR6D_RV64IM_HEADER_CRC32, QUADROTOR6D_RV64IM_PAYLOAD_CRC32,
    QUADROTOR6D_RV64IM_PCBM, QUADROTOR6D_RV64IM_SHA256, QUADROTOR6D_SUBLEVEL_C_Q20,
    Stage0AdmissionError, run_aarch64_quadrotor6d_flight, run_rv64_cartpole4d_flight,
    run_rv64_quadrotor6d_flight, sha256_hex, verify_aarch64_controller_stage0,
    verify_rv64_controller_stage0,
};
use vm_pcbm_format::{
    PCBM_HEADER_CRC_LEN, PCBM_HEADER_SIZE, PcbmBundle, PcbmError, PcbmSpec, crc32_ieee,
    encode_pcbm,
};

fn patch_text_word(raw_pcbm: &[u8], word_idx: usize, new_word: u32) -> (Vec<u8>, Vec<u8>) {
    let mut raw_corrupt = raw_pcbm.to_vec();
    let byte_off = PCBM_HEADER_SIZE + word_idx * 4;
    raw_corrupt[byte_off..byte_off + 4].copy_from_slice(&new_word.to_le_bytes());

    let orig = PcbmBundle::parse(raw_pcbm).expect("orig parses");
    let mut new_text = orig.text.to_vec();
    new_text[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&new_word.to_le_bytes());
    let spec = PcbmSpec {
        isa_id: orig.header.isa_id,
        entry_offset: orig.header.entry_offset,
        wcet_cycles: orig.header.wcet_cycles,
        cap_flags: orig.header.cap_flags,
        arena_base: orig.header.arena_base,
        arena_size: orig.header.arena_size,
        mmio_base: orig.header.mmio_base,
        mmio_size: orig.header.mmio_size,
    };
    // Re-wrap tampered .text with original VMP1 proof (bypassing header payload_crc check, hitting VMP1 TextBindingMismatch!)
    let rewrapped_old_proof = encode_pcbm(&spec, &new_text, orig.proof).expect("re-encode");
    (raw_corrupt, rewrapped_old_proof)
}

fn forge_dummy_cnf_pcbm(raw_pcbm: &[u8], word_idx: usize, new_word: u32) -> Vec<u8> {
    let orig = PcbmBundle::parse(raw_pcbm).expect("orig parses");
    let mut new_text = orig.text.to_vec();
    new_text[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&new_word.to_le_bytes());

    let dummy_clauses: [&[i32]; 2] = [&[1], &[-1]];
    let dummy_lrat: [u8; 6] = [b'a', 3, 0, 1, 2, 0];

    let spec = PcbmSpec {
        isa_id: orig.header.isa_id,
        entry_offset: orig.header.entry_offset,
        wcet_cycles: orig.header.wcet_cycles,
        cap_flags: orig.header.cap_flags,
        arena_base: orig.header.arena_base,
        arena_size: orig.header.arena_size,
        mmio_base: orig.header.mmio_base,
        mmio_size: orig.header.mmio_size,
    };
    // Build dummy VMP1 bound to the tampered .text and header CRC (valid LRAT of [[1], [-1]], wrong VCG CNF!)
    let probe_len = {
        let mut tmp = [0u8; 96];
        encode_vmp_into(6, &dummy_clauses, &dummy_lrat, 0, 0, &mut tmp).unwrap()
    };
    let placeholder_proof = vec![0u8; probe_len];
    let probe_pcbm = encode_pcbm(&spec, &new_text, &placeholder_proof).unwrap();
    let hdr_crc = crc32_ieee(&probe_pcbm[..PCBM_HEADER_CRC_LEN]);
    let text_crc = crc32_ieee(&new_text);

    let mut forged_vmp = [0u8; 96];
    let forged_len = encode_vmp_into(
        6,
        &dummy_clauses,
        &dummy_lrat,
        text_crc,
        hdr_crc,
        &mut forged_vmp,
    )
    .unwrap();
    encode_pcbm(&spec, &new_text, &forged_vmp[..forged_len]).unwrap()
}

#[test]
fn verified_controller_pcbm_checksums_match_physproof_forge_bit_for_bit() {
    // 1. 4D CartPole RV64IM (1,106 B)
    assert_eq!(CARTPOLE4D_RV64IM_PCBM.len(), 1106);
    assert_eq!(sha256_hex(CARTPOLE4D_RV64IM_PCBM), CARTPOLE4D_RV64IM_SHA256);
    assert_eq!(crc32_ieee(CARTPOLE4D_RV64IM_PCBM), CARTPOLE4D_RV64IM_CRC32);
    let cp = PcbmBundle::parse(CARTPOLE4D_RV64IM_PCBM).expect("CartPole .pcbm must parse");
    assert_eq!(cp.header.header_crc32, CARTPOLE4D_RV64IM_HEADER_CRC32);
    assert_eq!(cp.header.payload_crc32, CARTPOLE4D_RV64IM_PAYLOAD_CRC32);
    assert_eq!(cp.text.len(), 968);
    assert_eq!(cp.proof.len(), 66);
    assert_eq!(cp.header.wcet_cycles, 242);

    // 2. 6D Planar Quadrotor RV64IM (1,318 B)
    assert_eq!(QUADROTOR6D_RV64IM_PCBM.len(), 1318);
    assert_eq!(sha256_hex(QUADROTOR6D_RV64IM_PCBM), QUADROTOR6D_RV64IM_SHA256);
    assert_eq!(crc32_ieee(QUADROTOR6D_RV64IM_PCBM), QUADROTOR6D_RV64IM_CRC32);
    let qr_rv = PcbmBundle::parse(QUADROTOR6D_RV64IM_PCBM).expect("Quadrotor RV64IM .pcbm must parse");
    assert_eq!(qr_rv.header.header_crc32, QUADROTOR6D_RV64IM_HEADER_CRC32);
    assert_eq!(qr_rv.header.payload_crc32, QUADROTOR6D_RV64IM_PAYLOAD_CRC32);
    assert_eq!(qr_rv.text.len(), 1180);
    assert_eq!(qr_rv.proof.len(), 66);
    assert_eq!(qr_rv.header.wcet_cycles, 295);

    // 3. 6D Planar Quadrotor AArch64 (1,450 B)
    assert_eq!(QUADROTOR6D_AARCH64_PCBM.len(), 1450);
    assert_eq!(sha256_hex(QUADROTOR6D_AARCH64_PCBM), QUADROTOR6D_AARCH64_SHA256);
    assert_eq!(crc32_ieee(QUADROTOR6D_AARCH64_PCBM), QUADROTOR6D_AARCH64_CRC32);
    let qr_a64 = PcbmBundle::parse(QUADROTOR6D_AARCH64_PCBM).expect("Quadrotor AArch64 .pcbm must parse");
    assert_eq!(qr_a64.header.header_crc32, QUADROTOR6D_AARCH64_HEADER_CRC32);
    assert_eq!(qr_a64.header.payload_crc32, QUADROTOR6D_AARCH64_PAYLOAD_CRC32);
    assert_eq!(qr_a64.text.len(), 1312);
    assert_eq!(qr_a64.proof.len(), 66);
    assert_eq!(qr_a64.header.wcet_cycles, 328);
}

#[test]
fn cartpole4d_rv64im_stage0_admission_100_step_flight_and_tamper_divergence() {
    // 1. Full Stage-0 VCG + stage0-lrat-check admission (STAGE0_VCG_OK -> STAGE0_LRAT_OK)
    let receipt = verify_rv64_controller_stage0(CARTPOLE4D_RV64IM_PCBM)
        .expect("verified 1,106 B 4D CartPole RV64IM .pcbm must pass Stage-0 VCG+LRAT");
    assert_eq!((receipt.vcg_num_vars, receipt.vcg_num_clauses), (6, 7));
    assert_eq!(receipt.wcet_cycles, 242);

    // 2. 100-step closed-loop bare-metal flight on locked-PMP Rv64Emulator
    let bundle = PcbmBundle::parse(CARTPOLE4D_RV64IM_PCBM).unwrap();
    let flight = run_rv64_cartpole4d_flight(
        bundle.text,
        bundle.header.wcet_cycles as u64,
        CARTPOLE4D_INIT_STATE_Q20,
        100,
    );
    assert_eq!(flight.clean_halt_ticks, 100);
    assert_eq!(flight.firewall_violations, 0);
    assert!(flight.vault_sentinel_intact);
    assert_eq!(flight.cycles_per_step_min, 242);
    assert_eq!(flight.cycles_per_step_max, 242);
    assert!(
        flight.v_initial > CARTPOLE4D_C_TRAP_Q20 && flight.v_initial <= CARTPOLE4D_SUBLEVEL_C_Q20,
        "initial Lyapunov energy V0={} must start in Omega_c \\ B_trap",
        flight.v_initial
    );
    assert!(
        flight.v_final <= CARTPOLE4D_C_TRAP_Q20 && flight.v_final < flight.v_initial,
        "CartPole must strictly contract into trap ball: V0={} -> V100={} (V_trap={})",
        flight.v_initial,
        flight.v_final,
        CARTPOLE4D_C_TRAP_Q20
    );
    assert_eq!(flight.v_initial, 66_374);
    assert_eq!(flight.v_final, 0);

    // 3. 1-LSB (+1/2048 = +512 Q20) weight tamper at w1[0][0] (word 9: 0x20038393 -> 0x40038393)
    //    MUST be deterministically rejected by Stage-0 BEFORE flight!
    let (lsb_raw, lsb_rewrapped) = patch_text_word(CARTPOLE4D_RV64IM_PCBM, 9, 0x4003_8393);
    assert!(matches!(
        verify_rv64_controller_stage0(&lsb_raw),
        Err(Stage0AdmissionError::Pcbm(PcbmError::PayloadCrcMismatch { .. }))
    ));
    assert!(matches!(
        verify_rv64_controller_stage0(&lsb_rewrapped),
        Err(Stage0AdmissionError::Vmp(VmpError::TextBindingMismatch { .. }))
    ));
    let lsb_forged = forge_dummy_cnf_pcbm(CARTPOLE4D_RV64IM_PCBM, 9, 0x4003_8393);
    assert_eq!(
        verify_rv64_controller_stage0(&lsb_forged),
        Err(Stage0AdmissionError::Vmp(VmpError::ExpectedCnfMismatch))
    );

    // 4. 1-bit .text flip at word 8 bit 31: rejected by Stage-0 AND causes physical divergence if bypassed!
    let orig_w8 = u32::from_le_bytes(bundle.text[8 * 4..8 * 4 + 4].try_into().unwrap());
    let flipped_w8 = orig_w8 ^ (1u32 << 31);
    let (flip_raw, flip_rewrapped) = patch_text_word(CARTPOLE4D_RV64IM_PCBM, 8, flipped_w8);
    assert!(matches!(
        verify_rv64_controller_stage0(&flip_raw),
        Err(Stage0AdmissionError::Pcbm(PcbmError::PayloadCrcMismatch { .. }))
    ));
    assert!(matches!(
        verify_rv64_controller_stage0(&flip_rewrapped),
        Err(Stage0AdmissionError::Vmp(VmpError::TextBindingMismatch { .. }))
    ));

    // Bypass Stage-0 on the 1-bit-flipped payload -> physical CartPole explosion!
    let tampered_bundle = PcbmBundle::parse(&flip_rewrapped).unwrap();
    let diverged = run_rv64_cartpole4d_flight(
        tampered_bundle.text,
        tampered_bundle.header.wcet_cycles as u64,
        CARTPOLE4D_INIT_STATE_Q20,
        100,
    );
    assert!(
        diverged.v_final > CARTPOLE4D_SUBLEVEL_C_Q20 * 10,
        "bypassing Stage-0 on 1-bit-flipped CartPole must physically diverge (V100={})",
        diverged.v_final
    );
    assert_eq!(diverged.v_final, 1_591_618);
}

#[test]
fn quadrotor6d_dual_isa_rv64im_and_aarch64_stage0_flight_parity_and_tamper_divergence() {
    // 1. Stage-0 admission for BOTH RV64IM (1,318 B) and AArch64 (1,450 B)
    let rv_rcpt = verify_rv64_controller_stage0(QUADROTOR6D_RV64IM_PCBM)
        .expect("verified 1,318 B 6D Quadrotor RV64IM .pcbm must pass Stage-0 VCG+LRAT");
    let a64_rcpt = verify_aarch64_controller_stage0(QUADROTOR6D_AARCH64_PCBM)
        .expect("verified 1,450 B 6D Quadrotor AArch64 .pcbm must pass Stage-0 EL2 VCG+LRAT");
    assert_eq!((rv_rcpt.vcg_num_vars, rv_rcpt.vcg_num_clauses), (6, 7));
    assert_eq!((a64_rcpt.vcg_num_vars, a64_rcpt.vcg_num_clauses), (6, 7));

    // 2. 100-step closed-loop bare-metal flight on BOTH RV64IM (PMP) and AArch64 (Stage-2)!
    let rv_bundle = PcbmBundle::parse(QUADROTOR6D_RV64IM_PCBM).unwrap();
    let a64_bundle = PcbmBundle::parse(QUADROTOR6D_AARCH64_PCBM).unwrap();

    let rv_flight = run_rv64_quadrotor6d_flight(
        rv_bundle.text,
        rv_bundle.header.wcet_cycles as u64,
        QUADROTOR6D_INIT_STATE_Q20,
        100,
    );
    let a64_flight = run_aarch64_quadrotor6d_flight(
        a64_bundle.text,
        a64_bundle.header.wcet_cycles as u64,
        QUADROTOR6D_INIT_STATE_Q20,
        100,
    );

    // Zero firewall violations, intact Monitor vaults, deterministic constant-time cycle counts
    assert_eq!(rv_flight.clean_halt_ticks, 100);
    assert_eq!(a64_flight.clean_halt_ticks, 100);
    assert_eq!(rv_flight.firewall_violations, 0);
    assert_eq!(a64_flight.firewall_violations, 0);
    assert!(rv_flight.vault_sentinel_intact);
    assert!(a64_flight.vault_sentinel_intact);
    assert_eq!((rv_flight.cycles_per_step_min, rv_flight.cycles_per_step_max), (295, 295));
    assert_eq!((a64_flight.cycles_per_step_min, a64_flight.cycles_per_step_max), (328, 328));

    // Cross-ISA bit-exact parity across ALL 100 steps (controls AND Lyapunov energy)!
    assert_eq!(rv_flight.control_history, a64_flight.control_history);
    assert_eq!(rv_flight.v_history, a64_flight.v_history);
    assert!(
        rv_flight.v_initial > QUADROTOR6D_C_TRAP_Q20 && rv_flight.v_initial <= QUADROTOR6D_SUBLEVEL_C_Q20,
        "Quadrotor V0={} must start outside trap ball ({}) inside Omega_c ({})",
        rv_flight.v_initial,
        QUADROTOR6D_C_TRAP_Q20,
        QUADROTOR6D_SUBLEVEL_C_Q20
    );
    assert!(rv_flight.v_final <= QUADROTOR6D_C_TRAP_Q20);
    assert_eq!(rv_flight.v_initial, 11_777);
    assert_eq!(rv_flight.v_final, 0);

    // 3. 1-LSB (+1/2048 = +512 Q20) weight tamper at w1[0][1] on BOTH ISAs -> REJECTED!
    let (rv_lsb_raw, rv_lsb_re) = patch_text_word(QUADROTOR6D_RV64IM_PCBM, 12, 0xa003_8393);
    assert!(matches!(
        verify_rv64_controller_stage0(&rv_lsb_raw),
        Err(Stage0AdmissionError::Pcbm(PcbmError::PayloadCrcMismatch { .. }))
    ));
    assert!(matches!(
        verify_rv64_controller_stage0(&rv_lsb_re),
        Err(Stage0AdmissionError::Vmp(VmpError::TextBindingMismatch { .. }))
    ));
    let rv_lsb_forged = forge_dummy_cnf_pcbm(QUADROTOR6D_RV64IM_PCBM, 12, 0xa003_8393);
    assert_eq!(
        verify_rv64_controller_stage0(&rv_lsb_forged),
        Err(Stage0AdmissionError::Vmp(VmpError::ExpectedCnfMismatch))
    );

    let (a64_lsb_raw, a64_lsb_re) = patch_text_word(QUADROTOR6D_AARCH64_PCBM, 13, 0xf29f_400b);
    assert!(matches!(
        verify_aarch64_controller_stage0(&a64_lsb_raw),
        Err(Stage0AdmissionError::Pcbm(PcbmError::PayloadCrcMismatch { .. }))
    ));
    assert!(matches!(
        verify_aarch64_controller_stage0(&a64_lsb_re),
        Err(Stage0AdmissionError::Vmp(VmpError::TextBindingMismatch { .. }))
    ));
    let a64_lsb_forged = forge_dummy_cnf_pcbm(QUADROTOR6D_AARCH64_PCBM, 13, 0xf29f_400b);
    assert_eq!(
        verify_aarch64_controller_stage0(&a64_lsb_forged),
        Err(Stage0AdmissionError::Vmp(VmpError::ExpectedCnfMismatch))
    );

    // 4. 1-bit .text flip on BOTH ISAs: rejected by Stage-0 AND physically diverges when bypassed!
    let rv_w11 = u32::from_le_bytes(rv_bundle.text[11 * 4..11 * 4 + 4].try_into().unwrap());
    let (rv_flip_raw, rv_flip_re) = patch_text_word(QUADROTOR6D_RV64IM_PCBM, 11, rv_w11 ^ (1u32 << 31));
    assert!(matches!(
        verify_rv64_controller_stage0(&rv_flip_raw),
        Err(Stage0AdmissionError::Pcbm(PcbmError::PayloadCrcMismatch { .. }))
    ));
    assert!(matches!(
        verify_rv64_controller_stage0(&rv_flip_re),
        Err(Stage0AdmissionError::Vmp(VmpError::TextBindingMismatch { .. }))
    ));
    let rv_div = run_rv64_quadrotor6d_flight(
        PcbmBundle::parse(&rv_flip_re).unwrap().text,
        rv_bundle.header.wcet_cycles as u64,
        QUADROTOR6D_INIT_STATE_Q20,
        100,
    );
    assert!(rv_div.v_final > QUADROTOR6D_SUBLEVEL_C_Q20 * 100);
    assert_eq!(rv_div.v_final, 5_193_107);

    let a64_w24 = u32::from_le_bytes(a64_bundle.text[24 * 4..24 * 4 + 4].try_into().unwrap());
    let (a64_flip_raw, a64_flip_re) = patch_text_word(QUADROTOR6D_AARCH64_PCBM, 24, a64_w24 ^ (1u32 << 30));
    assert!(matches!(
        verify_aarch64_controller_stage0(&a64_flip_raw),
        Err(Stage0AdmissionError::Pcbm(PcbmError::PayloadCrcMismatch { .. }))
    ));
    assert!(matches!(
        verify_aarch64_controller_stage0(&a64_flip_re),
        Err(Stage0AdmissionError::Vmp(VmpError::TextBindingMismatch { .. }))
    ));
    let a64_div = run_aarch64_quadrotor6d_flight(
        PcbmBundle::parse(&a64_flip_re).unwrap().text,
        a64_bundle.header.wcet_cycles as u64,
        QUADROTOR6D_INIT_STATE_Q20,
        100,
    );
    assert!(a64_div.v_final > QUADROTOR6D_SUBLEVEL_C_Q20 * 100);
    assert_eq!(a64_div.v_final, 5_193_107);
}
