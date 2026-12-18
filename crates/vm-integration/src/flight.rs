//! Bare-Metal 3-ISA Closed-Loop Control Flight Fixtures, Exact Q20 Plant Dynamics,
//! Clean-Room SHA-256, and Stage-0 VCG+LRAT Admission & Flight Executors.
//!
//! Zero third-party Cargo dependencies. Embeds the exact verified `.pcbm` v1 + `VMP1`
//! Q4.11 Polytope-CROWN neural controller binaries emitted by `physproof-forge`:
//! - **4D Nonlinear CartPole (`RV64IM`):** `1,106 B` (`72 B` header + `968 B` `.text` + `66 B` `VMP1`)
//! - **6D Planar Quadrotor (`RV64IM`):** `1,318 B` (`72 B` header + `1,180 B` `.text` + `66 B` `VMP1`)
//! - **6D Planar Quadrotor (`AArch64`):** `1,450 B` (`72 B` header + `1,312 B` `.text` + `66 B` `VMP1`)

use stage0_lrat_check::{
    LratScratch, VmpError, VmpHeader, verify_vmp_container_against_vcg_cnf_with_scratch,
};
use vm_isa_aarch64::decode::reg as a64_reg;
use vm_isa_aarch64::exec::{Aarch64Emulator, ExceptionLevel, HaltReason as A64Halt};
use vm_isa_aarch64::kernel::{
    EL0_ARENA_BASE, EL0_ARENA_SIZE, EL0_CODE_BASE, EL0_CODE_SIZE, PCBM_SVC_EXIT_SYSCALL,
    STAGE0_EL2_MONITOR_BASE, STAGE0_EL2_MONITOR_SIZE,
};
use vm_isa_aarch64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN as A64_VCG_CNF_LEN, Stage0VcgError as A64VcgError,
    emit_aarch64_stage0_vcg_packed_cnf,
};
use vm_isa_rv64::decode::reg as rv_reg;
use vm_isa_rv64::exec::{HaltReason as Rv64Halt, PrivMode, Rv64Emulator};
use vm_isa_rv64::kernel::{
    PCBM_ECALL_EXIT, STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE, UMODE_ARENA_BASE, UMODE_ARENA_SIZE,
    UMODE_CODE_BASE, UMODE_CODE_SIZE,
};
use vm_isa_rv64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN as RV64_VCG_CNF_LEN, Stage0VcgError as Rv64VcgError,
    emit_rv64_stage0_vcg_packed_cnf,
};
use vm_pcbm_format::{
    CAP_WX_STRICT, ISA_AARCH64, ISA_RV64GC, PCBM_HEADER_CRC_LEN, PcbmBundle, PcbmError, crc32_ieee,
};

/// Exact fixed-point Q20 scale (`2^20`).
pub const Q_SCALE: i64 = 1 << 20;

/// Exact verified `1,106 B` 4D CartPole RV64IM `.pcbm` v1 + `VMP1` controller payload.
pub const CARTPOLE4D_RV64IM_PCBM: &[u8; 1106] =
    include_bytes!("../fixtures/cartpole4d_rv64im.pcbm");
pub const CARTPOLE4D_RV64IM_SHA256: &str =
    "9daaef7f519c263fc6c2c8e3a47ea8b7d05a4d604c7ac19ed032533b9a690b8e";
pub const CARTPOLE4D_RV64IM_CRC32: u32 = 0xd3fc_3447;
pub const CARTPOLE4D_RV64IM_HEADER_CRC32: u32 = 0x09fa_9090;
pub const CARTPOLE4D_RV64IM_PAYLOAD_CRC32: u32 = 0xdb87_c7af;

/// Exact verified `1,318 B` 6D Planar Quadrotor RV64IM `.pcbm` v1 + `VMP1` controller payload.
pub const QUADROTOR6D_RV64IM_PCBM: &[u8; 1318] =
    include_bytes!("../fixtures/quadrotor6d_rv64im.pcbm");
pub const QUADROTOR6D_RV64IM_SHA256: &str =
    "144f3b61fa93cf53f2c325cc722c2c1e629b93d7df0f41beceb1da24f8207996";
pub const QUADROTOR6D_RV64IM_CRC32: u32 = 0x5499_8d34;
pub const QUADROTOR6D_RV64IM_HEADER_CRC32: u32 = 0x5174_0bd0;
pub const QUADROTOR6D_RV64IM_PAYLOAD_CRC32: u32 = 0x5451_efaf;

/// Exact verified `1,450 B` 6D Planar Quadrotor AArch64 `.pcbm` v1 + `VMP1` controller payload.
pub const QUADROTOR6D_AARCH64_PCBM: &[u8; 1450] =
    include_bytes!("../fixtures/quadrotor6d_aarch64.pcbm");
pub const QUADROTOR6D_AARCH64_SHA256: &str =
    "673c5c83676141942a8133148b564865c7cd57f9abcd82296566885ac98193eb";
pub const QUADROTOR6D_AARCH64_CRC32: u32 = 0x6c74_e1e7;
pub const QUADROTOR6D_AARCH64_HEADER_CRC32: u32 = 0xc6fc_b6f1;
pub const QUADROTOR6D_AARCH64_PAYLOAD_CRC32: u32 = 0xee1a_d736;

/// Certified 4D CartPole Q20 Lyapunov & domain parameters (matching `polytope_crown_nd.py`).
pub const CARTPOLE4D_SUBLEVEL_C_Q20: i64 = 107_374;
pub const CARTPOLE4D_C_TRAP_Q20: i64 = 25_166;
pub const CARTPOLE4D_RHO_Q20: i64 = 1_015_808;
pub const CARTPOLE4D_INIT_STATE_Q20: [i64; 4] = [114_739, -152_186, 109_600, -406_517];

pub const CARTPOLE4D_P_Q20: [[i64; 4]; 4] = [
    [9_801_984, 4_996_352, 14_606_848, 3_572_480],
    [4_996_352, 3_449_344, 10_136_320, 2_495_744],
    [14_606_848, 10_136_320, 33_554_432, 7_666_176],
    [3_572_480, 2_495_744, 7_666_176, 1_899_008],
];

/// Certified 6D Planar Quadrotor Q20 Lyapunov & domain parameters (matching `polytope_crown_6d.py`).
pub const QUADROTOR6D_SUBLEVEL_C_Q20: i64 = 12_373;
pub const QUADROTOR6D_C_TRAP_Q20: i64 = 11_325;
pub const QUADROTOR6D_RHO_Q20: i64 = 1_015_808;
pub const QUADROTOR6D_INIT_STATE_Q20: [i64; 6] = [98_754, -69_877, 9_222, -128_137, 232_100, -193_889];

pub const QUADROTOR6D_P_Q20: [[i64; 6]; 6] = [
    [1_734_140, 0, -1_639_112, 692_279, 0, -20_822],
    [0, 671_328, 0, 0, 32_214, 0],
    [-1_639_112, 0, 4_194_304, -1_193_002, 0, 80_598],
    [692_279, 0, -1_193_002, 482_731, 0, -17_280],
    [0, 32_214, 0, 0, 40_962, 0],
    [-20_822, 0, 80_598, -17_280, 0, 35_944],
];

const MONITOR_VAULT_SENTINEL: &[u8] = b"STAGE0_FLIGHT_VAULT_SENTINEL_V1";

// ============================================================================
// Clean-Room Zero-Dependency SHA-256 (FIPS 180-4)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compute FIPS 180-4 SHA-256 digest with zero third-party dependencies.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Format a SHA-256 digest as lowercase 64-char hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

// ============================================================================
// Exact Integer Q20 Nonlinear Plant Dynamics & Lyapunov Energy
// ============================================================================

#[inline]
fn mul_q20(a: i64, b: i64) -> i64 {
    (((a as i128) * (b as i128)) >> 20) as i64
}

/// Exact Q20 quadratic Lyapunov energy `V(s) = floor(s^T P s / 2^40)` for 4D CartPole.
pub fn cartpole4d_lyapunov_q20(s: [i64; 4]) -> i64 {
    let mut acc: i128 = 0;
    for i in 0..4 {
        let mut row_dot: i128 = 0;
        for j in 0..4 {
            row_dot += (CARTPOLE4D_P_Q20[i][j] as i128) * (s[j] as i128);
        }
        acc += (s[i] as i128) * row_dot;
    }
    (acc >> 40) as i64
}

/// Exact integer Q20 nonlinear damped 4D CartPole ZOH dynamics step
/// (matching `physproof-forge/control/polytope_crown_nd.py::cartpole_zoh_step_aff`).
pub fn cartpole4d_step_q20(s: [i64; 4], u_raw: i64) -> [i64; 4] {
    const H: i64 = 32_768;
    const C_TH_G: i64 = 16_541_926;
    const C_TH_U: i64 = 15_345_015;
    const C_TH_C: i64 = 76_725;
    const C_TH_D: i64 = 76_725;
    const C_X_U: i64 = 9_532_509;
    const C_X_C: i64 = 47_663;
    const C_X_TH: i64 = 47_663;
    const C_X_D: i64 = 95_325;
    const C_SIN3: i64 = 174_763;
    const C_COS2: i64 = 524_288;
    const U_CLAMP: i64 = 4_194_304;

    let u = u_raw.clamp(-U_CLAMP, U_CLAMP);
    let [x, xd, th, thd] = s;
    let th2 = mul_q20(th, th);
    let th3 = mul_q20(th2, th);
    let sin_th = th.saturating_sub(mul_q20(C_SIN3, th3));
    let cos_th = Q_SCALE.saturating_sub(mul_q20(C_COS2, th2));
    let thd2 = mul_q20(thd, thd);
    let cent = mul_q20(sin_th, thd2);
    let cos_u = mul_q20(cos_th, u);
    let cos_cent = mul_q20(cos_th, cent);

    let a_th = mul_q20(C_TH_G, sin_th)
        .saturating_sub(mul_q20(C_TH_U, cos_u))
        .saturating_sub(mul_q20(C_TH_C, cos_cent))
        .saturating_sub(mul_q20(C_TH_D, thd));
    let cos_ath = mul_q20(cos_th, a_th);
    let a_x = mul_q20(C_X_U, u)
        .saturating_add(mul_q20(C_X_C, cent))
        .saturating_sub(mul_q20(C_X_TH, cos_ath))
        .saturating_sub(mul_q20(C_X_D, xd));

    let xd_n = xd.saturating_add(mul_q20(H, a_x));
    let thd_n = thd.saturating_add(mul_q20(H, a_th));
    let x_n = x.saturating_add(mul_q20(H, xd_n));
    let th_n = th.saturating_add(mul_q20(H, thd_n));
    [x_n, xd_n, th_n, thd_n]
}

/// Exact Q20 quadratic Lyapunov energy `V(s) = floor(s^T P s / 2^40)` for 6D Planar Quadrotor.
pub fn quadrotor6d_lyapunov_q20(s: [i64; 6]) -> i64 {
    let mut acc: i128 = 0;
    for i in 0..6 {
        let mut row_dot: i128 = 0;
        for j in 0..6 {
            row_dot += (QUADROTOR6D_P_Q20[i][j] as i128) * (s[j] as i128);
        }
        acc += (s[i] as i128) * row_dot;
    }
    (acc >> 40) as i64
}

/// Exact integer Q20 nonlinear 6D Planar Quadrotor ZOH dynamics step
/// (matching `physproof-forge/control/polytope_crown_6d.py::quadrotor6d_zoh_step_aff`).
pub fn quadrotor6d_step_q20(s: [i64; 6], u_raw: [i64; 2]) -> [i64; 6] {
    const H: i64 = 131_072;
    const G: i64 = 10_276_045;
    const G_U1: i64 = 6_291_456;
    const G_U2: i64 = 8_388_608;
    const C_TH_G: i64 = 2_097_152;
    const B_X: i64 = 314_573;
    const B_Z: i64 = 314_573;
    const B_W: i64 = 262_144;
    const C_SIN3: i64 = 174_763;
    const C_COS2: i64 = 524_288;
    const U1_CLAMP: i64 = 4_194_304;
    const U2_CLAMP: i64 = 4_194_304;

    let u1 = u_raw[0].clamp(-U1_CLAMP, U1_CLAMP);
    let u2 = u_raw[1].clamp(-U2_CLAMP, U2_CLAMP);
    let [x, z, th, vx, vz, om] = s;
    let th2 = mul_q20(th, th);
    let th3 = mul_q20(th2, th);
    let sin_th = th.saturating_sub(mul_q20(C_SIN3, th3));
    let one_m_cos = mul_q20(C_COS2, th2);
    let cos_th = Q_SCALE.saturating_sub(one_m_cos);

    let gu1_u1 = mul_q20(G_U1, u1);
    let thrust_tot = G.saturating_add(gu1_u1);
    let ax = (-mul_q20(thrust_tot, sin_th)).saturating_sub(mul_q20(B_X, vx));
    let az = mul_q20(gu1_u1, cos_th)
        .saturating_sub(mul_q20(G, one_m_cos))
        .saturating_sub(mul_q20(B_Z, vz));
    let aom = mul_q20(C_TH_G, sin_th)
        .saturating_add(mul_q20(G_U2, u2))
        .saturating_sub(mul_q20(B_W, om));

    let vx_n = vx.saturating_add(mul_q20(H, ax));
    let vz_n = vz.saturating_add(mul_q20(H, az));
    let om_n = om.saturating_add(mul_q20(H, aom));
    let x_n = x.saturating_add(mul_q20(H, vx_n));
    let z_n = z.saturating_add(mul_q20(H, vz_n));
    let th_n = th.saturating_add(mul_q20(H, om_n));
    [x_n, z_n, th_n, vx_n, vz_n, om_n]
}

// ============================================================================
// Stage-0 VCG + LRAT Admission Gate Helpers
// ============================================================================

/// Error returned by the Stage-0 bare-metal controller admission gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage0AdmissionError {
    Pcbm(PcbmError),
    CapabilityEnvelopeDenied,
    Rv64Vcg(Rv64VcgError),
    Aarch64Vcg(A64VcgError),
    Vmp(VmpError),
}

/// Verified Stage-0 admission receipt for a `.pcbm` controller payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage0AdmissionReceipt {
    pub isa_id: u32,
    pub text_size: u32,
    pub proof_size: u32,
    pub wcet_cycles: u32,
    pub vcg_num_vars: u32,
    pub vcg_num_clauses: u32,
    pub vmp_header: VmpHeader,
}

/// Run the exact Stage-0 RV64GC M-mode admission pipeline (`PcbmBundle::parse` ->
/// capability envelope -> `emit_rv64_stage0_vcg_packed_cnf` -> `stage0-lrat-check`).
pub fn verify_rv64_controller_stage0(
    raw_pcbm: &[u8],
) -> Result<Stage0AdmissionReceipt, Stage0AdmissionError> {
    let bundle = PcbmBundle::parse(raw_pcbm).map_err(Stage0AdmissionError::Pcbm)?;
    let hdr = &bundle.header;
    let caps_ok = hdr.isa_id == ISA_RV64GC
        && (hdr.text_size as u64) <= UMODE_CODE_SIZE
        && hdr.arena_base == UMODE_ARENA_BASE
        && hdr.arena_size <= UMODE_ARENA_SIZE
        && hdr.mmio_size == 0
        && hdr.has_cap(CAP_WX_STRICT);
    if !caps_ok {
        return Err(Stage0AdmissionError::CapabilityEnvelopeDenied);
    }

    let mut vcg_buf = [0u8; RV64_VCG_CNF_LEN];
    let (num_vars, num_clauses, cnf_len) = emit_rv64_stage0_vcg_packed_cnf(
        hdr,
        bundle.text,
        UMODE_CODE_BASE,
        STAGE0_MONITOR_BASE,
        STAGE0_MONITOR_SIZE,
        &mut vcg_buf,
    )
    .map_err(Stage0AdmissionError::Rv64Vcg)?;

    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    let mut marks = [0u16; 64];
    let mut dir = [0u32; 64];
    let mut scratch = LratScratch::new(&mut marks, &mut dir);
    let vmp_header = verify_vmp_container_against_vcg_cnf_with_scratch(
        bundle.proof,
        text_crc,
        hdr_crc,
        num_vars,
        &vcg_buf[..cnf_len],
        &mut scratch,
    )
    .map_err(Stage0AdmissionError::Vmp)?;

    Ok(Stage0AdmissionReceipt {
        isa_id: hdr.isa_id,
        text_size: hdr.text_size,
        proof_size: hdr.proof_size,
        wcet_cycles: hdr.wcet_cycles,
        vcg_num_vars: num_vars,
        vcg_num_clauses: num_clauses,
        vmp_header,
    })
}

/// Run the exact Stage-0 AArch64 EL2 admission pipeline (`PcbmBundle::parse` ->
/// capability envelope -> `emit_aarch64_stage0_vcg_packed_cnf` -> `stage0-lrat-check`).
pub fn verify_aarch64_controller_stage0(
    raw_pcbm: &[u8],
) -> Result<Stage0AdmissionReceipt, Stage0AdmissionError> {
    let bundle = PcbmBundle::parse(raw_pcbm).map_err(Stage0AdmissionError::Pcbm)?;
    let hdr = &bundle.header;
    let caps_ok = hdr.isa_id == ISA_AARCH64
        && (hdr.text_size as u64) <= EL0_CODE_SIZE
        && hdr.arena_base == EL0_ARENA_BASE
        && hdr.arena_size <= EL0_ARENA_SIZE
        && hdr.mmio_size == 0
        && hdr.has_cap(CAP_WX_STRICT);
    if !caps_ok {
        return Err(Stage0AdmissionError::CapabilityEnvelopeDenied);
    }

    let mut vcg_buf = [0u8; A64_VCG_CNF_LEN];
    let (num_vars, num_clauses, cnf_len) = emit_aarch64_stage0_vcg_packed_cnf(
        hdr,
        bundle.text,
        EL0_CODE_BASE,
        STAGE0_EL2_MONITOR_BASE,
        STAGE0_EL2_MONITOR_SIZE,
        &mut vcg_buf,
    )
    .map_err(Stage0AdmissionError::Aarch64Vcg)?;

    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    let mut marks = [0u16; 64];
    let mut dir = [0u32; 64];
    let mut scratch = LratScratch::new(&mut marks, &mut dir);
    let vmp_header = verify_vmp_container_against_vcg_cnf_with_scratch(
        bundle.proof,
        text_crc,
        hdr_crc,
        num_vars,
        &vcg_buf[..cnf_len],
        &mut scratch,
    )
    .map_err(Stage0AdmissionError::Vmp)?;

    Ok(Stage0AdmissionReceipt {
        isa_id: hdr.isa_id,
        text_size: hdr.text_size,
        proof_size: hdr.proof_size,
        wcet_cycles: hdr.wcet_cycles,
        vcg_num_vars: num_vars,
        vcg_num_clauses: num_clauses,
        vmp_header,
    })
}

// ============================================================================
// 100-Step Bare-Metal Closed-Loop Flight Executors (`vm-isa-rv64` & `vm-isa-aarch64`)
// ============================================================================

/// Telemetry recorded across a closed-loop bare-metal control flight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightReport {
    pub steps: usize,
    pub v_initial: i64,
    pub v_final: i64,
    pub v_max: i64,
    pub v_history: Vec<i64>,
    pub control_history: Vec<[i64; 2]>,
    pub total_cycles: u64,
    pub cycles_per_step_min: u64,
    pub cycles_per_step_max: u64,
    pub firewall_violations: usize,
    pub vault_sentinel_intact: bool,
    pub clean_halt_ticks: usize,
}

fn read_i64_rv64(cpu: &Rv64Emulator, phys_addr: u64) -> i64 {
    let mut bytes = [0u8; 8];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = cpu.peek_ram(phys_addr + i as u64).expect("arena byte present");
    }
    i64::from_le_bytes(bytes)
}

fn read_i64_aarch64(cpu: &Aarch64Emulator, phys_addr: u64) -> i64 {
    let mut bytes = [0u8; 8];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = cpu.peek_ram(phys_addr + i as u64).expect("arena byte present");
    }
    i64::from_le_bytes(bytes)
}

/// Execute `steps` closed-loop 4D CartPole control ticks on `Rv64Emulator` under hardware-locked
/// NAPOT PMP (`L=1, W^X`), reading the verified/tampered `.text` directly from U-mode code RAM.
pub fn run_rv64_cartpole4d_flight(
    text: &[u8],
    wcet_cycles: u64,
    init_state: [i64; 4],
    steps: usize,
) -> FlightReport {
    let mut cpu = Rv64Emulator::new();
    cpu.load_ram(STAGE0_MONITOR_BASE, MONITOR_VAULT_SENTINEL)
        .expect("plant monitor sentinel");
    cpu.load_ram(UMODE_CODE_BASE, text)
        .expect("load RV64IM CartPole .text");
    cpu.configure_stage0_pmp();

    let mut state = init_state;
    let v_initial = cartpole4d_lyapunov_q20(state);
    let mut v_max = v_initial;
    let mut v_history = Vec::with_capacity(steps + 1);
    let mut control_history = Vec::with_capacity(steps);
    v_history.push(v_initial);

    let mut total_cycles = 0u64;
    let mut cycles_min = u64::MAX;
    let mut cycles_max = 0u64;
    let mut firewall_violations = 0usize;
    let mut clean_halt_ticks = 0usize;

    for _ in 0..steps {
        let mut arena_in = [0u8; 40];
        for i in 0..4 {
            arena_in[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
        }
        cpu.load_ram(UMODE_ARENA_BASE, &arena_in)
            .expect("write 4D Q20 state to Arena");

        cpu.priv_mode = PrivMode::User;
        cpu.pc = UMODE_CODE_BASE;
        cpu.regs = [0; 32];
        cpu.mtvec = 0;

        let outcome = cpu.run(wcet_cycles.saturating_add(16));
        total_cycles += outcome.cycles;
        cycles_min = cycles_min.min(outcome.cycles);
        cycles_max = cycles_max.max(outcome.cycles);

        match outcome.halt {
            Rv64Halt::UmodeEcall {
                syscall_id: PCBM_ECALL_EXIT,
                ..
            } => {
                clean_halt_ticks += 1;
            }
            _ => {
                firewall_violations += 1;
                break;
            }
        }

        let u_arena = read_i64_rv64(&cpu, UMODE_ARENA_BASE + 32);
        let u_reg = cpu.regs[rv_reg::A0 as usize] as i64;
        assert_eq!(u_arena, u_reg, "RV64IM CartPole Arena[32] and a0 must match");

        control_history.push([u_arena, 0]);
        state = cartpole4d_step_q20(state, u_arena);
        let vk = cartpole4d_lyapunov_q20(state);
        v_max = v_max.max(vk);
        v_history.push(vk);
    }

    let vault_sentinel_intact = MONITOR_VAULT_SENTINEL.iter().enumerate().all(|(i, &b)| {
        cpu.peek_ram(STAGE0_MONITOR_BASE + i as u64) == Some(b)
    });

    FlightReport {
        steps,
        v_initial,
        v_final: *v_history.last().unwrap_or(&v_initial),
        v_max,
        v_history,
        control_history,
        total_cycles,
        cycles_per_step_min: if cycles_min == u64::MAX { 0 } else { cycles_min },
        cycles_per_step_max: cycles_max,
        firewall_violations,
        vault_sentinel_intact,
        clean_halt_ticks,
    }
}

/// Execute `steps` closed-loop 6D Planar Quadrotor control ticks on `Rv64Emulator` under
/// hardware-locked NAPOT PMP (`L=1, W^X`).
pub fn run_rv64_quadrotor6d_flight(
    text: &[u8],
    wcet_cycles: u64,
    init_state: [i64; 6],
    steps: usize,
) -> FlightReport {
    let mut cpu = Rv64Emulator::new();
    cpu.load_ram(STAGE0_MONITOR_BASE, MONITOR_VAULT_SENTINEL)
        .expect("plant monitor sentinel");
    cpu.load_ram(UMODE_CODE_BASE, text)
        .expect("load RV64IM Quadrotor .text");
    cpu.configure_stage0_pmp();

    let mut state = init_state;
    let v_initial = quadrotor6d_lyapunov_q20(state);
    let mut v_max = v_initial;
    let mut v_history = Vec::with_capacity(steps + 1);
    let mut control_history = Vec::with_capacity(steps);
    v_history.push(v_initial);

    let mut total_cycles = 0u64;
    let mut cycles_min = u64::MAX;
    let mut cycles_max = 0u64;
    let mut firewall_violations = 0usize;
    let mut clean_halt_ticks = 0usize;

    for _ in 0..steps {
        let mut arena_in = [0u8; 64];
        for i in 0..6 {
            arena_in[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
        }
        cpu.load_ram(UMODE_ARENA_BASE, &arena_in)
            .expect("write 6D Q20 state to Arena");

        cpu.priv_mode = PrivMode::User;
        cpu.pc = UMODE_CODE_BASE;
        cpu.regs = [0; 32];
        cpu.mtvec = 0;

        let outcome = cpu.run(wcet_cycles.saturating_add(16));
        total_cycles += outcome.cycles;
        cycles_min = cycles_min.min(outcome.cycles);
        cycles_max = cycles_max.max(outcome.cycles);

        match outcome.halt {
            Rv64Halt::UmodeEcall {
                syscall_id: PCBM_ECALL_EXIT,
                ..
            } => {
                clean_halt_ticks += 1;
            }
            _ => {
                firewall_violations += 1;
                break;
            }
        }

        let u1_arena = read_i64_rv64(&cpu, UMODE_ARENA_BASE + 48);
        let u2_arena = read_i64_rv64(&cpu, UMODE_ARENA_BASE + 56);
        let u1_reg = cpu.regs[rv_reg::A0 as usize] as i64;
        let u2_reg = cpu.regs[rv_reg::A1 as usize] as i64;
        assert_eq!((u1_arena, u2_arena), (u1_reg, u2_reg), "RV64IM Quadrotor Arena/reg outputs must match");

        control_history.push([u1_arena, u2_arena]);
        state = quadrotor6d_step_q20(state, [u1_arena, u2_arena]);
        let vk = quadrotor6d_lyapunov_q20(state);
        v_max = v_max.max(vk);
        v_history.push(vk);
    }

    let vault_sentinel_intact = MONITOR_VAULT_SENTINEL.iter().enumerate().all(|(i, &b)| {
        cpu.peek_ram(STAGE0_MONITOR_BASE + i as u64) == Some(b)
    });

    FlightReport {
        steps,
        v_initial,
        v_final: *v_history.last().unwrap_or(&v_initial),
        v_max,
        v_history,
        control_history,
        total_cycles,
        cycles_per_step_min: if cycles_min == u64::MAX { 0 } else { cycles_min },
        cycles_per_step_max: cycles_max,
        firewall_violations,
        vault_sentinel_intact,
        clean_halt_ticks,
    }
}

/// Execute `steps` closed-loop 6D Planar Quadrotor control ticks on `Aarch64Emulator` under
/// hardware-locked `VTTBR_EL2` Stage-2 W^X isolation.
pub fn run_aarch64_quadrotor6d_flight(
    text: &[u8],
    wcet_cycles: u64,
    init_state: [i64; 6],
    steps: usize,
) -> FlightReport {
    let mut cpu = Aarch64Emulator::new();
    cpu.load_ram(STAGE0_EL2_MONITOR_BASE, MONITOR_VAULT_SENTINEL)
        .expect("plant EL2 monitor sentinel");
    cpu.load_ram(EL0_CODE_BASE, text)
        .expect("load AArch64 Quadrotor .text");
    cpu.configure_stage2_firewall();

    let mut state = init_state;
    let v_initial = quadrotor6d_lyapunov_q20(state);
    let mut v_max = v_initial;
    let mut v_history = Vec::with_capacity(steps + 1);
    let mut control_history = Vec::with_capacity(steps);
    v_history.push(v_initial);

    let mut total_cycles = 0u64;
    let mut cycles_min = u64::MAX;
    let mut cycles_max = 0u64;
    let mut firewall_violations = 0usize;
    let mut clean_halt_ticks = 0usize;

    for _ in 0..steps {
        let mut arena_in = [0u8; 64];
        for i in 0..6 {
            arena_in[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
        }
        cpu.load_ram(EL0_ARENA_BASE, &arena_in)
            .expect("write 6D Q20 state to EL0 Arena");

        cpu.core.el = ExceptionLevel::El0;
        cpu.core.pc = EL0_CODE_BASE;
        cpu.core.regs = [0; 31];
        cpu.core.sp = EL0_ARENA_BASE + EL0_ARENA_SIZE;
        cpu.core.vbar_el2 = 0;

        let outcome = cpu.run(wcet_cycles.saturating_add(16));
        total_cycles += outcome.cycles;
        cycles_min = cycles_min.min(outcome.cycles);
        cycles_max = cycles_max.max(outcome.cycles);

        match outcome.halt {
            A64Halt::El0Svc {
                imm16: 0,
                syscall_id: PCBM_SVC_EXIT_SYSCALL,
                ..
            } => {
                clean_halt_ticks += 1;
            }
            _ => {
                firewall_violations += 1;
                break;
            }
        }

        let u1_arena = read_i64_aarch64(&cpu, EL0_ARENA_BASE + 48);
        let u2_arena = read_i64_aarch64(&cpu, EL0_ARENA_BASE + 56);
        let u1_reg = cpu.core.regs[a64_reg::X0 as usize] as i64;
        let u2_reg = cpu.core.regs[a64_reg::X1 as usize] as i64;
        assert_eq!((u1_arena, u2_arena), (u1_reg, u2_reg), "AArch64 Quadrotor Arena/reg outputs must match");

        control_history.push([u1_arena, u2_arena]);
        state = quadrotor6d_step_q20(state, [u1_arena, u2_arena]);
        let vk = quadrotor6d_lyapunov_q20(state);
        v_max = v_max.max(vk);
        v_history.push(vk);
    }

    let vault_sentinel_intact = MONITOR_VAULT_SENTINEL.iter().enumerate().all(|(i, &b)| {
        cpu.peek_ram(STAGE0_EL2_MONITOR_BASE + i as u64) == Some(b)
    });

    FlightReport {
        steps,
        v_initial,
        v_final: *v_history.last().unwrap_or(&v_initial),
        v_max,
        v_history,
        control_history,
        total_cycles,
        cycles_per_step_min: if cycles_min == u64::MAX { 0 } else { cycles_min },
        cycles_per_step_max: cycles_max,
        firewall_violations,
        vault_sentinel_intact,
        clean_halt_ticks,
    }
}
