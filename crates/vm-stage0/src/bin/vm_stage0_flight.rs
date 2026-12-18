#![no_std]
#![no_main]

//! `vm-stage0-flight` — Bare-metal RV64GC Stage-0 Resident Firmware Monitor & Closed-Loop
//! Control Flight Harness (`riscv64gc-unknown-none-elf`, zero heap, zero float).
//!
//! Boots directly from QEMU `virt` DRAM reset (`0x8000_0000`, `-bios none`):
//! 1. Verifies fail-closed M-mode rejection of `1-bit` `.text`-flipped and forged-CNF `.pcbm`
//!    payloads (`STAGE0_TAMPER_REJECT_OK`).
//! 2. Runs in-TCB `#![no_std]` `emit_rv64_stage0_vcg_packed_cnf` + `stage0-lrat-check` on BOTH
//!    the real `1,106 B` 4D CartPole RV64IM `.pcbm` and the real `1,318 B` 6D Planar Quadrotor
//!    RV64IM `.pcbm` (`STAGE0_VCG_OK` -> `STAGE0_LRAT_OK`).
//! 3. Copies both verified `.text` sections into U-mode Code (`0x8002_0000` & `0x8002_1000`),
//!    locks hardware NAPOT PMP (`L=1, W^X`), and emits `STAGE0_VERIFIED_BOOT`.
//! 4. Executes **100 real M-mode <-> U-mode hardware `mret`/`ECALL` closed-loop ticks** for
//!    4D CartPole AND **100 real M-mode <-> U-mode ticks** for 6D Planar Quadrotor directly on
//!    QEMU RV64GC silicon, proving exact Q20 Lyapunov contraction into each certified trap ball
//!    (`FLIGHT_STEPS=100`, `FLIGHT_CONVERGED_OK`, `PCBM_HALT_OK`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};

use stage0_lrat_check::{
    LratScratch, VmpError, verify_vmp_container_against_vcg_cnf_with_scratch,
};
use vm_isa_rv64::exec::{
    PMP_A_NAPOT, PMP_L, PMP_NAPOT_ALL, PMP_R, PMP_W, PMP_X, pmp_napot_addr,
};
use vm_isa_rv64::kernel::{
    PCBM_ECALL_EXIT, STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE, UART0_MMIO_BASE, UART0_MMIO_SIZE,
    UMODE_ARENA_BASE, UMODE_ARENA_SIZE, UMODE_CODE_BASE, UMODE_CODE_SIZE,
};
use vm_isa_rv64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, emit_rv64_stage0_vcg_packed_cnf,
};
use vm_pcbm_format::{
    CAP_WX_STRICT, ISA_RV64GC, PCBM_HEADER_CRC_LEN, PCBM_HEADER_SIZE, PcbmBundle, PcbmError,
    crc32_ieee,
};

static CARTPOLE4D_PCBM: &[u8; 1106] =
    include_bytes!("../../../vm-integration/fixtures/cartpole4d_rv64im.pcbm");
static QUADROTOR6D_PCBM: &[u8; 1318] =
    include_bytes!("../../../vm-integration/fixtures/quadrotor6d_rv64im.pcbm");

static mut VCG_PACKED_CNF: [u8; STAGE0_VCG_PACKED_CNF_LEN] = [0; STAGE0_VCG_PACKED_CNF_LEN];
static mut LRAT_MARKS: [u16; 64] = [0; 64];
static mut LRAT_DIR: [u32; 64] = [0; 64];
static mut TAMPER_BUF: [u8; 1106] = [0; 1106];

const MCAUSE_ECALL_UMODE: u64 = 8;
const QUADROTOR_CODE_BASE: u64 = UMODE_CODE_BASE + 0x1000;
const SIFIVE_TEST_FINISHER: usize = 0x0010_0000;
const FINISHER_PASS: u32 = 0x5555;
const FINISHER_FAIL: u32 = 0x3333;

const Q_SCALE: i64 = 1 << 20;
const FLIGHT_STEPS: usize = 100;

const CARTPOLE4D_C_TRAP_Q20: i64 = 25_166;
const CARTPOLE4D_INIT_STATE_Q20: [i64; 4] = [114_739, -152_186, 109_600, -406_517];
const CARTPOLE4D_P_Q20: [[i64; 4]; 4] = [
    [9_801_984, 4_996_352, 14_606_848, 3_572_480],
    [4_996_352, 3_449_344, 10_136_320, 2_495_744],
    [14_606_848, 10_136_320, 33_554_432, 7_666_176],
    [3_572_480, 2_495_744, 7_666_176, 1_899_008],
];

const QUADROTOR6D_C_TRAP_Q20: i64 = 11_325;
const QUADROTOR6D_INIT_STATE_Q20: [i64; 6] = [98_754, -69_877, 9_222, -128_137, 232_100, -193_889];
const QUADROTOR6D_P_Q20: [[i64; 6]; 6] = [
    [1_734_140, 0, -1_639_112, 692_279, 0, -20_822],
    [0, 671_328, 0, 0, 32_214, 0],
    [-1_639_112, 0, 4_194_304, -1_193_002, 0, 80_598],
    [692_279, 0, -1_193_002, 482_731, 0, -17_280],
    [0, 32_214, 0, 0, 40_962, 0],
    [-20_822, 0, 80_598, -17_280, 0, 35_944],
];

const UART_THR_OFFSET: usize = 0;
const UART_IER_OFFSET: usize = 1;
const UART_FCR_OFFSET: usize = 2;
const UART_LCR_OFFSET: usize = 3;
const UART_LSR_OFFSET: usize = 5;
const UART_LSR_THRE: u8 = 1 << 5;

#[repr(C)]
struct TickTrap {
    mcause: u64,
    syscall_id: u64,
}

unsafe extern "C" {
    fn enter_umode_tick(entry_pc: u64, mstatus_keep_mask: u64) -> TickTrap;
}

global_asm!(
    r#"
    .section .text.entry, "ax"
    .option push
    .option norvc
    .globl _start
_start:
    csrw mie, zero
    csrw mip, zero
    csrw mscratch, zero

    # Initialize M-mode stack pointer to 0x8000_F000
    lui  sp, 0x40008
    addi sp, sp, -2048
    slli sp, sp, 1

    # Zero .bss
    lla  t0, __bss_start
    lla  t1, __bss_end
1:
    bgeu t0, t1, 2f
    sd   zero, 0(t0)
    addi t0, t0, 8
    j    1b
2:
    lla  t0, _flight_trap_vector
    csrw mtvec, t0

    call stage0_flight_main
3:
    wfi
    j    3b

    .align 2
    .globl enter_umode_tick
enter_umode_tick:
    addi sp, sp, -112
    sd   ra,   0(sp)
    sd   s0,   8(sp)
    sd   s1,  16(sp)
    sd   s2,  24(sp)
    sd   s3,  32(sp)
    sd   s4,  40(sp)
    sd   s5,  48(sp)
    sd   s6,  56(sp)
    sd   s7,  64(sp)
    sd   s8,  72(sp)
    sd   s9,  80(sp)
    sd   s10, 88(sp)
    sd   s11, 96(sp)
    csrw mscratch, sp

    csrw mepc, a0
    csrr t0, mstatus
    and  t0, t0, a1
    csrw mstatus, t0

    # Scrub all 31 GPRs before dropping to U-mode
    li ra, 0
    li sp, 0
    li gp, 0
    li tp, 0
    li t0, 0
    li t1, 0
    li t2, 0
    li s0, 0
    li s1, 0
    li a0, 0
    li a1, 0
    li a2, 0
    li a3, 0
    li a4, 0
    li a5, 0
    li a6, 0
    li a7, 0
    li s2, 0
    li s3, 0
    li s4, 0
    li s5, 0
    li s6, 0
    li s7, 0
    li s8, 0
    li s9, 0
    li s10, 0
    li s11, 0
    li t3, 0
    li t4, 0
    li t5, 0
    li t6, 0
    mret

    .align 2
    .globl _flight_trap_vector
_flight_trap_vector:
    csrrw sp, mscratch, zero
    beqz sp, _unexpected_trap
    csrr a0, mcause
    mv   a1, a7
    ld   ra,   0(sp)
    ld   s0,   8(sp)
    ld   s1,  16(sp)
    ld   s2,  24(sp)
    ld   s3,  32(sp)
    ld   s4,  40(sp)
    ld   s5,  48(sp)
    ld   s6,  56(sp)
    ld   s7,  64(sp)
    ld   s8,  72(sp)
    ld   s9,  80(sp)
    ld   s10, 88(sp)
    ld   s11, 96(sp)
    addi sp, sp, 112
    ret

_unexpected_trap:
    lui  sp, 0x40008
    addi sp, sp, -2048
    slli sp, sp, 1
    call unexpected_trap_abort
4:
    wfi
    j    4b
    .option pop
"#
);

#[inline]
fn uart_init() {
    let base = UART0_MMIO_BASE as *mut u8;
    unsafe {
        write_volatile(base.add(UART_IER_OFFSET), 0x00);
        write_volatile(base.add(UART_LCR_OFFSET), 0x03);
        write_volatile(base.add(UART_FCR_OFFSET), 0x07);
    }
}

#[inline]
fn uart_putc(byte: u8) {
    let base = UART0_MMIO_BASE as *mut u8;
    unsafe {
        let mut spins = 0u32;
        while (read_volatile(base.add(UART_LSR_OFFSET)) & UART_LSR_THRE) == 0 && spins < 65_536 {
            spins += 1;
        }
        write_volatile(base.add(UART_THR_OFFSET), byte);
    }
}

fn uart_puts(msg: &[u8]) {
    for &b in msg {
        uart_putc(b);
    }
}

fn uart_put_i64(val: i64) {
    let mut v = val;
    if v < 0 {
        uart_putc(b'-');
        v = v.wrapping_neg();
    }
    let mut u = v as u64;
    if u == 0 {
        uart_putc(b'0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut len = 0usize;
    while u > 0 {
        buf[len] = b'0' + (u % 10) as u8;
        u /= 10;
        len += 1;
    }
    while len > 0 {
        len -= 1;
        uart_putc(buf[len]);
    }
}

#[inline]
fn qemu_exit(code: u32) -> ! {
    unsafe {
        write_volatile(SIFIVE_TEST_FINISHER as *mut u32, code);
        loop {
            asm!("wfi", options(nomem, nostack));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn unexpected_trap_abort() -> ! {
    uart_puts(b"STAGE0_TRAP_FAULT\n");
    qemu_exit(FINISHER_FAIL);
}

unsafe fn program_locked_napot_pmp() {
    let addr0 = pmp_napot_addr(STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE);
    let addr1 = pmp_napot_addr(UMODE_CODE_BASE, UMODE_CODE_SIZE);
    let addr2 = pmp_napot_addr(UMODE_ARENA_BASE, UMODE_ARENA_SIZE);
    let addr3 = pmp_napot_addr(UART0_MMIO_BASE, UART0_MMIO_SIZE);
    let addr4 = PMP_NAPOT_ALL;

    let cfg0: u64 = (PMP_A_NAPOT as u64)
        | (((PMP_L | PMP_A_NAPOT | PMP_R | PMP_X) as u64) << 8)
        | (((PMP_L | PMP_A_NAPOT | PMP_R | PMP_W) as u64) << 16)
        | (((PMP_L | PMP_A_NAPOT | PMP_R | PMP_W) as u64) << 24)
        | ((PMP_A_NAPOT as u64) << 32);

    unsafe {
        asm!(
            "csrw satp, zero",
            "csrw pmpaddr0, {a0}",
            "csrw pmpaddr1, {a1}",
            "csrw pmpaddr2, {a2}",
            "csrw pmpaddr3, {a3}",
            "csrw pmpaddr4, {a4}",
            "csrw pmpcfg0, {cfg}",
            "sfence.vma zero, zero",
            a0 = in(reg) addr0,
            a1 = in(reg) addr1,
            a2 = in(reg) addr2,
            a3 = in(reg) addr3,
            a4 = in(reg) addr4,
            cfg = in(reg) cfg0,
            options(nostack),
        );
    }
}

#[inline]
fn mul_q20(a: i64, b: i64) -> i64 {
    (((a as i128) * (b as i128)) >> 20) as i64
}

fn cartpole4d_lyapunov_q20(s: [i64; 4]) -> i64 {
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

fn cartpole4d_step_q20(s: [i64; 4], u_raw: i64) -> [i64; 4] {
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

fn quadrotor6d_lyapunov_q20(s: [i64; 6]) -> i64 {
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

fn quadrotor6d_step_q20(s: [i64; 6], u_raw: [i64; 2]) -> [i64; 6] {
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

fn verify_and_stage_controller(raw_pcbm: &[u8], dst_base: u64) -> bool {
    let bundle = match PcbmBundle::parse(raw_pcbm) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let hdr = &bundle.header;
    let caps_ok = hdr.isa_id == ISA_RV64GC
        && (hdr.text_size as u64) <= 0x1000
        && hdr.arena_base == UMODE_ARENA_BASE
        && hdr.arena_size <= UMODE_ARENA_SIZE
        && hdr.mmio_size == 0
        && hdr.has_cap(CAP_WX_STRICT);
    if !caps_ok {
        return false;
    }

    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    let verified = unsafe {
        let vcg_buf = &mut *core::ptr::addr_of_mut!(VCG_PACKED_CNF);
        match emit_rv64_stage0_vcg_packed_cnf(
            hdr,
            bundle.text,
            dst_base,
            STAGE0_MONITOR_BASE,
            STAGE0_MONITOR_SIZE,
            vcg_buf,
        ) {
            Ok((num_vars, _num_clauses, cnf_len)) => {
                let marks = &mut *core::ptr::addr_of_mut!(LRAT_MARKS);
                let dir = &mut *core::ptr::addr_of_mut!(LRAT_DIR);
                let mut scratch = LratScratch::new(marks, dir);
                verify_vmp_container_against_vcg_cnf_with_scratch(
                    bundle.proof,
                    text_crc,
                    hdr_crc,
                    num_vars,
                    &vcg_buf[..cnf_len],
                    &mut scratch,
                )
                .is_ok()
            }
            Err(_) => false,
        }
    };
    if !verified {
        return false;
    }

    let code_dst = dst_base as *mut u8;
    for (i, &byte) in bundle.text.iter().enumerate() {
        unsafe {
            write_volatile(code_dst.add(i), byte);
        }
    }
    true
}

fn verify_tamper_rejection_in_mmode() -> bool {
    let tampered = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(TAMPER_BUF);
        buf.copy_from_slice(CARTPOLE4D_PCBM);
        // Flip 1 bit in .text word 8 bit 31
        buf[PCBM_HEADER_SIZE + 8 * 4 + 3] ^= 0x80;
        buf
    };
    if !matches!(PcbmBundle::parse(tampered), Err(PcbmError::PayloadCrcMismatch { .. })) {
        return false;
    }
    // Recompute payload_crc32 to simulate attacker bypassing .pcbm CRC -> VMP1 TextBindingMismatch!
    let new_payload_crc = crc32_ieee(&tampered[PCBM_HEADER_SIZE..]);
    tampered[68..72].copy_from_slice(&new_payload_crc.to_le_bytes());
    let bundle = match PcbmBundle::parse(tampered) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&tampered[..PCBM_HEADER_CRC_LEN]);
    unsafe {
        let vcg_buf = &mut *core::ptr::addr_of_mut!(VCG_PACKED_CNF);
        let Ok((num_vars, _, cnf_len)) = emit_rv64_stage0_vcg_packed_cnf(
            &bundle.header,
            bundle.text,
            UMODE_CODE_BASE,
            STAGE0_MONITOR_BASE,
            STAGE0_MONITOR_SIZE,
            vcg_buf,
        ) else {
            return false;
        };
        let marks = &mut *core::ptr::addr_of_mut!(LRAT_MARKS);
        let dir = &mut *core::ptr::addr_of_mut!(LRAT_DIR);
        let mut scratch = LratScratch::new(marks, dir);
        matches!(
            verify_vmp_container_against_vcg_cnf_with_scratch(
                bundle.proof,
                text_crc,
                hdr_crc,
                num_vars,
                &vcg_buf[..cnf_len],
                &mut scratch,
            ),
            Err(VmpError::TextBindingMismatch { .. })
        )
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn stage0_flight_main() -> ! {
    uart_init();

    // 1. Negative control: prove Stage-0 deterministically rejects tampered controller in M-mode
    if !verify_tamper_rejection_in_mmode() {
        uart_puts(b"STAGE0_TAMPER_REJECT_FAIL\n");
        qemu_exit(FINISHER_FAIL);
    }
    uart_puts(b"STAGE0_TAMPER_REJECT_OK\n");

    // 2. Verify & stage BOTH 1,106 B CartPole4D (0x8002_0000) & 1,318 B Quadrotor6D (0x8002_1000)
    let cp_raw: &[u8] = core::hint::black_box(CARTPOLE4D_PCBM);
    let qr_raw: &[u8] = core::hint::black_box(QUADROTOR6D_PCBM);

    if !verify_and_stage_controller(cp_raw, UMODE_CODE_BASE) {
        uart_puts(b"STAGE0_CARTPOLE_VERIFY_FAIL\n");
        qemu_exit(FINISHER_FAIL);
    }
    if !verify_and_stage_controller(qr_raw, QUADROTOR_CODE_BASE) {
        uart_puts(b"STAGE0_QUADROTOR_VERIFY_FAIL\n");
        qemu_exit(FINISHER_FAIL);
    }
    uart_puts(b"STAGE0_VCG_OK\n");
    uart_puts(b"STAGE0_LRAT_OK\n");

    // 3. Zero isolated U-mode Arena and flush instruction cache before locking NAPOT PMP (L=1)
    let arena_dst = UMODE_ARENA_BASE as *mut u64;
    let arena_words = (UMODE_ARENA_SIZE / 8) as usize;
    for i in 0..arena_words {
        unsafe {
            write_volatile(arena_dst.add(i), 0);
        }
    }
    unsafe {
        asm!("fence rw, rw", "fence.i", options(nostack));
        program_locked_napot_pmp();
    }
    uart_puts(b"STAGE0_VERIFIED_BOOT\n");

    const MSTATUS_CLEAR_MASK: u64 = (0b11 << 11) | (1 << 7) | (1 << 3);
    let keep_mask = !MSTATUS_CLEAR_MASK;
    let arena_i64 = UMODE_ARENA_BASE as *mut i64;

    // 4. Execute 100 real U-mode hardware ticks for 4D CartPole (1,106 B RV64IM .pcbm)
    let mut s4 = CARTPOLE4D_INIT_STATE_Q20;
    let cp_v0 = cartpole4d_lyapunov_q20(s4);
    for _ in 0..FLIGHT_STEPS {
        unsafe {
            for i in 0..4 {
                write_volatile(arena_i64.add(i), s4[i]);
            }
            write_volatile(arena_i64.add(4), 0);
            asm!("fence rw, rw", options(nostack));
        }
        let trap = unsafe { enter_umode_tick(UMODE_CODE_BASE, keep_mask) };
        if trap.mcause != MCAUSE_ECALL_UMODE || trap.syscall_id != PCBM_ECALL_EXIT {
            uart_puts(b"STAGE0_CARTPOLE_TRAP_FAULT\n");
            qemu_exit(FINISHER_FAIL);
        }
        let u_q20 = unsafe { read_volatile(arena_i64.add(4)) };
        s4 = cartpole4d_step_q20(s4, u_q20);
    }
    let cp_v100 = cartpole4d_lyapunov_q20(s4);

    // 5. Execute 100 real U-mode hardware ticks for 6D Planar Quadrotor (1,318 B RV64IM .pcbm)
    let mut s6 = QUADROTOR6D_INIT_STATE_Q20;
    let qr_v0 = quadrotor6d_lyapunov_q20(s6);
    for _ in 0..FLIGHT_STEPS {
        unsafe {
            for i in 0..6 {
                write_volatile(arena_i64.add(i), s6[i]);
            }
            write_volatile(arena_i64.add(6), 0);
            write_volatile(arena_i64.add(7), 0);
            asm!("fence rw, rw", options(nostack));
        }
        let trap = unsafe { enter_umode_tick(QUADROTOR_CODE_BASE, keep_mask) };
        if trap.mcause != MCAUSE_ECALL_UMODE || trap.syscall_id != PCBM_ECALL_EXIT {
            uart_puts(b"STAGE0_QUADROTOR_TRAP_FAULT\n");
            qemu_exit(FINISHER_FAIL);
        }
        let u1 = unsafe { read_volatile(arena_i64.add(6)) };
        let u2 = unsafe { read_volatile(arena_i64.add(7)) };
        s6 = quadrotor6d_step_q20(s6, [u1, u2]);
    }
    let qr_v100 = quadrotor6d_lyapunov_q20(s6);

    uart_puts(b"CARTPOLE4D_V0=");
    uart_put_i64(cp_v0);
    uart_puts(b" CARTPOLE4D_V100=");
    uart_put_i64(cp_v100);
    uart_puts(b" CARTPOLE4D_VTRAP=");
    uart_put_i64(CARTPOLE4D_C_TRAP_Q20);
    uart_puts(b"\n");

    uart_puts(b"QUADROTOR6D_V0=");
    uart_put_i64(qr_v0);
    uart_puts(b" QUADROTOR6D_V100=");
    uart_put_i64(qr_v100);
    uart_puts(b" QUADROTOR6D_VTRAP=");
    uart_put_i64(QUADROTOR6D_C_TRAP_Q20);
    uart_puts(b"\n");

    if cp_v100 <= CARTPOLE4D_C_TRAP_Q20
        && cp_v100 < cp_v0
        && qr_v100 <= QUADROTOR6D_C_TRAP_Q20
        && qr_v100 < qr_v0
    {
        uart_puts(b"FLIGHT_STEPS=100\n");
        uart_puts(b"FLIGHT_CONVERGED_OK\n");
        uart_puts(b"PCBM_HALT_OK\n");
        qemu_exit(FINISHER_PASS);
    } else {
        uart_puts(b"FLIGHT_DIVERGED_FAIL\n");
        qemu_exit(FINISHER_FAIL);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uart_puts(b"STAGE0_PANIC\n");
    qemu_exit(FINISHER_FAIL);
}
