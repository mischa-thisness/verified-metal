#![no_std]
#![no_main]

//! `vm-stage0` — Bare-metal RV64GC Stage-0 Resident Firmware Monitor (`< 400` LoC, zero heap).
//!
//! Boot sequence at QEMU `virt` DRAM reset (`0x8000_0000`):
//! 1. `_start` initializes M-mode stack (`0x8000_F000`), clears `.bss`, installs `mtvec`.
//! 2. `stage0_main()` parses and CRC32-verifies the embedded `.pcbm` v1 bundle via `vm-pcbm-format`.
//! 3. Copies `.text` into the isolated U-mode code window (`0x8002_0000`) and zeros U-mode Arena (`0x8003_0000`).
//! 4. Programs hardware-locked RISC-V NAPOT PMP (`pmpaddr0..pmpaddr4` + `pmpcfg0` with `L=1` locks).
//! 5. Emits `"STAGE0_VERIFIED_BOOT\n"` on NS16550A UART0 (`0x1000_0000`), drops `mstatus.MPP = U`,
//!    sets `mepc = 0x8002_0000`, and executes `mret` directly into the verified `.pcbm` binary.
//! 6. Traps U-mode completion `ECALL` in `trap_handler`, emits `"PCBM_HALT_OK\n"`, and halts cleanly (`wfi`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};

use stage0_lrat_check::{LratScratch, verify_vmp_container_against_vcg_cnf_with_scratch};
use vm_isa_rv64::exec::{
    PMP_A_NAPOT, PMP_L, PMP_NAPOT_ALL, PMP_R, PMP_W, PMP_X, pmp_napot_addr,
};
use vm_isa_rv64::kernel::{
    KERNEL_VMP_PCBM_SIZE, PCBM_ECALL_EXIT, STAGE0_MONITOR_BASE, STAGE0_MONITOR_SIZE,
    UART0_MMIO_BASE, UART0_MMIO_SIZE, UMODE_ARENA_BASE, UMODE_ARENA_SIZE, UMODE_CODE_BASE,
    UMODE_CODE_SIZE, verified_uart_packet_kernel_vmp_pcbm,
};
use vm_isa_rv64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, emit_rv64_stage0_vcg_packed_cnf,
};
use vm_pcbm_format::{
    CAP_UART_MMIO, CAP_WX_STRICT, ISA_RV64GC, PCBM_HEADER_CRC_LEN, PcbmBundle, crc32_ieee,
};

/// Embedded canonical `.pcbm` v1 bundle (`270` bytes: `72 B` header + `132 B` `.text` + `66 B` `VMP1` `.proof`).
static EMBEDDED_PCBM: [u8; KERNEL_VMP_PCBM_SIZE] = verified_uart_packet_kernel_vmp_pcbm();

/// Zero-heap static M-mode `.bss` scratch buffers for `stage0-vcg` + `stage0-lrat-check`.
static mut VCG_PACKED_CNF: [u8; STAGE0_VCG_PACKED_CNF_LEN] = [0; STAGE0_VCG_PACKED_CNF_LEN];
static mut LRAT_MARKS: [u16; 64] = [0; 64];
static mut LRAT_DIR: [u32; 64] = [0; 64];

const MCAUSE_ECALL_UMODE: u64 = 8;
const UART_THR_OFFSET: usize = 0;
const UART_IER_OFFSET: usize = 1;
const UART_FCR_OFFSET: usize = 2;
const UART_LCR_OFFSET: usize = 3;
const UART_LSR_OFFSET: usize = 5;
const UART_LSR_THRE: u8 = 1 << 5;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .option push
    .option norvc
    .globl _start
_start:
    # Disable all machine interrupts before configuring stack and trap vector
    csrw mie, zero
    csrw mip, zero

    # Initialize M-mode stack pointer to 0x0000_0000_8000_F000
    lui  sp, 0x40008
    addi sp, sp, -2048
    slli sp, sp, 1

    # Zero .bss section
    lla  t0, __bss_start
    lla  t1, __bss_end
1:
    bgeu t0, t1, 2f
    sd   zero, 0(t0)
    addi t0, t0, 8
    j    1b
2:
    # Install M-mode trap handler vector (direct mode)
    lla  t0, _trap_vector
    csrw mtvec, t0

    # Enter Rust Stage-0 Monitor
    call stage0_main

3:
    wfi
    j    3b

    .align 2
    .globl _trap_vector
_trap_vector:
    # Restore trusted M-mode stack pointer (never trust U-mode sp)
    lui  sp, 0x40008
    addi sp, sp, -2048
    slli sp, sp, 1

    # Pass (mcause, mepc, mtval, syscall_id=a7) to Rust trap_handler
    mv   a3, a7
    csrr a0, mcause
    csrr a1, mepc
    csrr a2, mtval
    call trap_handler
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
        write_volatile(base.add(UART_IER_OFFSET), 0x00); // Disable UART interrupts
        write_volatile(base.add(UART_LCR_OFFSET), 0x03); // 8N1 framing
        write_volatile(base.add(UART_FCR_OFFSET), 0x07); // Enable & reset TX/RX FIFOs
    }
}

#[inline]
fn uart_putc(byte: u8) {
    let base = UART0_MMIO_BASE as *mut u8;
    unsafe {
        // Bounded poll for Transmitter Holding Register Empty (LSR bit 5).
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

#[inline]
fn halt_forever() -> ! {
    loop {
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
    }
}

/// Program hardware-locked RISC-V NAPOT PMP entries (`pmpaddr0..pmpaddr4` + `pmpcfg0`):
/// - `pmp0`: Monitor `0x8000_0000..0x8001_0000` (`R=0, W=0, X=0, L=0` -> M-only, U-mode denied)
/// - `pmp1`: U-mode Code `0x8002_0000..0x8003_0000` (`L=1, R|X`, W^X hardware-locked)
/// - `pmp2`: U-mode Arena `0x8003_0000..0x8004_0000` (`L=1, R|W`, W^X hardware-locked)
/// - `pmp3`: Authorized UART0 `0x1000_0000..0x1000_1000` (`L=1, R|W`, hardware-locked)
/// - `pmp4`: Catch-all physical space deny-all (`R=0, W=0, X=0, L=0` -> U-mode default-deny)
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

/// Drop privilege from M-mode into U-mode at `entry_pc` via `mret`, scrubbing
/// Monitor GPR state before transfer.
unsafe fn enter_umode(entry_pc: u64, arg0: u64, arg1: u64) -> ! {
    // Clear mstatus.MPP (bits 12:11 -> 0b00 = U-mode), mstatus.MPIE (bit 7), and mstatus.MIE (bit 3).
    const MSTATUS_CLEAR_MASK: u64 = (0b11 << 11) | (1 << 7) | (1 << 3);

    unsafe {
        asm!(
            "csrw mepc, a2",
            "csrr t0, mstatus",
            "and  t0, t0, a3",
            "csrw mstatus, t0",
            "li   ra, 0",
            "li   sp, 0",
            "li   gp, 0",
            "li   tp, 0",
            "li   t0, 0",
            "li   t1, 0",
            "li   t2, 0",
            "li   s0, 0",
            "li   s1, 0",
            "li   a2, 0",
            "li   a3, 0",
            "li   a4, 0",
            "li   a5, 0",
            "li   a6, 0",
            "li   a7, 0",
            "li   s2, 0",
            "li   s3, 0",
            "li   s4, 0",
            "li   s5, 0",
            "li   s6, 0",
            "li   s7, 0",
            "li   s8, 0",
            "li   s9, 0",
            "li   s10, 0",
            "li   s11, 0",
            "li   t3, 0",
            "li   t4, 0",
            "li   t5, 0",
            "li   t6, 0",
            "mret",
            in("a0") arg0,
            in("a1") arg1,
            in("a2") entry_pc,
            in("a3") !MSTATUS_CLEAR_MASK,
            options(noreturn),
        );
    }
}

/// Stage-0 Resident Firmware Monitor main admission routine.
#[unsafe(no_mangle)]
pub extern "C" fn stage0_main() -> ! {
    uart_init();

    // 1. Parse and CRC32-verify embedded `.pcbm` v1 bundle (black_box prevents LTO
    //    from constant-folding away runtime header & capability checks on flash bytes).
    let raw_pcbm: &[u8] = core::hint::black_box(&EMBEDDED_PCBM);
    let bundle = match PcbmBundle::parse(raw_pcbm) {
        Ok(b) => b,
        Err(_) => {
            uart_puts(b"STAGE0_VERIFY_FAIL\n");
            halt_forever();
        }
    };

    // 2. Enforce Stage-0 hardware capability envelope before loading a single byte.
    let hdr = &bundle.header;
    let caps_ok = hdr.isa_id == ISA_RV64GC
        && (hdr.text_size as u64) <= UMODE_CODE_SIZE
        && hdr.arena_base == UMODE_ARENA_BASE
        && hdr.arena_size <= UMODE_ARENA_SIZE
        && hdr.mmio_base == UART0_MMIO_BASE
        && hdr.mmio_size <= UART0_MMIO_SIZE
        && hdr.has_cap(CAP_WX_STRICT | CAP_UART_MMIO);

    if !caps_ok {
        uart_puts(b"STAGE0_CAP_DENY\n");
        halt_forever();
    }

    // 2b. Zero-trust M-mode VCG -> CNF + VMP1 LRAT proof admission:
    //     Deterministically derive the expected Verification Condition CNF directly from
    //     `bundle.header` + `bundle.text` and require `bundle.proof` (`VMP1`) to match it
    //     byte-for-byte before running `stage0-lrat-check`.
    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    let lrat_ok = unsafe {
        let vcg_buf = &mut *core::ptr::addr_of_mut!(VCG_PACKED_CNF);
        match emit_rv64_stage0_vcg_packed_cnf(
            hdr,
            bundle.text,
            UMODE_CODE_BASE,
            STAGE0_MONITOR_BASE,
            STAGE0_MONITOR_SIZE,
            vcg_buf,
        ) {
            Ok((num_vars, _num_clauses, cnf_len)) => {
                uart_puts(b"STAGE0_VCG_OK\n");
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
            Err(_) => {
                uart_puts(b"STAGE0_VCG_FAIL\n");
                false
            }
        }
    };
    if !lrat_ok {
        uart_puts(b"STAGE0_LRAT_FAIL\n");
        halt_forever();
    }
    uart_puts(b"STAGE0_LRAT_OK\n");

    // 3. Copy verified `.text` into isolated U-mode code window `0x8002_0000`.
    let code_dst = UMODE_CODE_BASE as *mut u8;
    for (i, &byte) in bundle.text.iter().enumerate() {
        unsafe {
            write_volatile(code_dst.add(i), byte);
        }
    }

    // 4. Zero the isolated U-mode Arena `0x8003_0000..0x8004_0000`.
    let arena_words = (UMODE_ARENA_SIZE / 8) as usize;
    let arena_dst = UMODE_ARENA_BASE as *mut u64;
    for i in 0..arena_words {
        unsafe {
            write_volatile(arena_dst.add(i), 0);
        }
    }

    // Synchronize instruction cache after writing `.text`.
    unsafe {
        asm!("fence rw, rw", "fence.i", options(nostack));
    }

    // 5. Program hardware-locked NAPOT PMP before announcing verified boot.
    unsafe {
        program_locked_napot_pmp();
    }

    uart_puts(b"STAGE0_VERIFIED_BOOT\n");

    let entry_pc = match bundle.entry_pc(UMODE_CODE_BASE) {
        Some(pc) => pc,
        None => halt_forever(),
    };

    // 6. Drop to U-mode and execute verified `.pcbm` payload directly on bare silicon.
    unsafe {
        enter_umode(entry_pc, 42, 16);
    }
}

/// M-mode trap handler catching U-mode completion `ECALL` or hardware PMP faults.
#[unsafe(no_mangle)]
pub extern "C" fn trap_handler(mcause: u64, _mepc: u64, _mtval: u64, syscall_id: u64) -> ! {
    if mcause == MCAUSE_ECALL_UMODE && syscall_id == PCBM_ECALL_EXIT {
        uart_puts(b"PCBM_HALT_OK\n");
    } else {
        uart_puts(b"STAGE0_TRAP_FAULT\n");
    }
    halt_forever();
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uart_puts(b"STAGE0_PANIC\n");
    halt_forever();
}
