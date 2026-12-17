#![no_std]
#![no_main]

//! `vm-stage0-aarch64` — Bare-metal ARMv8-A (`A64`) EL2 Stage-0 Resident Firmware Monitor
//! (`< 400` LoC, zero heap) targeting QEMU `-machine virt,virtualization=on -cpu cortex-a53`.
//!
//! Boot sequence at QEMU `virt` DRAM base (`0x4000_0000`):
//! 1. `_start` masks interrupts, parks secondary cores, initializes the trusted EL2 stack
//!    (`0x4000_F000`), zeros `.bss`, configures `CPTR_EL2`/`CPACR_EL1`, and installs `_el2_vectors`
//!    into `VBAR_EL2` (or `VBAR_EL1` fallback).
//! 2. `stage0_main()` initializes PL011 UART0 (`0x0900_0000`), parses and CRC32-verifies the
//!    embedded canonical `278`-byte AArch64 `.pcbm` v1 bundle (`verified_aarch64_uart_kernel_vmp_pcbm`).
//! 3. Runs in-TCB `#![no_std]` `emit_aarch64_stage0_vcg_packed_cnf` (`STAGE0_AARCH64_VCG_OK`) and
//!    `stage0_lrat_check::verify_vmp_container_against_vcg_cnf_with_scratch` (`STAGE0_AARCH64_LRAT_OK`).
//! 4. Copies the verified `140`-byte A64 `.text` into `EL0_CODE_BASE` (`0x4002_0000`), zeros the
//!    isolated EL0 Arena (`0x4003_0000..0x4004_0000`), synchronizes instruction caches (`IC IALLU`),
//!    emits `STAGE0_AARCH64_VERIFIED_BOOT`, programs `HCR_EL2` (`RW=1 | TGE=1`), scrubs monitor
//!    GPRs `x2..x30`, and drops via `ERET` directly into native EL0 execution.
//! 5. The verified EL0 `.pcbm` payload emits its UART packet directly on PL011 UART0 and exits via
//!    authorized `SVC #0` (`x8 = 93`, `x0 = 0`), trapping synchronously into `VBAR_EL2 + 0x400`.
//! 6. `trap_handler` verifies `EC == 0x15`, `imm16 == 0`, `x8 == 93`, `x0 == 0`, emits
//!    `VM_AARCH64_PCBM_OK` and `PCBM_AARCH64_HALT_OK`, drains PL011 TX, and cleanly powers off
//!    QEMU via PSCI `SYSTEM_OFF` (`0x8400_0008`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};

use stage0_lrat_check::{LratScratch, verify_vmp_container_against_vcg_cnf_with_scratch};
use vm_isa_aarch64::kernel::{
    EL0_ARENA_BASE, EL0_ARENA_SIZE, EL0_CODE_BASE, EL0_CODE_SIZE, KERNEL_VMP_PCBM_SIZE,
    PCBM_SVC_EXIT_SYSCALL, STAGE0_EL2_MONITOR_BASE, STAGE0_EL2_MONITOR_SIZE, UART0_PL011_BASE,
    UART0_PL011_SIZE, verified_aarch64_uart_kernel_vmp_pcbm,
};
use vm_isa_aarch64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, emit_aarch64_stage0_vcg_packed_cnf,
};
use vm_pcbm_format::{
    CAP_UART_MMIO, CAP_WX_STRICT, ISA_AARCH64, PCBM_HEADER_CRC_LEN, PcbmBundle, crc32_ieee,
};

#[repr(C, align(16))]
struct AlignedPcbm([u8; KERNEL_VMP_PCBM_SIZE]);

#[repr(C, align(8))]
struct AlignedCnf([u8; STAGE0_VCG_PACKED_CNF_LEN]);

/// Embedded canonical AArch64 `.pcbm` v1 bundle (`278` B: `72 B` header + `140 B` A64 `.text` + `66 B` `VMP1` `.proof`).
static EMBEDDED_PCBM: AlignedPcbm = AlignedPcbm(verified_aarch64_uart_kernel_vmp_pcbm());

/// Zero-heap static EL2 `.bss` scratch buffers for `stage0-vcg` + `stage0-lrat-check`.
static mut VCG_PACKED_CNF: AlignedCnf = AlignedCnf([0; STAGE0_VCG_PACKED_CNF_LEN]);
static mut LRAT_MARKS: [u16; 64] = [0; 64];
static mut LRAT_DIR: [u32; 64] = [0; 64];

/// ARMv8-A `ESR_EL2.EC` for `SVC` instruction executed in AArch64 state (`0b010101`).
const ESR_EC_SVC_AARCH64: u64 = 0x15;

// ARM PrimeCell PL011 UART0 register offsets (`0x0900_0000` on QEMU `virt`).
const PL011_DR_OFFSET: usize = 0x000;
const PL011_FR_OFFSET: usize = 0x018;
const PL011_LCR_H_OFFSET: usize = 0x02C;
const PL011_CR_OFFSET: usize = 0x030;
const PL011_IMSC_OFFSET: usize = 0x038;
const PL011_ICR_OFFSET: usize = 0x044;

const PL011_FR_BUSY: u32 = 1 << 3;
const PL011_FR_TXFF: u32 = 1 << 5;
const PL011_LCR_H_8N1_FIFO: u32 = (0b11 << 5) | (1 << 4); // WLEN=8bit | FEN=1
const PL011_CR_ENABLE_TX_RX: u32 = (1 << 9) | (1 << 8) | (1 << 0); // RXE | TXE | UARTEN

global_asm!(
    r#"
    .section .text.entry, "ax"
    .globl _start
_start:
    // Mask all asynchronous exceptions (DAIF) before configuring stack and vectors.
    msr  daifset, #0xf

    // Park secondary cores if launched with -smp > 1 (Aff0 != 0).
    mrs  x0, mpidr_el1
    and  x0, x0, #0xff
    cbnz x0, .Lpark_core

    // Use SP_ELx (SP_EL2 at EL2, SP_EL1 at EL1) and initialize Monitor stack at 0x4000_F000.
    msr  spsel, #1
    movz x0, #0xF000
    movk x0, #0x4000, lsl #16
    mov  sp, x0

    // Zero .bss section (8-byte aligned by linker.ld).
    adrp x0, __bss_start
    add  x0, x0, :lo12:__bss_start
    adrp x1, __bss_end
    add  x1, x1, :lo12:__bss_end
1:
    cmp  x0, x1
    b.hs 2f
    str  xzr, [x0], #8
    b    1b
2:
    // Install exception vector table and clear architectural FP/SIMD traps.
    adrp x0, _el2_vectors
    add  x0, x0, :lo12:_el2_vectors
    mrs  x1, CurrentEL
    lsr  x1, x1, #2
    and  x1, x1, #3
    cmp  x1, #2
    b.ne 3f

    // EL2 bootstrap (QEMU -machine virt,virtualization=on):
    msr  vbar_el2, x0
    movz x2, #0x33FF
    msr  cptr_el2, x2
    movz x2, #0x0030, lsl #16
    msr  cpacr_el1, x2
    movz x2, #3
    msr  cnthctl_el2, x2
    msr  cntvoff_el2, xzr
    msr  sctlr_el1, xzr
    isb
    b    4f

3:
    // EL1 fallback bootstrap (QEMU -machine virt without virtualization=on):
    msr  vbar_el1, x0
    movz x2, #0x0030, lsl #16
    msr  cpacr_el1, x2
    isb

4:
    bl   stage0_main

.Lpark_core:
    wfi
    b    .Lpark_core

    // ARMv8-A EL2/EL1 Exception Vector Table (2048-byte aligned, 16 x 128-byte slots).
    .section .text.vectors, "ax"
    .balign 2048
    .globl _el2_vectors
_el2_vectors:
    // +0x000: Current EL with SP_EL0 — Synchronous
    b    _sync_unexpected
    .balign 128
    // +0x080: Current EL with SP_EL0 — IRQ
    b    _sync_unexpected
    .balign 128
    // +0x100: Current EL with SP_EL0 — FIQ
    b    _sync_unexpected
    .balign 128
    // +0x180: Current EL with SP_EL0 — SError
    b    _sync_unexpected
    .balign 128

    // +0x200: Current EL with SP_ELx — Synchronous
    b    _sync_unexpected
    .balign 128
    // +0x280: Current EL with SP_ELx — IRQ
    b    _sync_unexpected
    .balign 128
    // +0x300: Current EL with SP_ELx — FIQ
    b    _sync_unexpected
    .balign 128
    // +0x380: Current EL with SP_ELx — SError
    b    _sync_unexpected
    .balign 128

    // +0x400: Lower EL using AArch64 — Synchronous (EL0 SVC #0 traps here when HCR_EL2.TGE=1)
    b    _lower_el_aarch64_sync
    .balign 128
    // +0x480: Lower EL using AArch64 — IRQ
    b    _sync_unexpected
    .balign 128
    // +0x500: Lower EL using AArch64 — FIQ
    b    _sync_unexpected
    .balign 128
    // +0x580: Lower EL using AArch64 — SError
    b    _sync_unexpected
    .balign 128

    // +0x600: Lower EL using AArch32 — Synchronous
    b    _sync_unexpected
    .balign 128
    // +0x680: Lower EL using AArch32 — IRQ
    b    _sync_unexpected
    .balign 128
    // +0x700: Lower EL using AArch32 — FIQ
    b    _sync_unexpected
    .balign 128
    // +0x780: Lower EL using AArch32 — SError
    b    _sync_unexpected
    .balign 128

_lower_el_aarch64_sync:
    // Restore trusted Monitor stack pointer (never trust EL0 sp).
    movz x9, #0xF000
    movk x9, #0x4000, lsl #16
    mov  sp, x9

    // Pass (esr, elr, far, syscall_id=x8, exit_code=x0) into trap_handler.
    mov  x4, x0
    mov  x3, x8
    mrs  x9, CurrentEL
    lsr  x9, x9, #2
    and  x9, x9, #3
    cmp  x9, #2
    b.ne 1f
    mrs  x0, esr_el2
    mrs  x1, elr_el2
    mrs  x2, far_el2
    b    2f
1:
    mrs  x0, esr_el1
    mrs  x1, elr_el1
    mrs  x2, far_el1
2:
    bl   trap_handler
3:
    wfi
    b    3b

_sync_unexpected:
    movz x9, #0xF000
    movk x9, #0x4000, lsl #16
    mov  sp, x9
    movz x0, #0
    movz x1, #0
    movz x2, #0
    movz x3, #0
    movz x4, #1
    bl   trap_handler
4:
    wfi
    b    4b
"#
);

#[inline]
fn pl011_reg(offset: usize) -> *mut u32 {
    (UART0_PL011_BASE as usize + offset) as *mut u32
}

#[inline]
fn uart_init() {
    unsafe {
        write_volatile(pl011_reg(PL011_CR_OFFSET), 0);
        write_volatile(pl011_reg(PL011_IMSC_OFFSET), 0);
        write_volatile(pl011_reg(PL011_ICR_OFFSET), 0x7FF);
        write_volatile(pl011_reg(PL011_LCR_H_OFFSET), PL011_LCR_H_8N1_FIFO);
        write_volatile(pl011_reg(PL011_CR_OFFSET), PL011_CR_ENABLE_TX_RX);
    }
}

#[inline]
fn uart_putc(byte: u8) {
    unsafe {
        let mut spins = 0u32;
        while (read_volatile(pl011_reg(PL011_FR_OFFSET)) & PL011_FR_TXFF) != 0 && spins < 65_536 {
            spins += 1;
        }
        write_volatile(pl011_reg(PL011_DR_OFFSET), byte as u32);
    }
}

#[inline]
fn uart_flush() {
    unsafe {
        let mut spins = 0u32;
        while (read_volatile(pl011_reg(PL011_FR_OFFSET)) & PL011_FR_BUSY) != 0 && spins < 65_536 {
            spins += 1;
        }
        asm!("dsb sy", options(nostack));
    }
}

fn uart_puts(msg: &[u8]) {
    for &b in msg {
        uart_putc(b);
    }
}

/// Cleanly power off QEMU `virt` via PSCI `SYSTEM_OFF` (`0x8400_0008`), selecting the
/// architectural conduit for the active exception level (`SMC` at EL2 on
/// `-machine virt,virtualization=on`, `HVC` at EL1 fallback) before entering a `WFI` loop.
#[inline]
fn psci_system_off() -> ! {
    uart_flush();
    unsafe {
        asm!(
            "mrs  x1, CurrentEL",
            "lsr  x1, x1, #2",
            "and  x1, x1, #3",
            "cmp  x1, #2",
            "b.ne 1f",
            // At EL2 on QEMU `-machine virt,virtualization=on`, PSCI conduit is SMC.
            "movz x0, #0x0008",
            "movk x0, #0x8400, lsl #16",
            "smc  #0",
            "movz x0, #0x0008",
            "movk x0, #0x8400, lsl #16",
            "hvc  #0",
            "b    2f",
            "1:",
            // At EL1 on QEMU `-machine virt`, PSCI conduit is HVC.
            "movz x0, #0x0008",
            "movk x0, #0x8400, lsl #16",
            "hvc  #0",
            "movz x0, #0x0008",
            "movk x0, #0x8400, lsl #16",
            "smc  #0",
            "2:",
            "wfi",
            "b    2b",
            options(noreturn),
        );
    }
}

/// Drop privilege from EL2 (or EL1) into AArch64 EL0 at `entry_pc` via `ERET`, configuring
/// `HCR_EL2` (`RW=1 | TGE=1`) so EL0 `SVC #0` traps synchronously into `VBAR_EL2 + 0x400`,
/// and scrubbing Monitor GPRs `x2..x30` before transfer.
unsafe fn enter_el0(entry_pc: u64, sp_el0: u64, arg0: u64, arg1: u64) -> ! {
    // AArch64 EL0t (M[4:0] = 0b00000) with DAIF interrupts masked (bits [9:6] = 0b1111).
    const SPSR_EL0T_DAIF_MASKED: u64 = 0x3C0;
    // HCR_EL2: RW (bit 31) = AArch64 lower EL, TGE (bit 27) = trap EL0 general exceptions to EL2.
    const HCR_EL2_RW_TGE: u64 = (1u64 << 31) | (1u64 << 27);

    unsafe {
        asm!(
            "msr  sp_el0, x3",
            "mrs  x9, CurrentEL",
            "lsr  x9, x9, #2",
            "and  x9, x9, #3",
            "cmp  x9, #2",
            "b.ne 1f",
            "msr  hcr_el2, x5",
            "msr  elr_el2, x2",
            "msr  spsr_el2, x4",
            "isb",
            "b    2f",
            "1:",
            "msr  elr_el1, x2",
            "msr  spsr_el1, x4",
            "isb",
            "2:",
            "mov  x2, xzr",
            "mov  x3, xzr",
            "mov  x4, xzr",
            "mov  x5, xzr",
            "mov  x6, xzr",
            "mov  x7, xzr",
            "mov  x8, xzr",
            "mov  x9, xzr",
            "mov  x10, xzr",
            "mov  x11, xzr",
            "mov  x12, xzr",
            "mov  x13, xzr",
            "mov  x14, xzr",
            "mov  x15, xzr",
            "mov  x16, xzr",
            "mov  x17, xzr",
            "mov  x18, xzr",
            "mov  x19, xzr",
            "mov  x20, xzr",
            "mov  x21, xzr",
            "mov  x22, xzr",
            "mov  x23, xzr",
            "mov  x24, xzr",
            "mov  x25, xzr",
            "mov  x26, xzr",
            "mov  x27, xzr",
            "mov  x28, xzr",
            "mov  x29, xzr",
            "mov  x30, xzr",
            "eret",
            in("x0") arg0,
            in("x1") arg1,
            in("x2") entry_pc,
            in("x3") sp_el0,
            in("x4") SPSR_EL0T_DAIF_MASKED,
            in("x5") HCR_EL2_RW_TGE,
            options(noreturn),
        );
    }
}

/// Stage-0 EL2 Resident Firmware Monitor main admission routine.
#[unsafe(no_mangle)]
pub extern "C" fn stage0_main() -> ! {
    uart_init();

    // 1. Parse and CRC32-verify embedded 278-byte AArch64 `.pcbm` v1 bundle.
    let raw_pcbm: &[u8] = core::hint::black_box(&EMBEDDED_PCBM.0);
    let bundle = match PcbmBundle::parse(raw_pcbm) {
        Ok(b) => b,
        Err(_) => {
            uart_puts(b"STAGE0_AARCH64_VERIFY_FAIL\n");
            psci_system_off();
        }
    };

    // 2. Enforce Stage-0 EL2 hardware capability envelope before loading a single byte.
    let hdr = &bundle.header;
    let caps_ok = hdr.isa_id == ISA_AARCH64
        && (hdr.text_size as u64) <= EL0_CODE_SIZE
        && hdr.arena_base == EL0_ARENA_BASE
        && hdr.arena_size <= EL0_ARENA_SIZE
        && hdr.mmio_base == UART0_PL011_BASE
        && hdr.mmio_size <= UART0_PL011_SIZE
        && hdr.has_cap(CAP_WX_STRICT | CAP_UART_MMIO);

    if !caps_ok {
        uart_puts(b"STAGE0_AARCH64_CAP_DENY\n");
        psci_system_off();
    }

    // 2b. Zero-trust EL2 VCG -> CNF + VMP1 LRAT proof admission:
    //     Deterministically derive the expected Verification Condition CNF directly from
    //     `bundle.header` + `bundle.text` and require `bundle.proof` (`VMP1`) to match it
    //     byte-for-byte before running `stage0-lrat-check`.
    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    let lrat_ok = unsafe {
        let vcg_buf = &mut (*core::ptr::addr_of_mut!(VCG_PACKED_CNF)).0;
        match emit_aarch64_stage0_vcg_packed_cnf(
            hdr,
            bundle.text,
            EL0_CODE_BASE,
            STAGE0_EL2_MONITOR_BASE,
            STAGE0_EL2_MONITOR_SIZE,
            vcg_buf,
        ) {
            Ok((num_vars, _num_clauses, cnf_len)) => {
                uart_puts(b"STAGE0_AARCH64_VCG_OK\n");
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
                uart_puts(b"STAGE0_AARCH64_VCG_FAIL\n");
                false
            }
        }
    };
    if !lrat_ok {
        uart_puts(b"STAGE0_AARCH64_LRAT_FAIL\n");
        psci_system_off();
    }
    uart_puts(b"STAGE0_AARCH64_LRAT_OK\n");

    // 3. Copy verified A64 `.text` into isolated EL0 code window `0x4002_0000`.
    let code_dst = EL0_CODE_BASE as *mut u8;
    for (i, &byte) in bundle.text.iter().enumerate() {
        unsafe {
            write_volatile(code_dst.add(i), byte);
        }
    }

    // 4. Zero the isolated EL0 Arena `0x4003_0000..0x4004_0000`.
    let arena_words = (EL0_ARENA_SIZE / 8) as usize;
    let arena_dst = EL0_ARENA_BASE as *mut u64;
    for i in 0..arena_words {
        unsafe {
            write_volatile(arena_dst.add(i), 0);
        }
    }

    // Synchronize data and instruction caches before entering EL0 code window.
    unsafe {
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));
    }

    uart_puts(b"STAGE0_AARCH64_VERIFIED_BOOT\n");

    let entry_pc = match bundle.entry_pc(EL0_CODE_BASE) {
        Some(pc) => pc,
        None => psci_system_off(),
    };

    // 5. Drop from EL2 into native EL0 execution of the verified `.pcbm` binary.
    unsafe {
        enter_el0(entry_pc, EL0_ARENA_BASE + EL0_ARENA_SIZE, 42, 16);
    }
}

/// EL2 synchronous trap handler catching EL0 completion `SVC #0` (`x8 = 93`, `x0 = 0`)
/// or unexpected hardware faults.
#[unsafe(no_mangle)]
pub extern "C" fn trap_handler(
    esr: u64,
    _elr: u64,
    _far: u64,
    syscall_id: u64,
    exit_code: u64,
) -> ! {
    let ec = (esr >> 26) & 0x3F;
    let imm16 = esr & 0xFFFF;
    if ec == ESR_EC_SVC_AARCH64
        && imm16 == 0
        && syscall_id == PCBM_SVC_EXIT_SYSCALL
        && exit_code == 0
    {
        uart_puts(b"VM_AARCH64_PCBM_OK\n");
        uart_puts(b"PCBM_AARCH64_HALT_OK\n");
    } else {
        uart_puts(b"STAGE0_AARCH64_TRAP_FAULT\n");
    }
    psci_system_off();
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uart_puts(b"STAGE0_AARCH64_PANIC\n");
    psci_system_off();
}
