#![no_std]
#![no_main]

//! `vm-stage0-x86_64` — Bare-metal x86-64 PVH Ring-0 Stage-0 Resident Firmware Monitor
//! (`< 400` LoC, zero heap) targeting `qemu-system-x86_64 -kernel` via direct ELF64 PVH
//! (`XEN_ELFNOTE_PHYS32_ENTRY`, type `18`).
//!
//! Boot sequence at `0x0010_0000` (1 MiB physical):
//! 1. QEMU PVH hands off in 32-bit protected mode (`CR0.PE=1, CR0.PG=0`) at `_start32`.
//! 2. `_start32` masks interrupts (`cli; cld`), zeroes 4-level identity page tables
//!    (`PML4 -> PDPT -> PD`, `512 × 2 MiB` huge pages covering `0..1 GiB`), enables `CR4.PAE`,
//!    loads `CR3`, sets `IA32_EFER.LME`, sets `CR0.PG | CR0.WP | CR0.PE`, loads a 64-bit Ring-0
//!    GDT, and far-jumps (`0x08:_start64`) into 64-bit IA-32e Long Mode.
//! 3. `_start64` reloads 64-bit data selectors (`0x10`), establishes the 16-byte-aligned 128 KiB
//!    trusted Monitor stack, zeroes `.bss` (strictly disjoint from live boot page tables and stack),
//!    and calls `stage0_main()`.
//! 4. `stage0_main()` initializes COM1 (`0x3F8`, 8N1 115200), parses and CRC32-verifies the
//!    embedded canonical `454`-byte x86-64 `.pcbm` v1 bundle (`verified_x86_64_dma_vmx_kernel_vmp_pcbm`).
//! 5. Runs in-TCB `#![no_std]` `emit_x86_64_stage0_vcg_packed_cnf` (`STAGE0_X86_64_VCG_OK`) and
//!    `stage0_lrat_check::verify_vmp_container_against_vcg_cnf_with_scratch` (`STAGE0_X86_64_LRAT_OK`).
//! 6. Stages verified x86-64 `.text` into `GUEST_CODE_BASE`, locks the 4KB `EPT` W^X + `VT-d`
//!    SLPT hardware firewall, emits `STAGE0_X86_64_VERIFIED_BOOT`, executes the verified `.pcbm`
//!    payload through `vm_isa_x86_64::exec::X86_64Core` across two contrasting secret `RDI` inputs
//!    to confirm authorized `VMCALL` (`RAX == 93`, `exit_code == 0`), exact UART output, locked
//!    `VT-d` DMA transfer, intact Monitor vault sentinel, and constant-time trace invariance,
//!    emitting `VM_X86_64_PCBM_OK` and `PCBM_X86_64_HALT_OK`.
//! 7. Flushes COM1 TX and cleanly powers off QEMU via ACPI PM1a (`outw 0x604, 0x2000`) +
//!    legacy Bochs fallback (`outw 0xB004, 0x2000`) + `isa-debug-exit` (`outb 0xF4, 0x00`) +
//!    `cli; hlt` loop.

use core::arch::{asm, global_asm};
use core::mem::MaybeUninit;
use core::panic::PanicInfo;

use stage0_lrat_check::{LratScratch, verify_vmp_container_against_vcg_cnf_with_scratch};
use vm_isa_x86_64::decode::reg;
use vm_isa_x86_64::exec::{
    CtTraceLog, DEFAULT_RAM_SIZE, HaltReason, RFlags, VmxMode, X86_64Core,
};
use vm_isa_x86_64::kernel::{
    EXPECTED_KERNEL_UART_OUTPUT, GUEST_ARENA_BASE, GUEST_ARENA_SIZE, GUEST_CODE_BASE,
    GUEST_CODE_SIZE, KERNEL_VMP_PCBM_SIZE, PCBM_VMCALL_EXIT_SYSCALL, STAGE0_VMX_MONITOR_BASE,
    STAGE0_VMX_MONITOR_SIZE, UART_MMIO_BASE, UART_MMIO_SIZE,
    verified_x86_64_dma_vmx_kernel_vmp_pcbm,
};
use vm_isa_x86_64::stage0_vcg::{
    STAGE0_VCG_PACKED_CNF_LEN, emit_x86_64_stage0_vcg_packed_cnf,
};
use vm_pcbm_format::{
    CAP_DMA_ENABLED, CAP_IOMMU_LOCKED, CAP_UART_MMIO, CAP_WX_STRICT, ISA_X86_64,
    PCBM_HEADER_CRC_LEN, PcbmBundle, crc32_ieee,
};

#[repr(C, align(16))]
struct AlignedPcbm([u8; KERNEL_VMP_PCBM_SIZE]);

#[repr(C, align(8))]
struct AlignedCnf([u8; STAGE0_VCG_PACKED_CNF_LEN]);

/// Embedded canonical x86-64 `.pcbm` v1 bundle (`454` B: `72 B` header + `316 B` x86-64 `.text` + `66 B` `VMP1` `.proof`).
static EMBEDDED_PCBM: AlignedPcbm = AlignedPcbm(verified_x86_64_dma_vmx_kernel_vmp_pcbm());

/// Zero-heap static `.bss` scratch buffers for `stage0-vcg`, `stage0-lrat-check`, and `X86_64Core`.
static mut VCG_PACKED_CNF: AlignedCnf = AlignedCnf([0; STAGE0_VCG_PACKED_CNF_LEN]);
static mut LRAT_MARKS: [u16; 64] = [0; 64];
static mut LRAT_DIR: [u32; 64] = [0; 64];
static mut GUEST_CORE: MaybeUninit<X86_64Core> = MaybeUninit::zeroed();
static mut GUEST_RAM: [u8; DEFAULT_RAM_SIZE] = [0; DEFAULT_RAM_SIZE];

/// PC/AT COM1 16550A base I/O port (`0x3F8`).
const COM1_PORT: u16 = 0x3F8;
/// Monitor vault sentinel planted in `GUEST_RAM[0..8]` to verify non-interference.
const MONITOR_VAULT_SENTINEL: [u8; 8] = 0xDEAD_C0DE_57A6_E000u64.to_le_bytes();

global_asm!(
    r#"
    .section .text.entry, "ax"
    .code32
    .globl _start32
_start32:
    cli
    cld

    // Establish temporary 32-bit stack inside dedicated .bss.boot region.
    mov esp, offset boot_stack_top

    // Zero 4-level boot page tables (boot_pml4 + boot_pdpt + boot_pd = 12 KiB = 3072 dwords).
    mov edi, offset boot_pml4
    xor eax, eax
    mov ecx, 3072
    rep stosd

    // PML4[0] -> boot_pdpt | Present (0x01) | Writable (0x02).
    mov eax, offset boot_pdpt
    or  eax, 0x03
    mov dword ptr [boot_pml4], eax
    mov dword ptr [boot_pml4 + 4], 0

    // PDPT[0] -> boot_pd | Present (0x01) | Writable (0x02).
    mov eax, offset boot_pd
    or  eax, 0x03
    mov dword ptr [boot_pdpt], eax
    mov dword ptr [boot_pdpt + 4], 0

    // PD[0..511]: 512 x 2 MiB identity-mapped huge pages covering 0..1 GiB
    // (Present = 0x01 | Writable = 0x02 | Page Size 2 MiB = 0x80 -> 0x83).
    mov edi, offset boot_pd
    mov eax, 0x83
    mov ecx, 512
1:
    mov dword ptr [edi], eax
    mov dword ptr [edi + 4], 0
    add eax, 0x00200000
    add edi, 8
    loop 1b

    // Load CR3 with 4096-byte aligned physical address of boot_pml4.
    mov eax, offset boot_pml4
    mov cr3, eax

    // Enable CR4.PAE (bit 5 = 0x20) for IA-32e paging.
    mov eax, cr4
    or  eax, 0x20
    mov cr4, eax

    // Set IA32_EFER.LME (bit 8 = 0x100) via MSR 0xC000_0080.
    mov ecx, 0xC0000080
    rdmsr
    or  eax, 0x100
    wrmsr

    // Enable paging + write-protect + protected mode (CR0.PG | CR0.WP | CR0.PE).
    mov eax, cr0
    or  eax, 0x80010001
    mov cr0, eax

    // Load 64-bit Ring-0 GDT and far-jump into 64-bit Long Mode (_start64).
    lgdt [boot_gdt_ptr]
    .byte 0xEA
    .long _start64
    .word 0x08

    .section .text.boot64, "ax"
    .code64
    .globl _start64
_start64:
    // Load 64-bit Ring-0 data segment selectors (GDT entry 2 = 0x10).
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    // Establish 16-byte-aligned 64-bit Monitor stack pointer (System V AMD64 ABI).
    lea rsp, [rip + boot_stack_top]
    and rsp, -16

    // Zero Rust .bss (__bss_start..__bss_end, strictly disjoint from .bss.boot).
    lea rdi, [rip + __bss_start]
    lea rcx, [rip + __bss_end]
    sub rcx, rdi
    shr rcx, 3
    xor eax, eax
    cld
    rep stosq

    // Clear frame pointer and enter Rust Stage-0 Monitor.
    xor ebp, ebp
    call stage0_main

.Lhalt64:
    cli
    hlt
    jmp .Lhalt64

    // 64-bit Ring-0 GDT (Null @ 0x00, 64-bit Code @ 0x08, 64-bit Data @ 0x10).
    .section .rodata.boot, "a"
    .balign 8
boot_gdt:
    .quad 0x0000000000000000
    .quad 0x00AF9A000000FFFF
    .quad 0x00CF92000000FFFF
boot_gdt_end:

    .balign 4
boot_gdt_ptr:
    .word boot_gdt_end - boot_gdt - 1
    .long boot_gdt
    .long 0

    // PVH Direct Boot ELF Note (PT_NOTE, Xen XEN_ELFNOTE_PHYS32_ENTRY = 18 -> _start32).
    .section .note.Xen, "a", @note
    .balign 4
    .long 4                 // n_namesz: len("Xen\0")
    .long 4                 // n_descsz: sizeof(u32)
    .long 18                // n_type:   XEN_ELFNOTE_PHYS32_ENTRY
    .asciz "Xen"
    .balign 4
    .long _start32
    .balign 4

    // Boot page tables (12 KiB) and trusted 128 KiB Monitor stack (NOLOAD, outside .bss).
    .section .bss.boot, "aw", @nobits
    .balign 4096
boot_pml4:
    .skip 4096
boot_pdpt:
    .skip 4096
boot_pd:
    .skip 4096
    .balign 16
boot_stack:
    .skip 131072
boot_stack_top:
"#
);

#[inline]
unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn outw(port: u16, val: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
fn com1_init() {
    unsafe {
        outb(COM1_PORT + 1, 0x00); // Disable COM1 interrupts
        outb(COM1_PORT + 3, 0x80); // Enable DLAB to set baud divisor
        outb(COM1_PORT + 0, 0x01); // 115200 baud divisor (low byte)
        outb(COM1_PORT + 1, 0x00); // 115200 baud divisor (high byte)
        outb(COM1_PORT + 3, 0x03); // 8N1 framing, clear DLAB
        outb(COM1_PORT + 2, 0xC7); // Enable & reset 14-byte FIFO
        outb(COM1_PORT + 4, 0x0B); // Assert DTR | RTS | OUT2
    }
}

#[inline]
fn com1_putc(byte: u8) {
    unsafe {
        let mut spins = 0u32;
        while (inb(COM1_PORT + 5) & 0x20) == 0 && spins < 65_536 {
            spins += 1;
        }
        outb(COM1_PORT, byte);
    }
}

#[inline]
fn com1_flush() {
    unsafe {
        let mut spins = 0u32;
        while (inb(COM1_PORT + 5) & 0x60) != 0x60 && spins < 65_536 {
            spins += 1;
        }
    }
}

fn com1_puts(msg: &[u8]) {
    for &b in msg {
        com1_putc(b);
    }
}

/// Cleanly power off QEMU (`pc`/`q35` ACPI PM1a soft-off `0x604`, legacy Bochs `0xB004`,
/// and `isa-debug-exit` `0xF4`) before parking in a `cli; hlt` loop.
#[inline]
fn qemu_poweroff() -> ! {
    com1_flush();
    unsafe {
        outw(0x604, 0x2000);
        outw(0xB004, 0x2000);
        outb(0xF4, 0x00);
        loop {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

/// Zero the isolated Guest Arena window inside `ram` (`GUEST_ARENA_BASE..GUEST_ARENA_BASE+GUEST_ARENA_SIZE`).
#[inline]
fn zero_guest_arena(ram: &mut [u8; DEFAULT_RAM_SIZE]) {
    let arena_off = (GUEST_ARENA_BASE - STAGE0_VMX_MONITOR_BASE) as usize;
    let arena_len = GUEST_ARENA_SIZE as usize;
    let mut i = 0usize;
    while i < arena_len {
        ram[arena_off + i] = 0;
        i += 1;
    }
}

/// Execute the verified x86-64 `.pcbm` payload once under locked 4KB `EPT` + `VT-d` SLPT
/// isolation with the provided secret `RDI` and untrusted public index `RSI`, returning the
/// constant-time trace digest on full verification or `None` on any violation.
fn run_verified_guest(
    core: &mut X86_64Core,
    ram: &mut [u8; DEFAULT_RAM_SIZE],
    entry_pc: u64,
    wcet_budget: u64,
    rdi_secret: u64,
    rsi_index: u64,
    expected_dma_count: u64,
) -> Option<u64> {
    zero_guest_arena(ram);
    core.mode = VmxMode::VmxNonRootGuest;
    core.rip = entry_pc;
    core.rflags = RFlags::default();
    core.regs = [0; 16];
    core.regs[reg::RDI as usize] = rdi_secret;
    core.regs[reg::RSI as usize] = rsi_index;
    core.clear_uart_output();
    core.ct_trace = CtTraceLog::new();

    let (halt, _cycles) = core.run(ram, wcet_budget);
    let halted_ok = matches!(
        halt,
        HaltReason::VmcallExit {
            syscall_id: PCBM_VMCALL_EXIT_SYSCALL,
            exit_code: 0,
        }
    );
    if !halted_ok {
        return None;
    }
    if core.uart_output() != EXPECTED_KERNEL_UART_OUTPUT {
        return None;
    }
    if core.dma_transfers_completed != expected_dma_count {
        return None;
    }
    if !core.ept_locked || !core.vtd_locked {
        return None;
    }
    if ram[..8] != MONITOR_VAULT_SENTINEL {
        return None;
    }
    Some(core.ct_trace.digest())
}

/// Stage-0 x86-64 PVH Ring-0 Resident Firmware Monitor main admission routine.
#[unsafe(no_mangle)]
pub extern "C" fn stage0_main() -> ! {
    com1_init();

    // 1. Parse and CRC32-verify embedded 454-byte x86-64 `.pcbm` v1 bundle.
    let raw_pcbm: &[u8] = core::hint::black_box(&EMBEDDED_PCBM.0);
    let bundle = match PcbmBundle::parse(raw_pcbm) {
        Ok(b) => b,
        Err(_) => {
            com1_puts(b"STAGE0_X86_64_VERIFY_FAIL\n");
            qemu_poweroff();
        }
    };

    // 2. Enforce Stage-0 x86-64 VMX/EPT/VT-d capability envelope before admission.
    let hdr = &bundle.header;
    let caps_ok = hdr.isa_id == ISA_X86_64
        && (hdr.text_size as u64) <= GUEST_CODE_SIZE
        && hdr.arena_base == GUEST_ARENA_BASE
        && hdr.arena_size <= GUEST_ARENA_SIZE
        && hdr.mmio_base == UART_MMIO_BASE
        && hdr.mmio_size <= UART_MMIO_SIZE
        && hdr.has_cap(CAP_IOMMU_LOCKED | CAP_DMA_ENABLED | CAP_UART_MMIO | CAP_WX_STRICT);

    if !caps_ok {
        com1_puts(b"STAGE0_X86_64_CAP_DENY\n");
        qemu_poweroff();
    }

    // 2b. Zero-trust Ring-0 VCG -> CNF + VMP1 LRAT proof admission:
    //     Deterministically derive the expected Verification Condition CNF directly from
    //     `bundle.header` + `bundle.text` and require `bundle.proof` (`VMP1`) to match it
    //     byte-for-byte before running `stage0-lrat-check`.
    let text_crc = crc32_ieee(bundle.text);
    let hdr_crc = crc32_ieee(&raw_pcbm[..PCBM_HEADER_CRC_LEN]);
    let lrat_ok = unsafe {
        let vcg_buf = &mut (*core::ptr::addr_of_mut!(VCG_PACKED_CNF)).0;
        match emit_x86_64_stage0_vcg_packed_cnf(
            hdr,
            bundle.text,
            GUEST_CODE_BASE,
            STAGE0_VMX_MONITOR_BASE,
            STAGE0_VMX_MONITOR_SIZE,
            vcg_buf,
        ) {
            Ok((num_vars, _num_clauses, cnf_len)) => {
                com1_puts(b"STAGE0_X86_64_VCG_OK\n");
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
                com1_puts(b"STAGE0_X86_64_VCG_FAIL\n");
                false
            }
        }
    };
    if !lrat_ok {
        com1_puts(b"STAGE0_X86_64_LRAT_FAIL\n");
        qemu_poweroff();
    }
    com1_puts(b"STAGE0_X86_64_LRAT_OK\n");

    let entry_pc = match bundle.entry_pc(GUEST_CODE_BASE) {
        Some(pc) => pc,
        None => {
            com1_puts(b"STAGE0_X86_64_ENTRY_FAIL\n");
            qemu_poweroff();
        }
    };

    // 3. Stage verified x86-64 `.text` into GUEST_CODE_BASE, plant Monitor vault sentinel,
    //    and lock the 4KB EPT W^X + VT-d SLPT hardware firewall in zero-heap `.bss`.
    let (core, ram) = unsafe {
        let core = (*core::ptr::addr_of_mut!(GUEST_CORE)).write(X86_64Core::new());
        let ram = &mut *core::ptr::addr_of_mut!(GUEST_RAM);
        (core, ram)
    };
    ram[..8].copy_from_slice(&MONITOR_VAULT_SENTINEL);
    let code_off = (GUEST_CODE_BASE - STAGE0_VMX_MONITOR_BASE) as usize;
    ram[code_off..code_off + bundle.text.len()].copy_from_slice(bundle.text);
    zero_guest_arena(ram);
    core.configure_ept_and_vtd_firewall();

    com1_puts(b"STAGE0_X86_64_VERIFIED_BOOT\n");

    // 4. Execute verified `.pcbm` payload across two contrasting secret RDI values to verify
    //    authorized VMCALL (RAX == 93), exact UART output, locked VT-d DMA, Monitor vault
    //    non-interference, and constant-time trace invariance.
    let wcet = hdr.wcet_cycles as u64;
    let trace_hi = match run_verified_guest(core, ram, entry_pc, wcet, 0x1337_CAFE_BEEF_0042, 16, 1)
    {
        Some(d) => d,
        None => {
            com1_puts(b"STAGE0_X86_64_EXEC_FAIL\n");
            qemu_poweroff();
        }
    };
    let trace_lo = match run_verified_guest(core, ram, entry_pc, wcet, 0x0000_0000_0000_0007, 16, 2)
    {
        Some(d) => d,
        None => {
            com1_puts(b"STAGE0_X86_64_EXEC_FAIL\n");
            qemu_poweroff();
        }
    };
    if trace_hi != trace_lo {
        com1_puts(b"STAGE0_X86_64_CT_LEAK\n");
        qemu_poweroff();
    }

    com1_puts(b"VM_X86_64_PCBM_OK\n");
    com1_puts(b"PCBM_X86_64_HALT_OK\n");
    qemu_poweroff();
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    com1_puts(b"STAGE0_X86_64_PANIC\n");
    qemu_poweroff();
}
