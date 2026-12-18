OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start32)

PHDRS {
    load PT_LOAD FLAGS(7);  /* PF_R | PF_W | PF_X */
    note PT_NOTE FLAGS(4);  /* PF_R */
}

MEMORY {
    MONITOR_RAM (rwx) : ORIGIN = 0x00100000, LENGTH = 1M
}

SECTIONS {
    . = 0x00100000;

    .text.entry : {
        KEEP(*(.text.entry))
    } > MONITOR_RAM :load

    .text : ALIGN(16) {
        KEEP(*(.text.boot64))
        *(.text .text.*)
    } > MONITOR_RAM :load

    .rodata : ALIGN(8) {
        KEEP(*(.rodata.boot))
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
    } > MONITOR_RAM :load

    .data : ALIGN(8) {
        *(.data .data.*)
        *(.got .got.*)
    } > MONITOR_RAM :load

    .note.Xen : ALIGN(4) {
        KEEP(*(.note.Xen))
    } > MONITOR_RAM :load :note

    __rom_end = .;

    /* Boot page tables (PML4/PDPT/PD) and trusted 128 KiB Monitor stack live outside __bss_start..__bss_end. */
    .bss.boot (NOLOAD) : ALIGN(4096) {
        KEEP(*(.bss.boot))
    } > MONITOR_RAM :load

    .bss (NOLOAD) : ALIGN(8) {
        __bss_start = .;
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } > MONITOR_RAM :load

    /DISCARD/ : {
        *(.eh_frame .eh_frame_hdr .comment .note.gnu.* .note.ABI-tag)
    }
}

ASSERT((__rom_end - 0x00100000) <= 65536, "Stage-0 x86_64 ROM exceeds 64 KiB window");
