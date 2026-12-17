OUTPUT_ARCH(aarch64)
ENTRY(_start)

MEMORY {
    MONITOR_RAM (rwx) : ORIGIN = 0x40000000, LENGTH = 64K
}

SECTIONS {
    . = 0x40000000;

    .text.entry : {
        KEEP(*(.text.entry))
    } > MONITOR_RAM

    .text : ALIGN(4) {
        *(.text .text.*)
    } > MONITOR_RAM

    .rodata : ALIGN(8) {
        *(.rodata .rodata.*)
    } > MONITOR_RAM

    .data : ALIGN(8) {
        *(.data .data.*)
    } > MONITOR_RAM

    .bss (NOLOAD) : ALIGN(8) {
        __bss_start = .;
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } > MONITOR_RAM

    /DISCARD/ : {
        *(.eh_frame .eh_frame_hdr .comment .note.*)
    }
}
