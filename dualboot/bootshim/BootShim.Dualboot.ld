OUTPUT_FORMAT("elf64-littleaarch64")
OUTPUT_ARCH(aarch64)
ENTRY(_Head)
SECTIONS {
    . = 0x0;
    .text : {
        *(.text.head)
        *(.text*)
    }
    .rodata : ALIGN(8) { *(.rodata*) }
    .data   : ALIGN(8) { *(.data*) }
    .bss    : ALIGN(8) { *(.bss*) *(COMMON) }
    ASSERT(. <= 0x1000, "BootShim exceeds 4 KiB (0x1000) ceiling before SILICIUM_UEFI.fd")
    ASSERT(SIZEOF(.data) == 0, "BootShim flat binary must have zero mutable .data")
    ASSERT(SIZEOF(.bss) == 0, "BootShim flat binary must have zero .bss")
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
