ENTRY(start)
SECTIONS
{
    . = 0x10000;
    .text : { *(.text .text.*) }
    . = 0x20000;
    .data : { *(.rodata .rodata.*) *(.data .data.*) *(.bss .bss.*) *(COMMON) }
    /DISCARD/ : { *(.eh_frame) *(.comment) *(.note.*) }
}
