OUTPUT_ARCH(riscv)
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x80000000;
 .text : { *(.text.init) *(.text*) } :text
 .rodata : { *(.rodata*) } :text
 .data : { *(.data*) } :data
 .tohost : ALIGN(64) { *(.tohost) } :data
 .bss : { *(.bss*) *(COMMON) } :data
}
