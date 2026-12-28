/* SPDX-License-Identifier: Apache-2.0 */
/* The monitor's layout. The offsets from the base are those of the
 * handover contract version 2 (crates/native-model/src/handover_v2.rs:
 * IMAGE_SIZE, STACK_OFFSET, STACK_SIZE, BLOCK_OFFSET, BLOCK_SIZE, HEAP_OFFSET,
 * HEAP_SIZE); the monitor checks them at run time against the contract too.
 * The base is the start of the monitor's memory in the experimental plan
 * (32 MiB); the boot stage refuses an image whose footprint is not inside it.
 * Passed to the linker by .cargo/config.toml and tools/monitor-build.sh.
 */
ENTRY(_start)
SECTIONS
{
    . = 0x2000000;
    __image_start = .;
    .text : { KEEP(*(.text.entry)) *(.text .text.*) }
    .rodata : ALIGN(4096) { *(.rodata .rodata.*) }
    .data : ALIGN(4096) { *(.data .data.*) }
    .bss : ALIGN(4096) { *(.bss .bss.*) *(COMMON) }
    __image_used = .;
    ASSERT(__image_used <= __image_start + 0x200000, "monitor image larger than IMAGE_SIZE")
    __image_end = __image_start + 0x200000;
    __stack_bottom = __image_start + 0x200000;
    __stack_top = __stack_bottom + 0x10000;
    __block_start = __image_start + 0x300000;
    __block_end = __block_start + 0x40000;
    __heap_start = __image_start + 0x400000;
    __heap_end = __heap_start + 0x400000;
    /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) }
}
