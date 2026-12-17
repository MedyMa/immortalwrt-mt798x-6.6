/* SPDX-License-Identifier: GPL-2.0-only */
/* Adapted from meehien/tops-aqm a0c4f8e, modified 2026-12-17. */
/* TOPS offload core: code (and its literals) in ITCM from the reset vector; no data sections allowed */
ENTRY(_start)
SECTIONS
{
	.text 0x40020000 : { *(.text.start) start.o(.text) *(.literal .text .literal.* .text.*) }
	/DISCARD/ : { *(.comment) *(.xtensa.info) *(.xt.*) }
	.check : { *(.rodata* .data* .bss* COMMON) }
	ASSERT(SIZEOF(.check) == 0, "mt7988 unicast must not use data sections")
	ASSERT(SIZEOF(.text) <= 0x8000, "ITCM is 32 KiB")
}
