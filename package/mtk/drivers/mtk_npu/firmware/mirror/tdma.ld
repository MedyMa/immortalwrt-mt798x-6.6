/* SPDX-License-Identifier: BSD-3-Clause */
SECTIONS {
	rx_retry = 0x4e105c9e;
	.rxsite 0x4e105ca3 : { *(.rxsite) }
	ASSERT(SIZEOF(.rxsite) == 3, "RX branch size")
	rx_resume = 0x4e105ca6;
	.rxtap 0x4e10e000 : {
		*(.rxdispatch)
		*(.literal .literal.* .text .text.*)
		. = ALIGN(4);
	}
	ASSERT(SIZEOF(.rxtap) <= 5120, "RX observer exceeds reserved region")
	.unexpected : { *(.rodata* .data* .bss* COMMON) }
	ASSERT(SIZEOF(.unexpected) == 0, "unexpected runtime data")
	/DISCARD/ : { *(.comment .xtensa.info .xt.*) }
}
