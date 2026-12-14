/* SPDX-License-Identifier: BSD-3-Clause */
SECTIONS {
	.site 0x4e1056d0 : { *(.site) }
	ASSERT(SIZEOF(.site) == 6, "expected two displaced l32r instructions")
	resume = ADDR(.site) + SIZEOF(.site);

	/* ReBB clears [0x4e10a5c0,0x4e10b5d0) at startup. */
	.extension 0x4e10c000 : {
		*(.dispatch)
		*(.literal .literal.* .text .text.*)
		. = ALIGN(4);
	}
	ASSERT(SIZEOF(.extension) <= 4096, "CX0 code exceeds reserved region")
	.mailbox 0x4e10d000 : {
		mirror_page = .;
		. += 4096 - 4;
		LONG(0x52345031)
	}
	.unexpected : { *(.rodata* .data* .bss* COMMON) }
	ASSERT(SIZEOF(.unexpected) == 0, "unexpected runtime data")
	/DISCARD/ : { *(.comment .xtensa.info .xt.*) }
}
