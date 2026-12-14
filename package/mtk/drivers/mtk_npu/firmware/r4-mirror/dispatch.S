/* SPDX-License-Identifier: BSD-3-Clause */
/* ReBB 1.1.0.0 AP -> CX interrupt, already inside a windowed frame.
 * Only a3 and a4 are dead at this point (the two displaced l32r).
 */
.section .site,"ax"
.begin no-transform
	j dispatch
	nop
.end no-transform

.section .dispatch,"ax"
.align 4
set_addr: .word 0x09610b00
clr_addr: .word 0x09610b04
magic:    .word 0x52344d31
page:     .word 0x0980d000
dispatch:
	rsr.prid a3
	extui a4, a3, 0, 2
	bnez a4, original
	l32r a3, set_addr
	memw
	l32i a4, a3, 0
	bnei a4, 2, original
	l32i a4, a3, 8
	bnei a4, 1, original
	l32i a4, a3, 12
	l32r a3, magic
	bne a4, a3, original

	/* No extra stack frame beyond the original call8 at 0x4e1056ef. */
	l32r a10, page
	l32r a11, set_addr
	addi a11, a11, 12
	memw
	call8 r4_mirror_net
	memw
	l32r a3, clr_addr
	movi a4, 2
	s32i a4, a3, 0
	memw
	retw.n
original:
	l32r a3, set_addr
	l32r a4, clr_addr
	j resume
