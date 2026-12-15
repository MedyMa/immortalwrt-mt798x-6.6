/* SPDX-License-Identifier: BSD-3-Clause */
/* Pinned ReBB RX task, just after call8 at 5b7c, before the consumer
 * advances CRX. The displaced beqz retries the vendor wait on zero.
 * Only use the call-clobbered window. Never acknowledge a descriptor.
 */
.section .rxsite,"ax"
.begin no-transform
	j rx_dispatch
.end no-transform
.section .rxdispatch,"ax"
.align 4
control: .word 0x4e10f000
rx_dispatch:
	bnez a10, awake
	j rx_retry
awake:
	mov a3, a10
	l32r a11, control
	dhi a11, 0
	memw
	l32i a12, a11, 0
	beqz a12, resume_rx
	l16ui a10, a2, 16
	bnei a10, 1, resume_rx
	l16ui a10, a2, 172
	call8 observe_rx
resume_rx:
	mov a10, a3
	j rx_resume
