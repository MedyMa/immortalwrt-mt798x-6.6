/* SPDX-License-Identifier: BSD-3-Clause */
.section .init,"ax"
.global _start
_start:
 movi a2,0
 wsr a2,windowbase
 movi a2,1
 wsr a2,windowstart
 movi a2,0x40020
 wsr a2,ps
 rsync
 movi a1,0x40007f00
 j test
.global finish
finish:
 bnez a2, failed
 movi a2,4
 movi a3,1
 movi a4,0x4000a000
 movi a5,512
 simcall
 movi a2,0
failed:
 mov a3,a2
 movi a2,1
 simcall

.global rx
.align 4
rx:
 entry a1,96
 mov a10,a3
 movi a3,23
 j hook
.section .rxsite,"ax"
.begin no-transform
 movi.n a2,5
 retw.n
 .byte 0
hook:
 .incbin "hook.bin"
 bne a10,a3,broken
 movi.n a2,7
 retw.n
broken:
 movi.n a2,8
 retw.n
.end no-transform
.section .rxtap,"ax"
.incbin "rxtap.bin"

.section .slots,"a"
.incbin "slots.bin"
