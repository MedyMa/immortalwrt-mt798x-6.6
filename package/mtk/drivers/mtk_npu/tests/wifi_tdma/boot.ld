/* SPDX-License-Identifier: BSD-3-Clause */
ENTRY(_start)
SECTIONS {
 .slots 0x40100000 : { *(.slots) }
 .rxsite 0x4e105b7a : { *(.rxsite) }
 .rxtap 0x4e10e000 : { *(.rxtap) }
 .text 0x4e108000 : { *(.init.literal) *(.init) *(.literal* .text*) }
}
