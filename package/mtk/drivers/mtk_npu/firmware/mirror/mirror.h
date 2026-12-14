/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef DPDK_TOPS_CLASSIFIER_H
#define DPDK_TOPS_CLASSIFIER_H
/* NET mailbox handler for CX0. The dispatcher owns cache maintenance and
 * passes the uncached, linker-reserved page of cluster common SRAM.
 * Return 0 to let the existing NET dispatcher process unrelated commands.
 */
int mirror_net(volatile unsigned char *page, volatile unsigned int words[4]);
#endif
