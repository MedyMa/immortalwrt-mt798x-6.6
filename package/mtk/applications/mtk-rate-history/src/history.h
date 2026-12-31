// SPDX-License-Identifier: GPL-2.0-only
#ifndef MTK_HISTORY_ABI_H
#define MTK_HISTORY_ABI_H
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#ifndef HISTORY_PATH
#define HISTORY_PATH "/var/run/mtk-rate-history.v1"
#endif
#ifndef EIP
#define EIP "/sys/module/crypto_eip_inline"
#endif
#define LAB "/var/run/netns/dpdklab"
#define MAX_PORTS 64
#define NET_COUNT 62
#define AES_COUNT 22
#define MAX_ROWS (MAX_PORTS+1)

/* Linux /proc/net/dev, shared by the writer and live RPC. Validate
 * all 16 columns in one pass, including the counters we do not publish. */
static inline bool dev_counters(const char *p, uint64_t v[16])
{
	for (unsigned i = 0; i < 16; i++) {
		if (i && *p != ' ' && *p != '\t') return false;
		while (*p == ' ' || *p == '\t') p++;
		const char *first = p;
		uint64_t n = 0;
		while (*p >= '0' && *p <= '9') {
			unsigned digit = *p++ - '0';
			if (p - first > 20 || n > (UINT64_MAX - digit) / 10) return false;
			n = n * 10 + digit;
		}
		if (p == first) return false;
		v[i] = n;
	}
	while (*p == ' ' || *p == '\t') p++;
	return *p == '\n' && !p[1];
}

struct sample { uint64_t ms, first, second; };
struct key { char name[IFNAMSIZ]; uint64_t id, ns; };
struct reading { struct key key; struct sample data; };
struct slot { struct key key; uint32_t next, count; };
_Static_assert(sizeof(struct slot)==40 && sizeof(struct sample)==24 &&
               __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__, "history ABI");
static struct slot slots[MAX_ROWS]; /* Index 0 reserved for AES. */
static const size_t base = sizeof(slots);
static const size_t size = sizeof(slots) + sizeof(struct sample)*(AES_COUNT+NET_COUNT*MAX_PORTS);
#endif
