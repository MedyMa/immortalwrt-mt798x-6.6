// SPDX-License-Identifier: GPL-2.0-only
/* Resolve one mirror source. No forwarding, packet sockets or policy writes. */
#include "wifi-roles.h"

int main(void)
{
	struct snapshot s = {0};
	unsigned indices[3];
	uint32_t id;
	for (unsigned i = 0; i < 3; i++) {
		indices[i] = device(aps[i]);
		if (!indices[i])
			return 1;
	}
	/* Find the AP's actual master first. Never accept a caller-supplied
	 * device, guess from br-* or mirror the VLAN parent as a fallback. */
	FILE *f = fopen("/sys/class/net/ra0/master/ifindex", "re");
	if (!f)
		return 1;
	bool attached = fscanf(f, "%u", &s.master) == 1 && s.master;
	fclose(f);
	if (!attached)
		return 1;
	struct ubus_context *bus = ubus_connect(NULL);
	if (!bus)
		return 1;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	int rc = !b.head || ubus_lookup_id(bus, "network.interface", &id) ||
		ubus_invoke(bus, id, "dump", b.head, on_dump, &s, 1000);
	blob_buf_free(&b);
	ubus_free(bus);
	if (rc || !s.valid)
		return 1;
	bool lan = s.role[0].index == s.master;
	bool wan = s.role[1].index == s.master;
	if (lan && wan)
		return 1;
	unsigned selected = lan ? 0 : wan ? 1 : 2;
	const struct role *r = &s.role[selected];
	if (r->index != s.master || !forwarding(r, indices))
		return 1;
	printf("%s %s %u %u %u %u\n", roles[selected], r->name, r->index,
	       indices[0], indices[1], indices[2]);
	return 0;
}
