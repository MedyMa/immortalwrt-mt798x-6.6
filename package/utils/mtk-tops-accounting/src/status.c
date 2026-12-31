// SPDX-License-Identifier: GPL-2.0-only
// Read-only MT7988 status. No MIB drain, FOE walk, counter reset or mount.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#ifndef MTK_USAGE_ONLY
#include <json-c/json.h>
#endif
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifndef SYSROOT
#define SYSROOT ""
#endif
#define MCU SYSROOT "/sys/bus/platform/drivers/mediatek,npu/*/npu/mcu/"
#define NPU SYSROOT "/proc/npu/"
#define HNAT SYSROOT "/sys/kernel/debug/hnat/"
#define LEN(a) (sizeof(a) / sizeof((a)[0]))

#ifdef MTK_USAGE_ONLY
static char buf[512 + 1];
#else
typedef struct json_object Json;
#define put json_object_object_add
#define number(j,k,n) put((j), (k), json_object_new_int64(n))
#define flag(j,k,b) put((j), (k), json_object_new_boolean(b))
#define text(j,k,s) put((j), (k), json_object_new_string(s))
#define object json_object_new_object

/* One process, one output. All strings are copied before reusing the buffer. */
static char buf[65536 + 1];
#endif
static size_t trailing;
static volatile sig_atomic_t expired;

static void expire(int signo)
{
	(void)signo;
	expired = 1;
}

/* Preserve the size bound including trailing newlines. Limit slow nodes
 * independently, so e.g. a failed mailbox does not erase CPU-return data. */
static const char *read_node(const char *path, size_t limit, bool device_tree)
{
	size_t len = 0;
	int fd;
	const char *error = NULL;

	buf[0] = 0;
	trailing = 0;
	if (limit >= sizeof(buf))
		return "truncated";
	expired = 0;
	alarm(2);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		error = errno == ENOENT || errno == ENOTDIR ? "missing" : "read_exit_1";
	while (fd >= 0 && len <= limit && !expired) {
		ssize_t n = read(fd, buf + len, limit + 1 - len);
		if (n == 0)
			break;
		if (n < 0) {
			if (errno == EINTR)
				continue;
			error = "read_exit_1";
			break;
		}
		len += (size_t)n;
	}
	if (fd >= 0)
		close(fd);
	alarm(0);
	if (expired)
		error = "read_exit_124";
	else if (len > limit)
		error = "truncated";
	else if (!device_tree && memchr(buf, 0, len))
		error = "invalid";
	if (error) {
		buf[0] = 0;
		return error;
	}
	while (len && (buf[len - 1] == '\n' || (device_tree && !buf[len - 1]))) {
		len--;
		trailing++;
	}
	buf[len] = 0;
	return NULL;
}

#ifndef MTK_USAGE_ONLY
/* Firmware properties and device-tree strings are not necessarily UTF-8.
 * Reject one malformed property before it can poison the whole snapshot. */
static const char *read_text(const char *path, size_t limit, bool device_tree)
{
	const char *error = read_node(path, limit, device_tree);
	if (error)
		return error;
	const unsigned char *p = (const unsigned char *)buf;
	while (*p) {
		unsigned int c = *p++;
		if (c < 0x80)
			continue;
		if (c < 0xc2 || c > 0xf4 || (c == 0xe0 && *p < 0xa0) ||
		    (c == 0xed && *p >= 0xa0) || (c == 0xf0 && *p < 0x90) ||
		    (c == 0xf4 && *p >= 0x90))
			goto invalid;
		for (int i = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3; i; i--)
			if ((*p++ & 0xc0) != 0x80)
				goto invalid;
	}
	return NULL;
invalid:
	buf[0] = 0;
	return "invalid";
}
#endif

static bool decimal(const char *s, uint64_t limit, uint64_t *out)
{
	uint64_t value = 0;
	if (!*s || (*s == '0' && s[1]))
		return false;
	for (; *s; s++) {
		unsigned int d = (unsigned char)*s - '0';
		if (d > 9 || d > limit || value > (limit - d) / 10)
			return false;
		value = value * 10 + d;
	}
	if (out)
		*out = value;
	return true;
}

#ifndef MTK_USAGE_ONLY
static bool field(Json *obj, const char *key, enum json_type kind, Json **result)
{
	Json *value;
	if (!json_object_object_get_ex(obj, key, &value) || !json_object_is_type(value, kind))
		return false;
	if (result)
		*result = value;
	return true;
}

static struct json_tokener *tok; /* Single-threaded, one status snapshot. */

static Json *parse_node(void)
{
	if (!tok)
		tok = json_tokener_new_ex(32);
	Json *value;
	if (!tok)
		return NULL;
	json_tokener_set_flags(tok, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
	value = json_tokener_parse_ex(tok, buf, (int)strlen(buf) + 1);
	if (json_tokener_get_error(tok) != json_tokener_success) {
		json_object_put(value);
		value = NULL;
	}
	json_tokener_reset(tok);
	return value;
}

static bool schema_one(Json *obj)
{
	Json *s;
	return json_object_is_type(obj, json_type_object) &&
	       field(obj, "schema", json_type_int, &s) && json_object_get_int64(s) == 1;
}

static bool finite_tree(Json *obj)
{
	if (json_object_is_type(obj, json_type_double))
		return isfinite(json_object_get_double(obj));
	if (json_object_is_type(obj, json_type_array)) {
		for (size_t i = 0; i < json_object_array_length(obj); i++)
			if (!finite_tree(json_object_array_get_idx(obj, i)))
				return false;
	} else if (json_object_is_type(obj, json_type_object)) {
		json_object_object_foreach(obj, key, value) {
			(void)key;
			if (!finite_tree(value))
				return false;
		}
	}
	return true;
}

static Json *optional(const char *path, size_t limit, const char *source)
{
	const char *error = read_node(path, limit, false);
	Json *obj, *s;
	if (!error) {
		obj = parse_node();
		if (schema_one(obj) && field(obj, "source", json_type_string, &s) &&
		    (size_t)json_object_get_string_len(s) == strlen(source) &&
		    !strcmp(json_object_get_string(s), source) && finite_tree(obj)) {
			flag(obj, "available", true);
			text(obj, "read_coverage", "complete");
			return obj;
		}
		json_object_put(obj);
		error = "invalid_schema";
	}
	obj = object();
	number(obj, "schema", 1);
	flag(obj, "available", false);
	text(obj, "read_coverage", error);
	return obj;
}
#endif

static size_t words(char *line, char **cols, size_t capacity)
{
	char *save = NULL;
	size_t n = 0;
	for (char *p = strtok_r(line, " \t", &save); p; p = strtok_r(NULL, " \t", &save)) {
		if (n == capacity)
			return capacity + 1;
		cols[n++] = p;
	}
	return n;
}

static const char *const names[] = { "Core0", "Core1", "Core2", "Core3", "CoreM" };

static bool percent(char *s, bool precise, unsigned int *value)
{
	uint64_t whole;
	size_t len = strlen(s);
	unsigned int frac = 0;
	if (len < 2 || s[len - 1] != '%')
		return false;
	s[--len] = 0;
	if (precise) {
		if (len < 5 || s[len - 4] != '.')
			return false;
		s[len - 4] = 0;
		for (size_t i = len - 3; i < len; i++) {
			if (s[i] < '0' || s[i] > '9')
				return false;
			frac = frac * 10 + (s[i] - '0');
		}
	}
	if (!decimal(s, 100, &whole) || (whole == 100 && frac))
		return false;
	*value = (unsigned int)whole * 1000 + frac;
	return true;
}

static const char *sample(unsigned int cores[5])
{
	if (read_node(NPU "telemetry-capabilities", 128, false) ||
	    strcmp(buf, "schema=1 mailbox_bounded=1 utilization_cores=5"))
		return "driver_unsupported";
	bool precise = true;
	const char *error = read_node(NPU "cpu-utilization-milli", 512, false);
	/* Only older drivers lack the precise endpoint. Never issue another
	 * firmware request after a timeout, malformed reply or I/O failure. */
	if (error && !strcmp(error, "missing")) {
		precise = false;
		error = read_node(NPU "cpu-utilization", 512, false);
	}
	if (error)
		return !strcmp(error, "truncated") ? "oversized" :
		       !strcmp(error, "missing") ? "missing" : "read_failed";
	char *next = strchr(buf, '\n');
	if (!next || trailing != 1)
		return "invalid";
	*next++ = 0;
	if (strcmp(buf, "CPU Utilization:"))
		return "invalid";
	unsigned int seen = 0;
	while (next) {
		char *line = next, *cols[2];
		next = strchr(line, '\n');
		if (next)
			*next++ = 0;
		if (words(line, cols, 2) != 2)
			return "invalid";
		size_t i = 0;
		while (i < LEN(names) && strcmp(cols[0], names[i]))
			i++;
		if (i == LEN(names) || (seen & (1u << i)) || !percent(cols[1], precise, &cores[i]))
			return "invalid";
		seen |= 1u << i;
	}
	return seen == 31 ? NULL : "invalid";
}

static unsigned int mean_milli(const unsigned int cores[5])
{
	unsigned int total = 0;
	for (size_t i = 0; i < LEN(names); i++)
		total += cores[i];
	return total && total < 5 ? 1 : total / 5;
}

/* Short-lived load probes do not need the full status JSON tree or libjson-c.
 * Only fixed keys, unsigned values and sample()'s literal errors reach stdout. */
static int print_usage(void)
{
	unsigned int cores[5] = {0};
	const char *error = sample(cores);
	if (error)
		return printf("{\"schema\":1,\"available\":false,\"unit\":\"mean_core_busy_percent\","
		              "\"coverage\":\"%s\"}\n", error) < 0;
	return printf("{\"schema\":1,\"available\":true,\"unit\":\"mean_core_busy_percent\","
	              "\"coverage\":\"complete\",\"percent_milli\":%u,\"core_count\":5,"
	              "\"cores\":{\"Core0\":%u,\"Core1\":%u,\"Core2\":%u,\"Core3\":%u,\"CoreM\":%u}}\n",
	              mean_milli(cores), cores[0], cores[1], cores[2], cores[3], cores[4]) < 0;
}

#ifndef MTK_USAGE_ONLY
static Json *utilization(bool ready)
{
	unsigned int cores[5] = {0};
	const char *error = ready ? sample(cores) : "driver_not_ready";
	Json *u = object();
	flag(u, "available", !error);
	text(u, "unit", "mean_core_busy_percent");
	text(u, "coverage", error ? error : "complete");
	if (!error) {
		Json *values = object();
		for (size_t i = 0; i < LEN(names); i++)
			number(values, names[i], cores[i]);
		number(u, "percent_milli", mean_milli(cores));
		number(u, "core_count", 5);
		put(u, "cores", values);
	}
	return u;
}

/* Join three snapshots using the full identity. Fail closed on churn, old
 * drivers, truncated input or setup-only evidence. No byte totals are added.
 */
static bool recent_return(Json *state, Json *tunnels, Json *dma, Json *out)
{
	Json *ok, *slot, *gen, *iface, *scope;
	uint64_t value;
	int i;

	if (!field(state, "packet_offload_verified", json_type_boolean, &ok) ||
	    !json_object_get_boolean(ok) ||
	    !field(state, "verification_scope", json_type_string, &scope) ||
	    strcmp(json_object_get_string(scope), "rx_dma_tunnel_reason_5s") ||
	    !field(state, "verified_tunnel", json_type_int, &slot) ||
	    !field(state, "verified_ifindex", json_type_int, &iface) ||
	    !field(state, "verified_generation", json_type_string, &gen) ||
	    !decimal(json_object_get_string(gen), UINT64_MAX, &value) || !value ||
	    json_object_get_int64(iface) <= 0)
		return false;

	for (i = 0; i < 2; i++) {
		Json *src = i ? dma : tunnels;
		Json *rows = json_object_object_get(src, "entries");
		Json *coverage = json_object_object_get(src, i ? "read_coverage" : "coverage");
		bool matched = false;

		if (strcmp(json_object_get_string(coverage), "complete"))
			return false;
		for (size_t j = 0; j < json_object_array_length(rows); j++) {
			Json *r = json_object_array_get_idx(rows, j);
			if (json_object_get_int64(json_object_object_get(r, "index")) != json_object_get_int64(slot) ||
			    json_object_get_int64(json_object_object_get(r, "ifindex")) != json_object_get_int64(iface) ||
			    strcmp(json_object_get_string(json_object_object_get(r, "generation")), json_object_get_string(gen)))
				continue;
			if (!i)
				matched = json_object_get_boolean(json_object_object_get(r, "synchronized")) &&
					  json_object_get_boolean(json_object_object_get(r, "decapsulation"));
			else
				matched = decimal(json_object_get_string(json_object_object_get(r, "rx_packets")), UINT64_MAX, &value) && value &&
					  decimal(json_object_get_string(json_object_object_get(r, "rx_bytes")), UINT64_MAX, &value) && value;
			break;
		}
		if (!matched)
			return false;
	}
	number(out, "verified_tunnel", json_object_get_int(slot));
	number(out, "verified_ifindex", json_object_get_int(iface));
	text(out, "verified_generation", json_object_get_string(gen));
	return true;
}

static Json *npu_state(Json *tunnels, Json *dma)
{
	glob_t paths = {0};
	bool present = false, ready = false, alive = false, verified = false;
	int types = 0;
	const char *error = "missing";
	Json *out = object();

	if (!glob(MCU "state", 0, NULL, &paths)) {
		for (size_t i = 0; i < paths.gl_pathc; i++) {
			const char *failure = read_node(paths.gl_pathv[i], 1024, false);
			if (failure && !strcmp(failure, "missing"))
				continue;
			present = true;
			error = failure;
			if (!error) {
				Json *state = parse_node(), *r, *a, *t;
				if (!state)
					error = "invalid_json";
				else if (!schema_one(state) ||
					 !field(state, "firmware_ready", json_type_boolean, &r) ||
					 !field(state, "mcu_alive", json_type_boolean, &a) ||
					 !field(state, "registered_tunnel_types", json_type_int, &t) ||
					 json_object_get_int64(t) < 0 || json_object_get_int64(t) > 32)
					error = "invalid_schema";
				else {
					ready = json_object_get_boolean(r);
					alive = json_object_get_boolean(a);
					types = json_object_get_int(t);
					verified = ready && alive && types && recent_return(state, tunnels, dma, out);
				}
				json_object_put(state);
			}
			if (ready && alive) {
				/* Bind firmware text to the same MCU as the state. */
				char *file = NULL;
				const char *path = paths.gl_pathv[i];
				size_t base = strlen(path) - strlen("state");
				file = malloc(base + sizeof("fw_info"));
				if (file) {
					memcpy(file, path, base);
					strcpy(file + base, "fw_info");
					if (!read_text(file, 4096, false))
						text(out, "firmware_info", buf);
					free(file);
				}
			}
			break;
		}
	}
	globfree(&paths);
	if (!json_object_object_get(out, "firmware_info"))
		text(out, "firmware_info", "");
	flag(out, "status_node_present", present);
	flag(out, "firmware_ready", ready);
	flag(out, "mcu_alive", alive);
	if (!error)
		number(out, "registered_tunnel_types", types);
	text(out, "coverage", error ? error : "complete");
	flag(out, "packet_offload_verified", verified);
	text(out, "verification_scope", "rx_dma_tunnel_reason_5s");
	put(out, "utilization", utilization(ready && alive));
	return out;
}

/* Keep decimal generations and packet counters as strings, including
 * UINT64_MAX. Metadata can refer only to the next matching tunnel row. */
enum meta_kind { CLASSIFIER, CRYPTO, SYNC, META_COUNT };
struct metadata {
	char *field[9];
};

static bool generation(const char *s)
{
	return decimal(s, UINT64_MAX, NULL);
}

static bool sync_error(const char *s)
{
	return strcmp(s, "-0") && decimal(s + (*s == '-'), 4095, NULL);
}

static int remember(struct metadata *m, enum meta_kind kind, char **f, size_t n)
{
	int invalid = !!m->field[0];
	m->field[0] = NULL;
	if (n != (kind == SYNC ? 9u : 5u) || !decimal(f[2], 31, NULL) || !generation(f[3]))
		return invalid + 1;
	if (kind == SYNC) {
		if (!generation(f[4]) || !generation(f[5]) || !decimal(f[6], 6, NULL) ||
		    !sync_error(f[7]) || !generation(f[8]))
			return invalid + 1;
	} else if (!decimal(f[4], kind == CRYPTO ? 255 : 65535, NULL)) {
		return invalid + 1;
	}
	memcpy(m->field, f, n * sizeof(*f));
	return invalid;
}

static int attach(Json *row, struct metadata *m, enum meta_kind kind, char **entry)
{
	char **f = m->field;
	if (!f[0])
		return 0;
	f[0] = NULL;
	if (strcmp(f[2], entry[0]) || strcmp(f[3], entry[1]))
		return 1;
	if (kind == SYNC) {
		Json *sync = object();
		text(sync, "unit", "parameter_sync_attempts");
		text(sync, "attempts", f[4]);
		text(sync, "failures", f[5]);
		number(sync, "stage", atoi(f[6]));
		number(sync, "last_error", atoi(f[7]));
		text(sync, "synced_generation", f[8]);
		put(row, "sync_health", sync);
	} else if (kind == CRYPTO) {
		number(row, "cdrt_index", atoi(f[4]));
	} else if (strcmp(f[4], "65535")) {
		number(row, "classifier_index", atoi(f[4]));
	}
	return 0;
}

static const char *protocol(char **f)
{
	struct in_addr addr;
	if (!decimal(f[6], 65535, NULL) || !decimal(f[8], 65535, NULL) ||
	    inet_pton(AF_INET, f[5], &addr) != 1 || inet_pton(AF_INET, f[7], &addr) != 1 ||
	    !decimal(f[9], 1, NULL) || !decimal(f[10], 1, NULL) || !decimal(f[11], 1, NULL))
		return NULL;
	if (!strcmp(f[4], "47") && !strcmp(f[6], "0") && !strcmp(f[8], "0")) {
		if (!strcmp(f[3], "1")) return "gretap";
		if (!strcmp(f[3], "2")) return "pptp";
	}
	if (!strcmp(f[4], "17")) {
		if (!strcmp(f[3], "3")) return "l2tpv2";
		if (!strcmp(f[3], "5")) return "vxlan";
	}
	return NULL;
}

static Json *entries(bool dma)
{
	static const char tunnels[] = "# schema=1 max_tunnels=32 snapshot=per_entry unit=metadata";
	static const char dataplane[] = "# schema=1 source=rx_dma_tunnel_reason coverage=cpu_returns unit=inner_frame_bytes";
	const char *columns = dma ? "# index generation ifindex rx_packets rx_bytes" :
		"# index generation ifindex type ipproto sip sport dip dport encap decap synchronized";
	bool heading = false;
	struct metadata pending[META_COUNT] = {0};
	const char *error = dma ? read_node(NPU "dataplane", 8192, false)
				: read_node(NPU "tunnels", 16384, false);
	char *next = strchr(buf, '\n');
	uint32_t seen = 0;
	int synced = 0, bad = 0;
	Json *out = object(), *rows = json_object_new_array_ext(4);
	if (next)
		*next++ = 0;
	if (!error && strcmp(buf, dma ? dataplane : tunnels))
		error = "unsupported_schema";
	if (!error && trailing != 1)
		error = trailing ? "invalid" : "truncated";
	/* A schema line alone cannot prove the table is empty. Legacy
	 * producers can omit column names when they supply actual rows. */
	if (!error && next && !strncmp(next, "# index", 7)) {
		size_t len = strcspn(next, "\n");
		if (len != strlen(columns) || memcmp(next, columns, len))
			error = "unsupported_schema";
		else {
			heading = true;
			next = next[len] ? next + len + 1 : NULL;
		}
	}
	while (!error && next) {
		char *line = next, *f[12];
		next = strchr(line, '\n');
		if (next)
			*next++ = 0;
		size_t n = words(line, f, LEN(f));
		if (!n)
			continue;
		if (f[0][0] == '#') {
			if (n > 1 && (!strcmp(f[1], "index") || !strncmp(f[1], "schema=", 7)))
				bad++;
			if (!dma && n > 1 && !strcmp(f[0], "#")) {
				int kind = !strcmp(f[1], "cls") ? CLASSIFIER :
					   !strcmp(f[1], "crypto") ? CRYPTO :
					   !strcmp(f[1], "sync") ? SYNC : -1;
				if (kind >= 0)
					bad += remember(&pending[kind], kind, f, n);
			}
			continue;
		}
		uint64_t index;
		const char *name = NULL;
		if (n != (dma ? 5u : 12u) || !decimal(f[0], 31, &index) ||
		    (seen & (UINT32_C(1) << index)) || !generation(f[1]) || !strcmp(f[1], "0") ||
		    !decimal(f[2], INT32_MAX, NULL) || (dma && !strcmp(f[2], "0")) ||
		    (dma ? !generation(f[3]) || !generation(f[4]) : !(name = protocol(f)))) {
			bad++;
			memset(pending, 0, sizeof(pending));
			continue;
		}
		seen |= UINT32_C(1) << index;
		Json *row = object();
		number(row, "index", index);
		text(row, "generation", f[1]);
		number(row, "ifindex", atoi(f[2]));
		if (dma) {
			text(row, "rx_packets", f[3]);
			text(row, "rx_bytes", f[4]);
		} else {
			text(row, "protocol", name);
			number(row, "ip_protocol", atoi(f[4]));
			text(row, "local_address", f[5]);
			number(row, "local_port", atoi(f[6]));
			text(row, "remote_address", f[7]);
			number(row, "remote_port", atoi(f[8]));
			flag(row, "encapsulation", atoi(f[9]));
			flag(row, "decapsulation", atoi(f[10]));
			flag(row, "synchronized", atoi(f[11]));
			synced += atoi(f[11]);
			for (int k = 0; k < META_COUNT; k++)
				bad += attach(row, &pending[k], k, f);
		}
		json_object_array_add(rows, row);
	}
	for (int k = 0; k < META_COUNT; k++)
		bad += !!pending[k].field[0];
	if (bad)
		error = "invalid_entries";
	else if (!error && !heading && !seen)
		error = "incomplete";
	if (dma) {
		number(out, "schema", 1);
		text(out, "source", "rx_dma_tunnel_reason");
		text(out, "coverage", "cpu_returns");
		text(out, "unit", "inner_frame_bytes");
		flag(out, "complete_hardware_totals", false);
	} else {
		text(out, "snapshot", "per_entry_software");
		text(out, "unit", "metadata");
		number(out, "capacity", 32);
		if (!error) {
			number(out, "count", json_object_array_length(rows));
			number(out, "synchronized_count", synced);
		}
	}
	put(out, "entries", rows);
	text(out, dma ? "read_coverage" : "coverage", error ? error : "complete");
	if (!error || bad)
		number(out, "invalid_entries", bad);
	return out;
}

/* Outstanding CT credits can make this a strict inequality. Check each
 * subtraction before computing it, even for full-width counter values.
 */
static bool ledger_fits(uint64_t mib, uint64_t ct, uint64_t bridge, uint64_t discarded,
			uint64_t unowned, uint64_t prefill, uint64_t no_ct)
{
	return unowned <= discarded && prefill <= discarded - unowned &&
	       no_ct == discarded - unowned - prefill &&
	       ct <= mib && bridge <= mib - ct && discarded <= mib - ct - bridge;
}

/* Validate only the shared accounting fields. Additional diagnostic lines
 * (including arb_ppe and IPv6 subsets) never contribute a second credit.
 * The caller has already copied the unmodified text into the JSON object.
 */
static const char *ledger_coverage(void)
{
	enum {
		MIB_BYTES, CT_BYTES, BRIDGE_BYTES, DISCARDED_BYTES,
		UNOWNED_BYTES, PREFILL_BYTES, NO_CT_BYTES,
		MIB_PACKETS, CT_PACKETS, BRIDGE_PACKETS, DISCARDED_PACKETS,
		UNOWNED_PACKETS, PREFILL_PACKETS, NO_CT_PACKETS,
		ACTIVE, PAUSED, QUARANTINE
	};
	static const char *const fields[] = {
		[MIB_BYTES] = "mib_read_bytes", [CT_BYTES] = "ct_written_bytes",
		[BRIDGE_BYTES] = "bridge_bytes", [DISCARDED_BYTES] = "discarded_bytes",
		[UNOWNED_BYTES] = "unowned_bytes", [PREFILL_BYTES] = "prefill_bytes",
		[NO_CT_BYTES] = "no_ct_bytes",
		[MIB_PACKETS] = "mib_read_packets", [CT_PACKETS] = "ct_written_packets",
		[BRIDGE_PACKETS] = "bridge_packets", [DISCARDED_PACKETS] = "discarded_packets",
		[UNOWNED_PACKETS] = "unowned_packets", [PREFILL_PACKETS] = "prefill_packets",
		[NO_CT_PACKETS] = "no_ct_packets",
		[ACTIVE] = "poll_active_owned_slots", [PAUSED] = "paused",
		[QUARANTINE] = "quarantine", "read_error",
		"unknown_loss_events", "stale_owner_events", "baseline_rejected",
		"bridge_active", "bridge_stale", "bridge_nomem"
	};
	static const char count[] = "ipv6_account_engines=";
	static const char total[] = "poll_active_owned_slots_total=";
	static const char period[] = "poll_nominal_round_ms=";
	static const char enabled[] = "poll_enabled=";
	static const char freshness[] = "poll_freshness=nominal_round_is_not_a_deadline; "
					"time_budget_contention_and_keepalive_change_sample_gaps";
	static const char epoch_key[] = "ipv6_account_epoch=";
	static const char polling_key[] = "ipv6_account_polling=";
	uint64_t polling = 0, initial_poll = UINT64_MAX, epoch = 0;
	uint64_t row[3][LEN(fields)] = {{0}}, engines = 0, slots = 0, sum = 0;
	unsigned int seen[3] = {0};
	bool footer = false, paused = false, quarantine = false;
	char *save = NULL, *line;

	if (!*buf || *buf == '\n' || trailing > 1)
		return "invalid";
	if (!trailing)
		return "truncated";
	if (!strcmp(buf, "experimental_enabled=0"))
		return "disabled";
	line = strtok_r(buf, "\n", &save);
	if (!line || strcmp(line, "experimental_enabled=1"))
		return "unsupported_schema";
	while ((line = strtok_r(NULL, "\n", &save))) {
		if (footer) {
			if (strcmp(line, freshness) || strtok_r(NULL, "\n", &save))
				return "invalid";
			break;
		}
		if (!strncmp(line, epoch_key, sizeof(epoch_key) - 1)) {
			if (epoch || !decimal(line + sizeof(epoch_key) - 1, UINT64_MAX, &epoch) || !epoch)
				return "invalid";
		} else if (!strncmp(line, polling_key, sizeof(polling_key) - 1)) {
			if (initial_poll != UINT64_MAX || !decimal(line + sizeof(polling_key) - 1, 1, &initial_poll))
				return "invalid";
		} else if (!strncmp(line, count, sizeof(count) - 1)) {
			if (engines || !decimal(line + sizeof(count) - 1, LEN(row), &engines) || !engines)
				return "invalid";
		} else if (!strncmp(line, total, sizeof(total) - 1)) {
			char *f[3];
			if (words(line, f, LEN(f)) != LEN(f) ||
			    !decimal(f[0] + sizeof(total) - 1, UINT32_MAX, &slots) ||
			    strncmp(f[1], period, sizeof(period) - 1) ||
			    !decimal(f[1] + sizeof(period) - 1, UINT64_MAX, NULL) ||
			    strncmp(f[2], enabled, sizeof(enabled) - 1) ||
			    !decimal(f[2] + sizeof(enabled) - 1, 1, &polling))
				return "invalid";
			footer = true;
		} else if (!strncmp(line, "ppe=", 4)) {
			char *rest = NULL, *p = strtok_r(line, " \t", &rest);
			uint64_t id;
			if (!engines)
				return "incomplete";
			if (!decimal(p + 4, engines - 1, &id))
				return "invalid";
			if (!rest || !rest[strspn(rest, " \t")])
				return "invalid";
			while ((p = strtok_r(NULL, " \t", &rest))) {
				char *v = strchr(p, '=');
				if (!v || v == p || !v[1] || !strncmp(p, "ppe=", 4))
					return "invalid";
				*v++ = 0;
				for (size_t i = 0; i < LEN(fields); i++) {
					if (*p != fields[i][0] || strcmp(p, fields[i]))
						continue;
					if ((seen[id] & (1u << i)) || !decimal(v, UINT64_MAX, &row[id][i]))
						return "invalid";
					seen[id] |= 1u << i;
					break;
				}
			}
		} else if (!strncmp(line, "experimental_enabled=", sizeof("experimental_enabled=") - 1)) {
			return "invalid";
		}
	}
	if (!engines || !epoch || initial_poll == UINT64_MAX || !footer || !line)
		return "incomplete";
	for (size_t i = 0; i < engines; i++) {
		const uint64_t *r = row[i];
		if (seen[i] != (1u << LEN(fields)) - 1)
			return "incomplete";
		if (!ledger_fits(r[MIB_BYTES], r[CT_BYTES], r[BRIDGE_BYTES], r[DISCARDED_BYTES],
				 r[UNOWNED_BYTES], r[PREFILL_BYTES], r[NO_CT_BYTES]) ||
		    !ledger_fits(r[MIB_PACKETS], r[CT_PACKETS], r[BRIDGE_PACKETS], r[DISCARDED_PACKETS],
				 r[UNOWNED_PACKETS], r[PREFILL_PACKETS], r[NO_CT_PACKETS]))
			return "inconsistent";
		if (r[ACTIVE] > UINT32_MAX || r[PAUSED] > 1 || r[QUARANTINE] > 1)
			return "invalid";
		sum += r[ACTIVE];
		paused |= r[PAUSED] != 0;
		quarantine |= r[QUARANTINE] != 0;
	}
	if (slots != sum || initial_poll != polling)
		return "inconsistent";
	if (quarantine || paused)
		return quarantine ? "quarantined" : "paused";
	return polling ? "complete" : "poll_disabled";
}

static Json *accounting(void)
{
	Json *out = object();
	const char *error = read_node(SYSROOT "/proc/sys/net/netfilter/nf_conntrack_acct", 32, false);
	if (!error && (trailing > 1 || (strcmp(buf, "0") && strcmp(buf, "1"))))
		error = "invalid";
	if (!error)
		flag(out, "conntrack_accounting_enabled", !strcmp(buf, "1"));
	text(out, "conntrack_setting_coverage", error ? error : "complete");
	/* Three PPE rows include the per-stage IPv6 and WHNAT counters. */
	error = read_text(HNAT "accounting", 32768, false);
	text(out, "hnat_ledger_snapshot", buf);
	text(out, "hnat_ledger_coverage", error ? error : ledger_coverage());
	text(out, "app_byte_source", "conntrack_delta");
	text(out, "wan_byte_source", "interface_counters");
	text(out, "tops_counter_unit", "setup_events");
	flag(out, "add_tops_events_to_byte_totals", false);
	flag(out, "lossless_hardware_tail_proven", false);
	return out;
}

/* Explicit local inspection only. Opening tops_snapshot renews a diagnostic
 * lease, so neither the normal status path nor a periodic cache opens it.
 * The five-line prefix contains no endpoint keys or subscriber addresses. */
static const char *snapshot_prefix(char **lines, size_t count)
{
	size_t start = 0, done = 0, len = 0;
	const char *error = NULL;

	expired = 0;
	alarm(2);
	int fd = open(HNAT "tops_snapshot", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		error = errno == ENOENT ? "missing" : "unavailable";
	while (fd >= 0 && done < count && len < 2048 && !expired && !error) {
		ssize_t n = read(fd, buf + len, 2048 - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			error = n ? "unavailable" : "truncated";
			break;
		}
		size_t end = len + (size_t)n;
		for (; len < end && done < count; len++) {
			if (buf[len] == '\n') {
				buf[len] = 0;
				lines[done++] = buf + start;
				start = len + 1;
				if (done == 2 && !strcmp(lines[1], "ready=0 seq=0 rates=unknown"))
					count = 2;
			} else if (buf[len] < ' ' || (unsigned char)buf[len] > 126) {
				error = "invalid";
				break;
			}
		}
	}
	if (fd >= 0)
		close(fd);
	alarm(0);
	if (expired)
		return "timeout";
	return error ? error : done == count ? NULL : "truncated";
}

static bool snapshot_fields(char *line, const char *const *names, char **v, size_t count)
{
	if (words(line, v, count) != count)
		return false;
	for (size_t i = 0; i < count; i++) {
		size_t n = strlen(names[i]);
		if (strncmp(v[i], names[i], n) || v[i][n] != '=' || !v[i][n + 1])
			return false;
		v[i] += n + 1;
	}
	return true;
}

/* Caller bounds ns to [1, 3e9]. Divide first to avoid u64 wrap. */
static bool snapshot_rate(uint64_t delta, uint64_t ns, const char *value)
{
	const uint64_t sec = 1000000000;
	uint64_t whole = delta / ns;
	uint64_t rem = (delta % ns) * sec / ns;
	uint64_t rate;

	if (whole > (UINT64_MAX - rem) / sec)
		return false;
	return !value || (decimal(value, UINT64_MAX, &rate) && rate == whole * sec + rem);
}

/* Explicit, local-only queries. Never add addresses or a table walk to status(). */
static char *next_line(char **cursor)
{
	char *line = *cursor, *end = strchr(line, '\n');
	if (!end || end == line || end - line > 512)
		return NULL;
	*end = 0;
	*cursor = end + 1;
	return line;
}

static bool stat_value(char **cursor, const char *name, int ppe, uint64_t *value)
{
	char key[40], *line = next_line(cursor);
	int n = snprintf(key, sizeof(key), "%s_PPE%d=", name, ppe);
	return line && n > 0 && (size_t)n < sizeof(key) && !strncmp(line, key, n) &&
	       decimal(line + n, UINT32_MAX, value);
}

static const char *buckets(Json *rows)
{
	const char *error = read_node(HNAT "hnat_stats", 4096, false);
	if (error)
		return error;
	if (trailing != 1)
		return "truncated";
	char *cursor = buf;
	buf[strlen(buf)] = '\n'; /* read_node retained the NUL after the newline */
	char *line = next_line(&cursor);
	if (!line || strcmp(line, "STATS_VERSION=2"))
		return "unsupported";
	line = next_line(&cursor);
	uint64_t count;
	if (!line || strncmp(line, "PPE_NUM=", 8) || !decimal(line + 8, 3, &count) || !count)
		return "invalid";
	bool partial = false;
	for (int i = 0; i < (int)count; i++) {
		uint64_t available, v[13];
		static const char *const keys[] = {
			"ALL", "BIND", "IPV4", "IPV6", "OTHER", "INVALID", "UNBOUND", "FIN",
			"BUCKET_B0", "BUCKET_B1", "BUCKET_B2", "BUCKET_B3", "BUCKET_B4"
		};
		if (!stat_value(&cursor, "AVAILABLE", i, &available) || available > 1)
			return "invalid";
		Json *row = object();
		json_object_array_add(rows, row);
		number(row, "ppe", i);
		flag(row, "available", available);
		if (!available) {
			partial = true;
			continue;
		}
		for (size_t j = 0; j < LEN(keys); j++)
			if (!stat_value(&cursor, keys[j], i, &v[j]))
				return "invalid";
		if (!v[0] || v[1] + v[5] + v[6] + v[7] != v[0] || v[2] + v[3] + v[4] != v[1] ||
		    4 * (v[8] + v[9] + v[10] + v[11] + v[12]) != v[0] ||
		    v[9] + 2*v[10] + 3*v[11] + 4*v[12] != v[1])
			return "inconsistent";
		for (size_t j = 0; j < LEN(keys); j++)
			number(row, keys[j], v[j]);
		number(row, "buckets", v[0] / 4);
		number(row, "full4", v[12]);
		number(row, "ge3", v[11] + v[12]);
	}
	return *cursor ? "invalid" : partial ? "partial" : "observed";
}

struct flow_row {
	char *key, *bps, *pps, *bytes, *packets;
	uint64_t delta;
};

static int compare_flow(const void *x, const void *y)
{
	const struct flow_row *a = x, *b = y;
	return a->delta != b->delta ? (a->delta < b->delta ? 1 : -1) : strcmp(a->key, b->key);
}

static bool flow_key(unsigned group, const char *key)
{
	unsigned char addr[16];
	if (group == 0)
		return !strcmp(key, "all");
	if (group == 1)
		return decimal(key, 2, NULL);
	if (!strcmp(key, "other"))
		return true;
	if (group == 4)
		return (!strncmp(key, "tcp/", 4) || !strncmp(key, "udp/", 4)) &&
		       decimal(key + 4, UINT16_MAX, NULL);
	return inet_pton(AF_INET, key, addr) == 1 || inet_pton(AF_INET6, key, addr) == 1;
}

/* Only export the documented numeric diagnostics. Never forward raw
 * debugfs text or per-source CPS records to the JSON consumer. */
static bool metrics(char *line, Json *out, const char *const *keys, size_t count,
		    int index, size_t nullable)
{
	char *values[9];
	if (!line || count > LEN(values) || !snapshot_fields(line, keys, values, count))
		return false;
	for (size_t j = 0; j < count; j++) {
		uint64_t n;
		if (j >= nullable && !strcmp(values[j], "unknown"))
			continue;
		if (!decimal(values[j], UINT64_MAX, &n))
			return false;
		if (!j && index >= 0) {
			if (n != (unsigned)index)
				return false;
		} else {
			text(out, keys[j], values[j]);
		}
	}
	return true;
}

static const char *const cps_keys[] = {
	"ip_cps_enabled", "ip_cps_limit", "ip_cps_policy_blocked", "ip_cps_candidates",
	"ip_cps_deferred", "ip_cps_collisions", "ip_cps_overflow"
};

static bool diagnostics(char *line, char *cursor, Json *out)
{
	static const char *const poll[] = {"poll_ppe", "poll_reads", "poll_coalesced", "coalesce_enabled"};
	static const char *const batch[] = {"batch_ppe", "reads", "carriers", "merged_carriers",
		"dirty", "lost", "idle", "marked", "revived"};
	static const char *const peak[] = {"peak_ppe", "slot", "generation", "bytes", "packets"};
	if (!line || strcmp(line, "backend=host lease_s=30 rows_per_ppe=1024 quiet_rounds=20 idle_policy=observe_only"))
		return false;
	Json *engines = json_object_new_array();
	put(out, "sampling", engines);
	text(out, "idle_policy", "observe_only");
	line = next_line(&cursor);
	for (int i = 0; i < 3; i++) {
		Json *row = object();
		json_object_array_add(engines, row);
		number(row, "ppe", i);
		if (!metrics(line, row, poll, LEN(poll), i, LEN(poll)) ||
		    !metrics(next_line(&cursor), row, batch, LEN(batch), i, 6))
			return false;
		line = next_line(&cursor);
		Json *hot = object();
		put(row, "peak", hot);
		if (!line || !metrics(line, hot, peak, strstr(line, " slot=unknown") ? 2 : LEN(peak), i, 1))
			return false;
		line = next_line(&cursor);
		if (!line || strncmp(line, "poll_ppe=", 9))
			break;
	}
	if (line) {
		Json *policy = object();
		put(out, "cps", policy);
		if (!metrics(line, policy, cps_keys, LEN(cps_keys), -1, LEN(cps_keys)))
			return false;
	}
	return true;
}

/* Subtract each independent projection from the same interval. */
static const char *rank_groups(char *cursor, Json *out, uint64_t ns,
			      uint64_t bytes, uint64_t packets, unsigned limit)
{
	static const char *const groups[] = { "total", "ppe", "src", "dst", "service" };
	static const char *const dirs[] = { "original", "reply" };
	static const char *const fields[] = { "group", "key", "dir", "bytes", "packets",
		"delta_bytes", "delta_packets", "Bps", "pps" };
	char *line = next_line(&cursor);
	for (unsigned dir = 0; dir < LEN(dirs); dir++) {
		uint64_t db = 0, dp = 0;
		Json *side = object();
		put(out, dirs[dir], side);
		for (unsigned g = 0; g < LEN(groups); g++) {
			struct flow_row rows[129];
			size_t n = 0;
			uint64_t left = db, remaining = dp;
			while (line && !strncmp(line, "group=", 6) &&
			       !strncmp(line + 6, groups[g], strlen(groups[g])) &&
			       line[6 + strlen(groups[g])] == ' ') {
				char *v[LEN(fields)];
				uint64_t b, p, total, pkts;
				if (n == LEN(rows) || !snapshot_fields(line, fields, v, LEN(v)) ||
				    strcmp(v[2], dirs[dir]) || !flow_key(g, v[1]) ||
				    !decimal(v[3], UINT64_MAX, &total) || !decimal(v[4], UINT64_MAX, &pkts) ||
				    !decimal(v[5], total, &b) || !decimal(v[6], pkts, &p))
					return "invalid";
				if (b || p) {
					if (!snapshot_rate(b, ns, v[7]) || !snapshot_rate(p, ns, v[8]))
						return "inconsistent";
				} else if (strcmp(v[7], "unknown") || strcmp(v[8], "unknown"))
					return "inconsistent";
				for (size_t j = 0; j < n; j++)
					if (!strcmp(rows[j].key, v[1]))
						return "invalid";
				rows[n++] = (struct flow_row){v[1], v[7], v[8], v[5], v[6], b};
				if (!g) {
					if (b > bytes || p > packets)
						return "inconsistent";
					db = b;
					bytes -= b;
					dp = p;
					packets -= p;
				} else {
					if (b > left || p > remaining)
						return "inconsistent";
					left -= b;
					remaining -= p;
				}
				line = next_line(&cursor);
			}
			if ((!g && n != 1) || (g == 1 && n != 3) || left || remaining)
				return "inconsistent";
			qsort(rows, n, sizeof(rows[0]), compare_flow);
			Json *list = json_object_new_array();
			put(side, groups[g], list);
			unsigned shown = 0;
			for (size_t j = 0; j < n; j++) {
				struct flow_row *r = &rows[j];
				bool other = !strcmp(r->key, "other");
				if (g >= 2 && (!strcmp(r->bps, "unknown") || (!other && shown >= limit)))
					continue;
				Json *entry = object();
				text(entry, "key", r->key);
				text(entry, "delta_bytes", r->bytes);
				text(entry, "delta_packets", r->packets);
				text(entry, "Bps", r->bps);
				text(entry, "pps", r->pps);
				json_object_array_add(list, entry);
				if (!other)
					shown++;
			}
		}
	}
	return !bytes && !packets && diagnostics(line, cursor, out) ?
	       "observed" : "inconsistent";
}

static const char *snapshot_total(Json *out, char *record, unsigned limit)
{
	const char *const meta[] = { "ready", "seq", "epoch_ns", "start_ns", "end_ns",
		"interval_ns", "age_ns", "max_age_ns", "rates", "reason" };
	const char *const quality[] = { "lost_events", "delta_lost_events", "overflow",
		"delta_overflow", "keys_per_group", "ways" };
	const char *const totals[] = { "group", "key", "dir", "bytes", "packets",
		"delta_bytes", "delta_packets", "Bps", "pps" };
	char *lines[5] = {0}, *m[LEN(meta)], *q[LEN(quality)], *t[LEN(totals)];
	uint64_t stamp[8], health[LEN(quality)], values[4];
	struct timespec ts;
	if (record) {
		for (size_t i = 0; i < LEN(lines); i++) {
			lines[i] = next_line(&record);
			if (!lines[i])
				return "truncated";
			if (i == 1 && !strcmp(lines[i], "ready=0 seq=0 rates=unknown"))
				break;
		}
	} else {
		const char *err = snapshot_prefix(lines, LEN(lines));
		if (err)
			return err;
	}
	if (strcmp(lines[0], "version=1 source=host_ppe_deltas scope=init_net_zone0_routed_tcp_udp "
	                    "key_tuple=original comparison_only=1 clock=boottime"))
		return "unsupported";
	if (!lines[2])
		return "warming";
	if (strcmp(lines[3], "totals=observed_since_epoch deltas=observed_since_previous_snapshot "
	                    "rate_units=bytes_packets_per_second rounding=floor "
	                    "no_sample=unknown groups=independent other=bucket_full rate_basis=read_clear_deltas") ||
	    !snapshot_fields(lines[1], meta, m, LEN(m)) || !snapshot_fields(lines[2], quality, q, LEN(q)) ||
	    !snapshot_fields(lines[4], totals, t, LEN(t)) ||
	    strcmp(t[0], "total") || strcmp(t[1], "all") || strcmp(t[2], "both"))
		return "invalid";
	for (size_t i = 0; i < LEN(stamp); i++)
		if (!decimal(m[i], UINT64_MAX, &stamp[i]))
			return "invalid";
	for (size_t i = 0; i < LEN(health); i++)
		if (!decimal(q[i], UINT64_MAX, &health[i]))
			return "invalid";
	for (size_t i = 0; i < LEN(values); i++)
		if (!decimal(t[i + 3], UINT64_MAX, &values[i]))
			return "invalid";
	if (stamp[0] != 1 || !stamp[1] || !stamp[2] || stamp[2] > stamp[3] ||
	    stamp[3] > stamp[4] || stamp[4] - stamp[3] != stamp[5] || stamp[7] != 3000000000ULL ||
	    health[0] < health[1] || health[2] > 1 || health[3] > health[2] ||
	    values[2] > values[0] || values[3] > values[1])
		return "invalid";
	if (clock_gettime(CLOCK_BOOTTIME, &ts))
		return "clock_error";
	uint64_t now = (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
	if (now < stamp[4] || now - stamp[4] > stamp[7] || stamp[6] > stamp[7])
		return "stale";

	const char *reason = stamp[1] == 1 ? "baseline" :
		!stamp[5] || stamp[5] > stamp[7] ? "gap" :
		health[1] ? "missing_input" :
		!values[2] && !values[3] ? "no_sample" :
		health[3] || !snapshot_rate(values[2], stamp[5], NULL) ||
		!snapshot_rate(values[3], stamp[5], NULL) ? "overflow" : NULL;

	bool measured = !reason;
	if (reason) {
		if (strcmp(m[8], "unknown") || strcmp(m[9], reason) ||
		    strcmp(t[7], "unknown") || strcmp(t[8], "unknown"))
			return "inconsistent";
	} else if (strcmp(m[8], "observed") || strcmp(m[9], "ok") ||
	           !snapshot_rate(values[2], stamp[5], t[7]) ||
	           !snapshot_rate(values[3], stamp[5], t[8])) {
		return "inconsistent";
	}
	/* Preserve full u64 precision. Snapshot time and epoch belong together. */
	for (size_t i = 1; i < LEN(meta); i++)
		text(out, meta[i], m[i]);
	for (size_t i = 0; i < 4; i++)
		text(out, quality[i], q[i]);
	for (size_t i = 3; i < (measured ? LEN(totals) : 7); i++)
		text(out, totals[i], t[i]);
	if (record && measured) {
		Json *groups = object();
		const char *result = rank_groups(record, groups, stamp[5], values[2], values[3], limit);
		if (!strcmp(result, "observed"))
			put(out, "groups", groups);
		else
			json_object_put(groups);
		return result;
	}
	return measured ? "observed" : "unknown";
}

/* Reference HNAT exports counters in debugfs. Never map shared memory or
 * consume a hardware counter here. A single sample cannot prove liveness. */
static bool hex32(const char *s, uint64_t *value)
{
	if (strncmp(s, "0x", 2) || !s[2] || strlen(s + 2) > 8 ||
	    strspn(s + 2, "0123456789abcdefABCDEF") != strlen(s + 2))
		return false;
	*value = strtoul(s + 2, NULL, 16);
	return true;
}

static const char *tops_fields(Json *data)
{
	static const char *const keys[] = {
		"enabled", "shm_pa", "mapped", "shm_hits", "hw_fallbacks", "shm_skips",
		"ct_sync_ms", "ct_sync_rounds", "dirty_drained", "ct_refreshed",
		"idle_reap_en", "idle_ct_sec", "idle_reaped", "idle_ct_shortened",
		"idle_skipped_active", "ct_acct_en", "ct_acct_updates",
		"magic", "version", "ppe_mask", "foe_cnt", "mode_flags", "acct_off",
		"evt_prod", "dirty_bm_off", "dirty_bm_words", "ka_coalesced", "v4_magic",
		"v4_idle_thresh", "v4_idle_marked", "v4_idle_revived", "v4_agg_updates",
		"v4_agg_overflow", "v4_cps_limit", "v4_cps_passed", "v4_cps_dropped"
	};
	static const char *const core[] = {
		"hb", "mib_ok", "mib_err", "ka_rx", "ka_hit", "other", "last_foe", "last_crsn"
	};
	const char *error = read_node(HNAT "tops_status", 8192, false);
	if (error)
		return error;
	if (trailing != 1)
		return "truncated";
	char *cursor = buf;
	strcat(buf, "\n");
	for (unsigned i = 0; i < LEN(keys); i++) {
		char *line = next_line(&cursor), *v;
		uint64_t n;
		if (!line || !snapshot_fields(line, keys + i, &v, 1))
			return "invalid";
		const char *key = keys[i];
		static const struct { const char *key; uint32_t expected; } layout[] = {
			{"magic", 0x544b414d}, {"version", 1}, {"ppe_mask", 7}, {"foe_cnt", 32768},
			{"acct_off", 4096}, {"dirty_bm_off", 0x185000}, {"dirty_bm_words", 1024},
			{"v4_magic", 0x54563430}
		};
		bool hex = !strcmp(key, "shm_pa") || !strcmp(key, "magic") ||
			!strcmp(key, "ppe_mask") || !strcmp(key, "mode_flags") ||
			!strcmp(key, "acct_off") || !strcmp(key, "dirty_bm_off") ||
			!strcmp(key, "v4_magic");
		bool wide = !strcmp(key, "shm_hits") || !strcmp(key, "hw_fallbacks") ||
			!strcmp(key, "shm_skips") || !strcmp(key, "ct_sync_rounds") ||
			!strcmp(key, "dirty_drained") || !strcmp(key, "ct_refreshed") ||
			!strcmp(key, "idle_reaped") || !strcmp(key, "idle_ct_shortened") ||
			!strcmp(key, "idle_skipped_active") || !strcmp(key, "ct_acct_updates");
		if (hex ? !hex32(v, &n) : !decimal(v, wide ? UINT64_MAX : UINT32_MAX, &n))
			return "invalid";
		if ((!strcmp(key, "enabled") || !strcmp(key, "mapped") ||
		     !strcmp(key, "idle_reap_en") || !strcmp(key, "ct_acct_en")) && n > 1)
			return "invalid";
		if (!strcmp(key, "enabled") && !n)
			return "disabled";
		if (!strcmp(key, "mapped") && !n)
			return "unmapped";
		for (unsigned j = 0; j < LEN(layout); j++)
			if (!strcmp(key, layout[j].key) && n != layout[j].expected)
				return "unsupported";
		if (strcmp(key, "shm_pa"))
			text(data, key, v);
	}
	Json *cores = json_object_new_array();
	put(data, "cores", cores);
	for (int i = 0; i < 5; i++) {
		char *line = next_line(&cursor), *v[LEN(core)];
		char prefix[] = "core0: ";
		prefix[4] += i;
		if (!line || strncmp(line, prefix, 7) ||
		    !snapshot_fields(line + 7, core, v, LEN(core)))
			return "invalid";
		Json *row = object();
		json_object_array_add(cores, row);
		number(row, "core", i);
		for (unsigned j = 0; j < LEN(core); j++) {
			uint64_t n;
			if (j == 7 ? !hex32(v[j], &n) : !decimal(v[j], UINT32_MAX, &n))
				return "invalid";
			text(row, core[j], v[j]);
		}
	}
	return *cursor ? "unsupported" : "observed";
}

/* Privileged, explicit query only. The kernel reports learning candidates
 * in the current and preceding windows, not packets or exact CT creations. */
static const char *cps_fields(Json *data, char *record)
{
	static const char *const fields[] = {"family", "source", "window_s", "candidates", "deferred"};
	static const char *const footer[] = {"ip_cps_rows", "ip_cps_truncated", "ip_cps_omitted"};
	char *v[LEN(cps_keys)], *line = next_line(&record);
	uint64_t s[LEN(cps_keys)], n, truncated, omitted;
	if (!line || strcmp(line, "version=1 source=host_ppe_deltas scope=init_net_zone0_routed_tcp_udp "
	                    "key_tuple=original comparison_only=1 clock=boottime"))
		return "unsupported";
	while ((line = next_line(&record)) && strncmp(line, "ip_cps_", 7))
		;
	if (!line)
		return "unavailable";
	if (!snapshot_fields(line, cps_keys, v, LEN(cps_keys)))
		return "invalid";
	for (unsigned i = 0; i < LEN(cps_keys); i++) {
		if (!decimal(v[i], UINT64_MAX, &s[i]))
			return "invalid";
		text(data, cps_keys[i], v[i]);
	}
	if (s[0] > 1 || s[1] > UINT32_MAX || s[2] > 1 || s[4] > s[3])
		return "invalid";
	if (!s[0])
		return *record ? "invalid" : "disabled";
	Json *rows = json_object_new_array();
	put(data, "sources", rows);
	unsigned count = 0;
	struct { unsigned char addr[16]; uint64_t window; int af; } seen[64];
	while ((line = next_line(&record)) && !strncmp(line, "ip_cps_source ", 14)) {
		uint64_t candidates, deferred;
		if (count >= LEN(seen) || !snapshot_fields(line + 14, fields, v, LEN(fields)))
			return "invalid";
		int af = !strcmp(v[0], "4") ? AF_INET : !strcmp(v[0], "6") ? AF_INET6 : 0;
		if (!af || inet_pton(af, v[1], seen[count].addr) != 1 ||
		    !decimal(v[2], UINT64_MAX, &seen[count].window) ||
		    !decimal(v[3], UINT64_MAX, &candidates) || !candidates ||
		    !decimal(v[4], UINT64_MAX, &deferred) ||
		    deferred != (s[1] && candidates > s[1] ? candidates - s[1] : 0))
			return "invalid";
		seen[count].af = af;
		for (unsigned j = 0; j < count; j++)
			if (af == seen[j].af && seen[j].window == seen[count].window &&
			    !memcmp(seen[count].addr, seen[j].addr, af == AF_INET ? 4 : 16))
				return "invalid";
		Json *row = object();
		json_object_array_add(rows, row);
		for (unsigned j = 0; j < LEN(fields); j++)
			text(row, fields[j], v[j]);
		count++;
	}
	if (!line || *record || !snapshot_fields(line, footer, v, LEN(footer)) ||
	    !decimal(v[0], 64, &n) || n != count ||
	    !decimal(v[1], 1, &truncated) || !decimal(v[2], 1024 - n, &omitted) ||
	    truncated != !!omitted || (omitted && n != 64))
		return "invalid";
	number(data, "omitted", omitted);
	return omitted || s[5] || s[6] ? "partial" : "observed";
}

/* One open per query so header, directions and keys share a generation. */
static const char *read_snapshot(Json *out, unsigned limit, bool cps)
{
	const size_t cap = 256 * 1024;
	char *record = malloc(cap + 1);
	if (!record)
		return "unavailable";
	size_t used = 0;
	const char *error = NULL;
	expired = 0;
	alarm(2);
	int fd = open(HNAT "tops_snapshot", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		error = errno == ENOENT ? "missing" : "unavailable";
	while (!error && !expired && used <= cap) {
		ssize_t n = read(fd, record + used, cap + 1 - used);
		if (!n)
			break;
		if (n < 0) {
			if (errno != EINTR)
				error = "unavailable";
			continue;
		}
		used += (size_t)n;
	}
	if (fd >= 0)
		close(fd);
	alarm(0);
	if (expired)
		error = "timeout";
	else if (!error && (used > cap || !used || record[used - 1] != '\n'))
		error = "truncated";
	if (!error) {
		for (size_t i = 0; i < used; i++)
			if (record[i] != '\n' && (record[i] < ' ' || record[i] > 126)) {
				error = "invalid";
				break;
			}
	}
	if (!error) {
		record[used] = 0;
		error = cps ? cps_fields(out, record) : snapshot_total(out, record, limit);
	}
	free(record);
	return error;
}

static Json *probe_status(bool cps)
{
	Json *out = object(), *data = object();
	const char *coverage = cps ? read_snapshot(data, 0, true) : tops_fields(data);
	number(out, "schema", 1);
	text(out, "source", cps ? "host_learning_candidates" : "hnat_tops_status");
	text(out, "coverage", coverage);
	text(out, "freshness", "unknown");
	flag(out, "comparison_only", true);
	if (!strcmp(coverage, "observed") || !strcmp(coverage, "partial"))
		put(out, "data", data);
	else
		json_object_put(data);
	return out;
}

static Json *bucket_status(void)
{
	Json *out = object(), *rows = json_object_new_array();
	const char *coverage = buckets(rows);
	number(out, "schema", 1);
	text(out, "source", "hnat_stats");
	text(out, "coverage", coverage);
	if (!strcmp(coverage, "observed") || !strcmp(coverage, "partial"))
		put(out, "ppe", rows);
	else
		json_object_put(rows);
	return out;
}

static Json *snapshot_status(unsigned limit)
{
	Json *out = object();
	number(out, "schema", 1);
	text(out, "source", "host_ppe_deltas");
	text(out, "scope", "init_net_zone0_routed_tcp_udp");
	text(out, "clock", "boottime");
	text(out, "rate_basis", "read_clear_deltas");
	flag(out, "comparison_only", true);
	const char *coverage = limit ? read_snapshot(out, limit, false) : snapshot_total(out, NULL, 0);
	text(out, "coverage", coverage);
	return out;
}

static Json *status(void)
{
	Json *out = object(), *tunnels = entries(false), *dma = entries(true);
	number(out, "schema", 4);
	read_text(SYSROOT "/proc/device-tree/model", 257, true);
	text(out, "platform", strlen(buf) > 256 ? "" : buf);
	put(out, "npu", npu_state(tunnels, dma));
	put(out, "tunnels", tunnels);
	put(out, "dataplane", dma);
	put(out, "accounting", accounting());
	put(out, "flow_diagnostics", optional(HNAT "flow_diagnostics", 65536, "hnat_owner_ledger"));
	put(out, "firmware_communication", optional(NPU "communication", 4096, "host_mailbox_transport"));
	return out;
}

#endif

int main(int argc, char **argv)
{
	struct sigaction sa = { .sa_handler = expire };
	if (!argc || !argv[0])
		return 1;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGALRM, &sa, NULL))
		return 1;
#ifdef MTK_USAGE_ONLY
	return print_usage();
#else
	const char *base = strrchr(argv[0], '/');
	base = base ? base + 1 : argv[0];
	if (!strcmp(base, "mtk-npu-usage"))
		return print_usage();
	Json *out;
	if (argc >= 2 && (!strcmp(argv[1], "--tops") || !strcmp(argv[1], "--cps"))) {
		if (argc != 2)
			return 2;
		out = probe_status(!strcmp(argv[1], "--cps"));
	} else if (argc == 2 && !strcmp(argv[1], "--buckets"))
		out = bucket_status();
	else if (argc >= 2 && !strcmp(argv[1], "--traffic")) {
		uint64_t limit = 10;
		if (argc > 3 || (argc == 3 && (!decimal(argv[2], 50, &limit) || !limit)))
			return 2;
		out = snapshot_status((unsigned)limit);
	} else
		out = argc == 2 && !strcmp(argv[1], "--snapshot") ? snapshot_status(0) : status();
	const char *data = json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN);
	int rc = !data || puts(data) == EOF;
	json_object_put(out);
	if (tok) json_tokener_free(tok);
	return rc;
#endif
}
