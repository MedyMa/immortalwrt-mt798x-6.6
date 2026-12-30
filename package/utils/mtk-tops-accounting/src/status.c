// SPDX-License-Identifier: GPL-2.0-only
// Read-only MT7988 status. No MIB drain, FOE walk, counter reset or mount.
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <json-c/json.h>
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef SYSROOT
#define SYSROOT ""
#endif
#define MCU SYSROOT "/sys/bus/platform/drivers/mediatek,npu/*/npu/mcu/"
#define NPU SYSROOT "/proc/npu/"
#define HNAT SYSROOT "/sys/kernel/debug/hnat/"
#define LEN(a) (sizeof(a) / sizeof((a)[0]))

typedef struct json_object Json;
#define put json_object_object_add
#define number(j,k,n) put((j), (k), json_object_new_int64(n))
#define flag(j,k,b) put((j), (k), json_object_new_boolean(b))
#define text(j,k,s) put((j), (k), json_object_new_string(s))
#define object json_object_new_object

/* One process, one output. All strings are copied before reusing the buffer. */
static char buf[65536 + 1];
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
	if (!next || trailing > 1)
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

static Json *utilization(bool ready, bool standalone)
{
	unsigned int cores[5] = {0}, total = 0;
	const char *error = ready ? sample(cores) : "driver_not_ready";
	Json *u = object();
	if (standalone)
		number(u, "schema", 1);
	flag(u, "available", !error);
	text(u, "unit", "mean_core_busy_percent");
	text(u, "coverage", error ? error : "complete");
	if (!error) {
		Json *values = object();
		for (size_t i = 0; i < LEN(names); i++) {
			number(values, names[i], cores[i]);
			total += cores[i];
		}
		number(u, "percent_milli", total && total < 5 ? 1 : total / 5);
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
	number(out, "registered_tunnel_types", types);
	text(out, "coverage", error ? error : "complete");
	flag(out, "packet_offload_verified", verified);
	text(out, "verification_scope", "rx_dma_tunnel_reason_5s");
	put(out, "utilization", utilization(ready && alive, false));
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
	while (!error && next) {
		char *line = next, *f[12];
		next = strchr(line, '\n');
		if (next)
			*next++ = 0;
		size_t n = words(line, f, LEN(f));
		if (!n)
			continue;
		if (f[0][0] == '#') {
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
		    (seen & (UINT32_C(1) << index)) || !generation(f[1]) ||
		    !decimal(f[2], INT32_MAX, NULL) ||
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
		number(out, "count", json_object_array_length(rows));
		number(out, "synchronized_count", synced);
	}
	put(out, "entries", rows);
	text(out, dma ? "read_coverage" : "coverage", error ? error : "complete");
	number(out, "invalid_entries", bad);
	return out;
}

static Json *accounting(void)
{
	Json *out = object();
	const char *error = read_node(SYSROOT "/proc/sys/net/netfilter/nf_conntrack_acct", 32, false);
	flag(out, "conntrack_accounting_enabled", !error && !strcmp(buf, "1"));
	text(out, "conntrack_setting_coverage", error ? error : "complete");
	/* Three PPE rows include the per-stage IPv6 and WHNAT counters. */
	error = read_text(HNAT "accounting", 32768, false);
	text(out, "hnat_ledger_coverage", error ? error : "complete");
	text(out, "hnat_ledger_snapshot", buf);
	text(out, "app_byte_source", "conntrack_delta");
	text(out, "wan_byte_source", "interface_counters");
	text(out, "tops_counter_unit", "setup_events");
	flag(out, "add_tops_events_to_byte_totals", false);
	flag(out, "lossless_hardware_tail_proven", false);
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

int main(int argc, char **argv)
{
	struct sigaction sa = { .sa_handler = expire };
	if (!argc || !argv[0])
		return 1;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGALRM, &sa, NULL))
		return 1;
	const char *base = strrchr(argv[0], '/');
	base = base ? base + 1 : argv[0];
	Json *out = !strcmp(base, "mtk-npu-usage") ? utilization(true, true) : status();
	const char *data = json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN);
	int rc = !data || puts(data) == EOF;
	json_object_put(out);
	if (tok) json_tokener_free(tok);
	return rc;
}
