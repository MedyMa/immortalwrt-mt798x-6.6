// SPDX-License-Identifier: GPL-2.0-only
// Receive link-local LLDP on the R4 uplink without advertising or forwarding.
// Only aggregate counters leave this process. No neighbor strings are retained.
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int valid_lldp(const uint8_t *p, size_t n)
{
    unsigned next = 1;
    while (n >= 2) {
        unsigned type = p[0] >> 1;
        size_t len = ((p[0] & 1u) << 8) | p[1];
        p += 2;
        n -= 2;
        if (len > n)
            return 0;
        if (!type)
            return next == 4 && !len;
        if (type <= 3 || next <= 3) {
            if (type != next || (type == 3 ? len != 2 :
                (len < 2 || len > 256 || !p[0] || p[0] > 7)))
                return 0;
            next++;
        }
        p += len;
        n -= len;
    }
    return 0;
}

#ifndef UNIT_TEST
static time_t seconds(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        exit(1);
    return ts.tv_sec;
}

int main(void)
{
    unsigned idx = if_nametoindex("eth2");
    struct sockaddr_ll addr = {
        .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_LLDP),
        .sll_ifindex = (int)idx,
    };
    unsigned long long valid = 0, invalid = 0;
    uint8_t buf[ETH_DATA_LEN];
    time_t updated = -1;
    int dirty = 1;
    if (!idx)
        return 1;
    // Protocol zero prevents a transient subscription to every interface.
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)))
        return 1;
    const char *path = "/var/run/eth2-lldp.stats";
    if (unlink(path) && errno != ENOENT)
        return 1;
    int out = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (out < 0 || setgroups(0, NULL) || setgid(65534) || setuid(65534) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        return 1;
    for (;;) {
        time_t now = seconds();
        if (dirty && now != updated) {
            if (if_nametoindex("eth2") != idx)
                return 1;
            char line[128];
            int len = snprintf(line, sizeof(line), "valid=%llu invalid=%llu\n", valid, invalid);
            if (pwrite(out, line, len, 0) != len)
                return 1;
            updated = now;
            dirty = 0;
        }
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int rc = poll(&p, 1, dirty ? 1000 : 30000);
        if (!rc && if_nametoindex("eth2") != idx)
            return 1;
        if (!rc || (rc < 0 && errno == EINTR))
            continue;
        if (rc < 0 || (p.revents & (POLLHUP | POLLNVAL)))
            return 1;
        socklen_t alen = sizeof(addr);
        ssize_t len = recvfrom(fd, buf, sizeof(buf), MSG_TRUNC | MSG_DONTWAIT,
                               (struct sockaddr *)&addr, &alen);
        if (len < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == ENETDOWN)
                continue;
            return 1;
        }
        if (addr.sll_pkttype == PACKET_OUTGOING)
            continue;
        dirty = 1;
        if ((size_t)len <= sizeof(buf) && valid_lldp(buf, len))
            valid++;
        else
            invalid++;
    }
}
#endif
