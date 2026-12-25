# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only Linux probes for the recurring gateway guard.

Only handle the supported topology. Unfamiliar replies and incomplete
dumps always go back to the normal ip-full or nft checks.
"""
import socket
import struct
import time

V4, V6 = socket.AF_INET, socket.AF_INET6
NETLINK_ROUTE, NETLINK_SOCK_DIAG, NETLINK_NETFILTER = 0, 4, 12
NFPROTO_INET = 1
NFT_GETTABLE, NFT_GETGEN = (10 << 8) | 1, (10 << 8) | 16
NFTA_GEN_ID = 1
NFTA_TABLE_NAME, NFTA_TABLE_FLAGS, NFTA_TABLE_HANDLE, NFTA_TABLE_OWNER = 1, 2, 4, 7
SOL_NETLINK, NETLINK_GET_STRICT_CHK = 270, 12
NLM_F_REQUEST, NLM_F_MULTI, NLM_F_DUMP, NLM_F_DUMP_INTR = 1, 2, 0x300, 0x10
NLMSG_DONE = 3
RTM_GETADDR, RTM_GETROUTE, RTM_GETRULE = 22, 26, 34
RTM_F_LOOKUP_TABLE = 0x1000
SOCK_DIAG_BY_FAMILY = 20
RTA_DST, RTA_OIF, RTA_GATEWAY, RTA_PREFSRC, RTA_TABLE = 1, 4, 5, 7, 15
RTA_SRC, RTA_IIF, RTA_MARK = 2, 3, 16
# RTA_MULTIPATH, VIA, NEWDST, ENCAP_TYPE, ENCAP and NH_ID require ip-full.
COMPLEX_PATH = {9, 18, 19, 21, 22, 30}
FRA_FWMARK, FRA_TABLE, FRA_FWMASK = 10, 15, 16
FRA_PRIORITY, FRA_SUPPRESS_PREFIXLEN, FRA_PROTOCOL = 6, 14, 21
RT_TABLE_MAIN, RTN_UNICAST, RTN_LOCAL = 254, 1, 2
POLICY_TABLE = 999
HEADER = struct.Struct("=IHHII")
U32 = struct.Struct("=I")


class Channels:
    """One synchronous, unicast socket per protocol within a guard round."""

    def __init__(self):
        self.sockets = {}
        self.queries = 0
        self.opened = 0

    def get(self, protocol):
        if protocol not in self.sockets:
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, protocol)
            self.sockets[protocol] = sock
            self.opened += 1
            if protocol == NETLINK_ROUTE:
                sock.setsockopt(SOL_NETLINK, NETLINK_GET_STRICT_CHK, 1)
        return self.sockets[protocol]

    def discard(self, protocol):
        sock = self.sockets.pop(protocol, None)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                # The descriptor has been detached. Do not retry close or
                # let a probe cleanup error stop the live forwarding path.
                pass

    def close(self):
        for protocol in tuple(self.sockets):
            self.discard(protocol)


def _query(channels, kind, payload, dump=True):
    if kind in (NFT_GETTABLE, NFT_GETGEN):
        protocol, expected = NETLINK_NETFILTER, kind - 1  # NFT_MSG_NEW*
    elif kind == SOCK_DIAG_BY_FAMILY:
        protocol, expected = NETLINK_SOCK_DIAG, kind
    else:
        protocol, expected = NETLINK_ROUTE, kind - 2  # RTM_NEW*
    flags = NLM_F_REQUEST | (NLM_F_DUMP if dump else 0)
    channels.queries += 1
    sequence = channels.queries
    request = HEADER.pack(HEADER.size + len(payload), kind, flags, sequence, 0) + payload
    deadline = time.monotonic() + 0.25
    # Bound both memory and elapsed time, including multipart responses.
    remaining = 256 * 1024
    rows = []
    try:
        sock = channels.get(protocol)
        sock.settimeout(0.25)
        sock.sendto(request, (0, 0))
        while remaining > 0:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise TimeoutError("netlink query timed out")
            sock.settimeout(timeout)
            data, sender = sock.recvfrom(65536)
            if sender != (0, 0) or not data or len(data) >= 65536 or len(data) > remaining:
                raise ValueError("invalid netlink datagram")
            remaining -= len(data)
            pos = 0
            while pos < len(data):
                size, msg, flags, seq, _ = HEADER.unpack_from(data, pos)
                end = pos + size
                if (size < HEADER.size or end > len(data) or seq != sequence
                        or flags & NLM_F_DUMP_INTR):
                    raise ValueError("incomplete netlink message")
                body = data[pos + HEADER.size:end]
                pos += (size + 3) & ~3
                if msg == NLMSG_DONE and dump and pos == len(data) and body == bytes(4):
                    return rows
                if msg != expected:
                    raise ValueError("unexpected netlink reply")
                if not dump:
                    if pos != len(data) or flags & NLM_F_MULTI:
                        raise ValueError("ambiguous route lookup")
                    return body
                rows.append(body)
        raise ValueError("oversized netlink dump")
    except BaseException:
        # A timeout or interrupted multipart dump may leave unread data.
        # Never let it satisfy or interfere with the next live check.
        channels.discard(protocol)
        raise


def _attrs(row, offset):
    if len(row) < offset:
        raise ValueError("short netlink header")
    result = {}
    while offset < len(row):
        size, key = struct.unpack_from("=HH", row, offset)
        if size < 4 or offset + size > len(row) or key in result:
            raise ValueError("invalid netlink attribute")
        result[key] = row[offset + 4:offset + size]
        offset += (size + 3) & ~3
    return result


def _nft_generation(channels):
    row = _query(channels, NFT_GETGEN, bytes(4), dump=False)
    # nfgenmsg.res_id contains only the low 16 bits. Use the full big-endian
    # generation attribute, including across a wrap of the short header.
    generation = _attrs(row, 4)[NFTA_GEN_ID]
    if (len(generation) != 4 or generation == bytes(4)
            or row[:4] != b"\0\0" + generation[2:]):
        raise ValueError("invalid nft generation")
    return generation


def firewall(channels, tables):
    """Read the committed generation and live identities, never set elements."""
    generation = _nft_generation(channels)
    family = bytes([NFPROTO_INET, 0])
    handles = {}
    for row in _query(channels, NFT_GETTABLE, family + bytes(2)):
        if row[:4] != family + generation[2:]:
            return None  # A concurrent commit is not a probe failure.
        attrs = _attrs(row, 4)
        name = attrs[NFTA_TABLE_NAME]
        if name not in tables:
            continue
        # An owner-bound table can disappear when its socket closes. Do not
        # reuse listings of owned, dormant or otherwise flagged tables.
        handle = attrs[NFTA_TABLE_HANDLE]
        if (name in handles or len(handle) != 8 or handle == bytes(8)
                or attrs[NFTA_TABLE_FLAGS] != bytes(4) or NFTA_TABLE_OWNER in attrs):
            raise ValueError("unsupported nft table")
        handles[name] = handle
    if len(handles) != len(tables) or _nft_generation(channels) != generation:
        return None
    return generation, tuple(handles[name] for name in tables)


def _table(channels, family, number):
    header = bytes([family]) + bytes(11)
    table = struct.pack("=HHI", 8, RTA_TABLE, number)
    for row in _query(channels, RTM_GETROUTE, header + table):
        attrs = _attrs(row, 12)
        if row[0] != family or attrs.get(RTA_TABLE, U32.pack(row[4])) != U32.pack(number):
            raise ValueError("route table filter not applied")
        if row[1] == 0:
            yield row, attrs


def _lookup(channels, family, address, index):
    dst = socket.inet_pton(family, address)
    header = bytes([family, len(dst) * 8]) + bytes(10)
    attr = struct.pack("=HH", 4 + len(dst), RTA_DST) + dst
    row = _query(channels, RTM_GETROUTE, header + attr, dump=False)
    attrs = _attrs(row, 12)
    if (row[0] != family or row[7] != RTN_UNICAST or attrs.get(RTA_DST) != dst
            or attrs.get(RTA_OIF) != U32.pack(index) or attrs.keys() & COMPLEX_PATH):
        raise ValueError("unexpected uplink")
    return attrs


def _policy(channels, family, mark, direct, dev, peer, destination):
    found = False
    for row in _query(channels, RTM_GETRULE, bytes([family]) + bytes(11)):
        attrs = _attrs(row, 12)
        if row[0] != family:
            raise ValueError("unexpected policy family")
        rule_mark = attrs.get(FRA_FWMARK)
        if rule_mark == U32.pack(direct):
            raise ValueError("direct mark conflict")
        if (rule_mark == U32.pack(mark) and attrs.get(FRA_TABLE) == U32.pack(POLICY_TABLE)
                and attrs.get(FRA_FWMASK, b"\xff" * 4) == b"\xff" * 4
                and attrs.get(FRA_SUPPRESS_PREFIXLEN, b"\xff" * 4) == b"\xff" * 4
                and row[1:4] == bytes(3) and row[7] == 1 and row[8:12] == bytes(4)
                and attrs.keys() <= {FRA_PRIORITY, FRA_FWMARK, FRA_SUPPRESS_PREFIXLEN,
                                     FRA_TABLE, FRA_FWMASK, FRA_PROTOCOL}):
            found = True
    lo = U32.pack(socket.if_nametoindex("lo"))
    if not found or not any(
        row[7] == RTN_LOCAL and row[2:4] == bytes(2) and attrs.get(RTA_OIF) == lo
        and RTA_GATEWAY not in attrs and not attrs.keys() & COMPLEX_PATH
        for row, attrs in _table(channels, family, POLICY_TABLE)
    ):
        raise ValueError("missing local policy")
    dst = socket.inet_pton(family, destination)
    src = socket.inet_pton(family, peer)
    # IPv4 GETROUTE otherwise reports RT_TABLE_MAIN even when a policy
    # rule selected table 999. Like iproute2, set this rtmsg flag only
    # for IPv4. Keep checking the actual table and loopback route below.
    flags = RTM_F_LOOKUP_TABLE if family == V4 else 0
    header = struct.pack("=BBB5xI", family, len(dst) * 8, len(src) * 8, flags)
    payload = (header + struct.pack("=HH", 4 + len(dst), RTA_DST) + dst
               + struct.pack("=HH", 4 + len(src), RTA_SRC) + src
               + struct.pack("=HHI", 8, RTA_IIF, socket.if_nametoindex(dev))
               + struct.pack("=HHI", 8, RTA_MARK, mark))
    row = _query(channels, RTM_GETROUTE, payload, dump=False)
    attrs = _attrs(row, 12)
    if (row[0] != family or row[7] != RTN_LOCAL or attrs.get(RTA_DST) != dst
            or attrs.get(RTA_TABLE, U32.pack(row[4])) != U32.pack(POLICY_TABLE)
            or attrs.get(RTA_OIF) != lo or attrs.keys() & COMPLEX_PATH):
        raise ValueError("marked packet not routed locally")


def ipv4(channels, uplink, router, local, dns, mark, direct, dev, peer):
    wan = socket.if_nametoindex(uplink)
    lan = socket.if_nametoindex("br-lan")
    route, attrs = next(_table(channels, V4, RT_TABLE_MAIN), (None, {}))
    if (not route or route[7] != RTN_UNICAST or route[2:4] != bytes(2)
            or attrs.get(RTA_GATEWAY) != socket.inet_aton(router)
            or attrs.get(RTA_OIF) != U32.pack(wan)
            or attrs.keys() & COMPLEX_PATH):
        raise ValueError("unexpected IPv4 default")
    required = {(wan, socket.inet_aton(local)), (lan, socket.inet_aton(dns))}
    for row in _query(channels, RTM_GETADDR, bytes([V4]) + bytes(7)):
        if row[:2] == bytes([V4, 24]):
            required.discard((U32.unpack_from(row, 4)[0], _attrs(row, 8).get(2)))  # IFA_LOCAL
    path = _lookup(channels, V4, router, wan)
    if required or RTA_GATEWAY in path:
        raise ValueError("unexpected IPv4 interface or gateway path")
    _policy(channels, V4, mark, direct, dev, peer, "1.1.1.1")
    return True


def ipv6(channels, uplink, dns, mark, direct, installed_source, dev, peer):
    _policy(channels, V6, mark, direct, dev, peer, dns)
    path = _lookup(channels, V6, dns, socket.if_nametoindex(uplink))
    # Only confirm the installed SNAT address. Let the full ip checks decide
    # whether a changed address requires suspending IPv6 or rebuilding rules.
    if path.get(RTA_PREFSRC) != socket.inet_pton(V6, installed_source):
        raise ValueError("IPv6 source needs confirmation")
    return installed_source


def listening(channels, name, port):
    # inet_diag_req_v2, limited at the kernel to this port and socket state.
    family = V6 if name.endswith("6") else V4
    tcp = name.startswith("tcp")
    proto = socket.IPPROTO_TCP if tcp else socket.IPPROTO_UDP
    state = 10 if tcp else 7  # TCP_LISTEN, unconnected UDP
    if not 0 < port <= 65535:
        raise ValueError("invalid listener port")
    sport = struct.pack("!H", port)
    request = struct.pack("=BBxxI", family, proto, 1 << state) + sport + bytes(46)
    rows = _query(channels, SOCK_DIAG_BY_FAMILY, request)
    for row in rows:
        if len(row) < 72 or row[:2] != bytes([family, state]) or row[4:6] != sport:
            raise ValueError("unexpected socket response")
    return bool(rows)
