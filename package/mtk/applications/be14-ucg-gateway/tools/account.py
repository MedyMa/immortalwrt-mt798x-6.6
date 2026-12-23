#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Read ONE UniFi Flows snapshot. Do not add upstream relay traffic to end users."""

import argparse
import csv
import datetime as dt
import hashlib
import io
import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

COLS = {
    "UTC Date / Time",
    "Action",
    "Direction",
    "Src. Ip",
    "Src. MAC",
    "Src. Zone",
    "Dst. Zone",
    "Out",
    "In",
    "Application",
    "Bytes Rec.",
    "Bytes Sent",
    "Bytes",
    "Flow Count",
}


def timestamp(s):
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo is None:
        raise ValueError("time zone required")
    return t.astimezone(dt.UTC)


def valid_mac(mac):
    return bool(
        re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
        and mac != "00:00:00:00:00:00"
        and not int(mac[:2], 16) & 1
    )


def count(s):
    if not s.isascii() or not s.isdecimal():
        raise ValueError("invalid counter")
    return int(s)


def read_snapshot(path, *, network, ingress, vpn, wan, relay, start=None, end=None, mac=None):
    if not ingress or not vpn or not wan or vpn == wan or (mac and not valid_mac(mac)):
        raise ValueError("check interfaces and MAC")
    net = ipaddress.IPv4Network(network)
    relays = {str(ipaddress.ip_address(a)) for a in relay}
    if start and end and end <= start:
        raise ValueError("empty time interval")
    ignored = Counter()
    totals = defaultdict(Counter)
    source = path.read_bytes()

    rows = csv.DictReader(
        io.StringIO(source.decode("utf-8-sig"), newline=""), delimiter=";", strict=True
    )
    header = rows.fieldnames or []
    if not COLS.issubset(header) or len(set(header)) != len(header):
        raise ValueError("expected UniFi English ; delimited Flows CSV")
    first = last = None
    for row in rows:
        if None in row or None in row.values():
            raise ValueError(f"invalid CSV row {rows.line_num}")
        t = timestamp(row["UTC Date / Time"])
        first = min(first, t) if first else t
        last = max(last, t) if last else t
        if start and t < start or end and t >= end:
            ignored["outside_interval"] += 1
            continue
        if (row["Action"], row["Direction"], row["Src. Zone"], row["Dst. Zone"]) != (
            "allowed",
            "outgoing",
            "Internal",
            "External",
        ):
            ignored["not_internal_internet"] += 1
            continue
        out = row["Out"]
        if out not in (vpn, wan):
            ignored["other_egress"] += 1
            continue
        src = row["Src. Ip"]
        identity = row["Src. MAC"].lower()
        if src in relays:
            role = "infrastructure"
            identity = ""
        elif row["In"] == ingress and ipaddress.ip_address(src) in net:
            if not valid_mac(identity):
                role = "unknown_mac"
                identity = ""
            elif mac and identity != mac:
                ignored["other_client"] += 1
                continue
            else:
                role = "client"
        else:
            ignored["other_network"] += 1
            continue
        app = row["Application"] or "(unclassified)"
        group = totals[role, src, identity, out, app]
        group["rows"] += 1
        total = count(row["Bytes"])
        rx, tx = row["Bytes Rec."], row["Bytes Sent"]
        if rx in ("", "null") or tx in ("", "null"):
            group["incomplete_rows"] += 1
            group["incomplete_reported_bytes"] += total
            continue
        rx, tx = count(rx), count(tx)
        if rx + tx != total:
            raise ValueError(f"byte total inconsistent on row {rows.line_num}")
        group["rx"] += rx
        group["tx"] += tx
        group["bytes"] += total
    groups = [
        dict(role=k[0], ip=k[1], mac=k[2], out=k[3], app=k[4], **v) for k, v in sorted(totals.items())
    ]
    return {
        "sha256": hashlib.sha256(source).hexdigest(),
        "first": str(first),
        "last": str(last),
        "client_bytes": sum(v["bytes"] for k, v in totals.items() if k[0] == "client"),
        "incomplete_rows": sum(v["incomplete_rows"] for v in totals.values()),
        "excluded": dict(ignored),
        "groups": groups,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("csv", type=Path)
    for k, v in [
        ("network", "192.168.222.0/24"),
        ("ingress", "R4-Test"),
        ("vpn", "R4-Pilot"),
        ("wan", "Internet 1"),
    ]:
        p.add_argument("--" + k, default=v)
    p.add_argument("--mac", type=str.lower)
    p.add_argument("--relay", action="append", default=["192.168.1.6"])
    p.add_argument("--start", type=timestamp)
    p.add_argument("--end", type=timestamp)
    args = vars(p.parse_args())
    print(json.dumps(read_snapshot(args.pop("csv"), **args), indent=2, ensure_ascii=False))
