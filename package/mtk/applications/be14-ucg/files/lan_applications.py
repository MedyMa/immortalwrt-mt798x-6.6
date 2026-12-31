"""Read-only join of Traffic's routed window and current R4 LAN associations.

Shared by local status and the paired Inform agent. This module never
queues or transmits a report and does not read dataplane counters.
"""
import json
import re
import subprocess
import time

from lan_catalogue import catalogue as read_catalogue


SOURCES = ("software", "ppe_written", "unknown")
DIRECTIONS = ("up", "down")

# Dedicated service namespaces only. Never infer the originating app from
# a shared CDN, port, device model or another client's DNS answers.
SERVICES = {
    "chatgpt.com": "ChatGPT", "chat.openai.com": "ChatGPT",
    "api.openai.com": "OpenAI API", "claude.ai": "Claude",
    "deepseek.com": "DeepSeek", "kimi.com": "Kimi", "kimi.moonshot.cn": "Kimi",
    "doubao.com": "Doubao", "grok.com": "Grok", "gemini.google.com": "Gemini",
    "youtube.com": "YouTube", "youtu.be": "YouTube", "netflix.com": "Netflix",
    "music.apple.com": "Apple Music", "tv.apple.com": "Apple TV",
    "apps.apple.com": "App Store", "maps.apple.com": "Apple Maps",
    "icloud.com": "iCloud", "icloud.com.cn": "iCloud",
    "mask.icloud.com": "iCloud Private Relay", "mask-h2.icloud.com": "iCloud Private Relay",
    "mask.apple-dns.net": "iCloud Private Relay", "push.apple.com": "Apple Push",
    "mail.google.com": "Gmail", "drive.google.com": "Google Drive",
    "photos.google.com": "Google Photos", "play.google.com": "Google Play",
    "teams.microsoft.com": "Microsoft Teams", "onedrive.live.com": "OneDrive",
    "outlook.live.com": "Outlook", "outlook.office.com": "Outlook",
    "weixin.qq.com": "WeChat", "wechat.com": "WeChat", "v.qq.com": "Tencent Video",
    "music.163.com": "NetEase Cloud Music", "y.qq.com": "QQ Music",
    "bilibili.com": "Bilibili", "bilivideo.com": "Bilibili", "douyin.com": "Douyin",
    "douyinvod.com": "Douyin", "xiaohongshu.com": "Xiaohongshu", "feishu.cn": "Feishu",
    "mitvos.com": "Mi TV", "ptmi.gitv.tv": "Mi TV", "unifi.ui.com": "UniFi",
    "steamcommunity.com": "Steam", "steampowered.com": "Steam",
    "speedtest.net": "Ookla Speedtest", "whatsapp.com": "WhatsApp", "telegram.org": "Telegram",
    "speedtest.cn": "SpeedTest.cn", "speed.cloudflare.com": "Cloudflare Speed Test",
    "fast.com": "FAST.com", "wx.qq.com": "WeChat", "mail.qq.com": "QQ Mail",
    "qzone.qq.com": "Qzone", "meeting.tencent.com": "Tencent Meeting",
    "lol.qq.com": "League of Legends", "dnf.qq.com": "DNF", "game.qq.com": "Tencent Games",
    "iqiyi.com": "iQIYI", "qiyi.com": "iQIYI", "youku.com": "Youku",
    "mgtv.com": "Mango TV", "kuaishou.com": "Kuaishou", "douyu.com": "Douyu",
    "huya.com": "Huya", "zhihu.com": "Zhihu", "weibo.com": "Weibo",
    "xhslink.com": "Xiaohongshu", "alipay.com": "Alipay", "taobao.com": "Taobao",
    "tmall.com": "Tmall", "jd.com": "JD.com", "ctrip.com": "Ctrip",
    "pan.baidu.com": "Baidu Netdisk", "map.baidu.com": "Baidu Maps",
    "github.com": "GitHub", "gitlab.com": "GitLab", "discord.com": "Discord",
    "icloud-content.com": "iCloud",
    "mask-h2.apple-dns.net": "iCloud Private Relay", "windowsupdate.com": "Windows Update",
    "windowsupdate.microsoft.com": "Windows Update", "update.microsoft.com": "Microsoft Update",
    "music.youtube.com": "YouTube Music", "youtube-nocookie.com": "YouTube",
    "itunes.apple.com": "iTunes/App Store", "appsto.re": "App Store",
    "wechatpay.com": "WeChat Pay",
    "weixin.com": "WeChat", "weixinbridge.com": "WeChat",
    "qqmusic.qq.com": "QQ Music", "b23.tv": "Bilibili",
    "bilibili.tv": "Bilibili",
    "xiaohongshu.net": "Xiaohongshu", "rednote.com": "Xiaohongshu",
    "weibo.cn": "Weibo", "dingtalk.com": "DingTalk", "1688.com": "1688",
    "wikipedia.org": "Wikipedia", "wikimedia.org": "Wikimedia",
    "web.telegram.org": "Telegram Web", "zoom.us": "Zoom",
    "dropbox.com": "Dropbox", "officecdn.microsoft.com": "Microsoft 365",
    "steamgames.com": "Steam", "douban.com": "Douban", "kugou.com": "Kugou",
    "playstation.com": "PlayStation", "xbox.com": "Xbox",
    "instagram.com": "Instagram", "tiktok.com": "TikTok", "spotify.com": "Spotify",
}
SERVICE_DEPTH = max(name.count(".") + 1 for name in SERVICES)

# These labels alone are insufficient. Only refine an unmapped Traffic
# row with the matching service from that same row's validated site.
SERVICE_REFINEMENTS = {
    "openai": "ChatGPT",
    "itunes store": "iTunes/App Store",
}

# Equivalent labels only. Do not turn generic Apple, Tencent, CDN or
# transport traffic into use of a specific application.
SERVICE_ALIASES = {
    "ookla speedtest": "speedtest.net", "xiaohongshu": "rednote",
    "app store": "itunes/app store", "steam": "valve steam",
    "league of legends": "lol", "alipay": "alipay.com", "youku": "youku.com",
    "douyu": "douyutv", "dnf": "dnf game", "microsoft 365": "microsoft office 365",
    "outlook": "outlook.com", "apple tvplus": "apple tv+", "playstation": "sony playstation",
}


def service_id(names, label):
    key = " ".join(label.split()).casefold()
    if key in names:
        return names[key]
    alias = getattr(names, "aliases", {}).get(key, SERVICE_ALIASES.get(key))
    return names.get(alias) if alias else None


def service_name(row):
    host = row.get("site")
    if (row.get("evidence") not in ("flow_hint", "client_dns") or not isinstance(host, str)
            or not 1 <= len(host) <= 253 or not host.isascii()):
        return None
    parts = host.lower().removesuffix(".").split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in parts):
        return None
    for size in range(min(len(parts), SERVICE_DEPTH), 1, -1):
        service = SERVICES.get(".".join(parts[-size:]))
        if service:
            return service


def rates(values, duration):
    return dict(up_bytes_per_second=values["up"] * 1000 // duration,
                down_bytes_per_second=values["down"] * 1000 // duration,
                up_bps=values["up"] * 8000 // duration, down_bps=values["down"] * 8000 // duration)


def breakdown(groups, key, row):
    part = groups.setdefault(key, dict(up=0, down=0))
    for d in DIRECTIONS:
        part[d] += row[d]


def count(value):
    return type(value) is int and 0 <= value < 2**53


def checked_window(window):
    # Recheck freshness after station collection. Never carry a window across
    # a clock jump, collector restart with a missing baseline or stale RPC.
    fields = ("start", "end", "expires", "interval_ms", "sample_mono_ms", "up", "down")
    if (type(window.get("schema")) is not int or window["schema"] != 1
            or window.get("source") != "conntrack" or window.get("coverage") not in ("observed", "limited")
            or not re.fullmatch("[0-9a-f]{24}", window["id"])
            or not all(count(window.get(k)) for k in fields)):
        raise ValueError("missing window")
    start, end, expires, duration, tick, up, down = (window[k] for k in fields)
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000
    wall = int(time.time())
    if (not 0 < start < end <= wall < expires or not 0 < duration <= tick <= now
            or duration > 300000 or now - tick >= min(90000, (expires - end) * 1000)
            or abs((wall - end) * 1000 - (now - tick)) > 3000
            or abs((end - start) * 1000 - duration) > 2000
            or not count(up + down)):
        raise ValueError("stale window")
    rows = window["rows"]
    if not isinstance(rows, list) or len(rows) > 49 or any(not isinstance(r, dict) for r in rows):
        raise ValueError("invalid groups")
    for direction in DIRECTIONS:
        if (not all(count(r.get(direction)) for r in rows)
                or sum(r[direction] for r in rows) != window[direction]):
            raise ValueError("unbalanced counters")
    # Older Traffic windows omit this ledger. When present the gateway
    # rows must fit inside client traffic alone, even if every row adds up.
    if "attribution" in window:
        ledger = window["attribution"]
        keys = ("observed_bytes", "client_bytes", "router_bytes", "unknown_bytes",
                "unknown_orig", "unknown_reply")
        if (not isinstance(ledger, dict) or not all(count(ledger.get(k)) for k in keys)
                or ledger["observed_bytes"] != sum(ledger[k] for k in keys[1:4])
                or ledger["unknown_bytes"] != ledger["unknown_orig"] + ledger["unknown_reply"]
                or ledger.get("coverage") != ("partial" if ledger["unknown_bytes"] else "classified")
                or (ledger["unknown_bytes"] and window["coverage"] != "limited")
                or up + down > ledger["client_bytes"]):
            raise ValueError("inconsistent CT attribution")
    return now - tick + duration


def source_coverage(window):
    # Hardware byte credits already live inside the connection totals. Only
    # display their breakdown when both rows and window reconcile exactly.
    try:
        proof = window["ct_sources"]
        if (type(proof["schema"]) is not int or proof["schema"] != 1
                or proof["coverage"] not in ("observed", "partial")):
            return "unavailable"
        for direction in DIRECTIONS:
            sums = dict.fromkeys(SOURCES, 0)
            for row in window["rows"]:
                values = row["ct_sources"][direction]
                if (not all(count(values[k]) for k in SOURCES)
                        or sum(values[k] for k in SOURCES) != row[direction]):
                    return "unavailable"
                for k in SOURCES:
                    sums[k] += values[k]
            if (any(not count(proof[direction][k]) or proof[direction][k] != sums[k] for k in SOURCES)
                    or (proof["coverage"] == "observed" and sums["unknown"])):
                return "unavailable"
        return "partial" if window["coverage"] == "limited" else proof["coverage"]
    except (TypeError, KeyError):
        return "unavailable"


def application_key(row, catalogue):
    label = row.get("application")
    if (row.get("evidence") not in ("flow_hint", "client_dns", "label_only")
            or not isinstance(label, str) or not label.strip() or len(label) >= 96
            or not label.isprintable() or label.strip().casefold() == "unknown"):
        return None
    # A name match in the optional local catalogue is not a DPI verdict.
    ident, method = row.get("dpi_id"), row.get("dpi_match")
    if (catalogue != "ready" or method not in ("alias", "name")
            or type(ident) is not int or not 0 < ident <= 0x7fffffff):
        ident = method = None
    return label, ident, method


def join(window, clients, names=None):
    age = checked_window(window)
    duration = window["interval_ms"]
    sources = source_coverage(window)
    catalogue = window.get("dpi_catalogue")
    if catalogue not in ("ready", "invalid", "missing"):
        catalogue = "unavailable"
    if catalogue != "ready":
        names = {}
    else:
        if names is None:
            names, _ = read_catalogue()
        if not names:
            catalogue = "unavailable"
    eligible = {mac for mac, links in clients.items() if links and all(
        count(s.get("uptime")) and s["uptime"] * 1000 > age + 1000 for s in links)}
    grouped = {}
    remainder = {"up": 0, "down": 0}
    excluded = {}
    attribution = {}
    for row in window["rows"]:
        mac = row.get("mac")
        # Traffic has already normalized MLD owners. Do not retroactively
        # join affiliate addresses or infer a path from a hostname or IP.
        reason = None
        if row.get("evidence") in ("overflow", "unconfirmed"):
            reason = row["evidence"]
        elif row.get("wifi") is not True:
            reason = "not_verified_wifi"
        elif mac not in clients:
            reason = "not_current_lan_owner"
        elif mac not in eligible:
            reason = "association_not_proven_for_window"
        if reason:
            breakdown(excluded, reason, row)
            for d in remainder:
                remainder[d] += row[d]
            continue
        apps = grouped.setdefault(mac, {})
        key = application_key(row, catalogue)
        service = service_name(row)
        if key:
            origin = "traffic"
            # Check the original group before folding sites together. A
            # conflicting ID must neither earn bytes nor veto valid siblings.
            ident = service_id(names, key[0])
            hint = service_id(names, service) if service else None
            # An invalid supplied match is not a missing match. A known
            # service with no unique ID cannot corroborate a different label.
            if row.get("dpi_id") is not None or row.get("dpi_match") is not None:
                if key[1] != ident or (service and hint != ident):
                    key = key[0], None, None
            elif (ident and row["evidence"] in ("flow_hint", "client_dns")
                  and (not service or hint == ident)):
                key = key[0], ident, "service"
            elif hint and ident is None:
                label = " ".join(key[0].split()).casefold()
                # Ambiguous literals are indexed as None. Never override
                # those, a configured alias, or an absent literal target.
                if (SERVICE_REFINEMENTS.get(label) == service and label not in names
                        and label not in getattr(names, "aliases", {})
                        and names.get(service.casefold()) == hint):
                    key = service, hint, "service"
                    origin = "service_domain"
        elif (service and row.get("dpi_id") is None and row.get("dpi_match") is None
              and (row.get("application") is None or str(row["application"]).strip().casefold() in ("", "unknown"))):
            origin = "service_domain"
            ident = service_id(names, service)
            key = service, ident, "service" if ident else None
        else:
            origin = "unclassified"
        breakdown(attribution, origin, row)
        # Resolve conflicts per row first. Match method is provenance,
        # not a second application for the same label and verified ID.
        item = apps.setdefault(key[:2] if key else None, dict(up=0, down=0, evidence={}))
        item["up"] += row["up"]
        item["down"] += row["down"]
        if not key:
            # Keep unclassified volumes visible even without any app labels.
            protocol = row.get("protocol")
            kind = (protocol if row.get("evidence") == "transport" and protocol in
                    ("QUIC", "SSL/TLS", "DNS", "HTTP", "STUN", "ICMP") else
                    "unmapped_site" if row.get("site") else "other")
            breakdown(item["evidence"], kind, row)
            continue
        if item.setdefault("dpi_match", key[2]) != key[2]:
            item["dpi_match"] = "mixed"
        breakdown(item["evidence"], row["evidence"], row)
        breakdown(item.setdefault("attribution", {}), origin, row)
        if service:
            # A drill-down of this app's own bytes, never a second app row.
            breakdown(item.setdefault("services", {}), service, row)
        if sources != "unavailable":
            split = item.setdefault("ct_sources", {})
            for d in DIRECTIONS:
                values = split.setdefault(d, dict.fromkeys(SOURCES, 0))
                for source in SOURCES:
                    values[source] += row["ct_sources"][d][source]

    output = []
    for owner, apps in sorted(grouped.items()):
        entries = []
        for key, item in apps.items():
            if key is None:
                continue
            name, ident = key
            entries.append(dict(item, application=name, dpi_id=ident, **rates(item, duration)))
        entries.sort(key=lambda item: -(item["up"] + item["down"]))
        unknown = apps.get(None, {})
        totals = {d: sum(item[d] for item in apps.values()) for d in DIRECTIONS}
        classified = {d: sum(item[d] for item in entries) for d in DIRECTIONS}
        volume = sum(totals.values())
        output.append(dict(mac=owner, links=len(clients[owner]), applications=entries,
                           totals=totals, classified=classified, **rates(totals, duration),
                           classified_pct=round(100 * sum(classified.values()) / volume, 2) if volume else None,
                           unclassified={d: unknown.get(d, 0) for d in DIRECTIONS},
                           unclassified_breakdown=unknown.get("evidence", {})))

    for d in DIRECTIONS:
        selected = window[d] - remainder[d]
        if (sum(part[d] for part in excluded.values()) != remainder[d] or
                sum(part[d] for part in attribution.values()) != selected or
                sum(c["classified"][d] + c["unclassified"][d] for c in output) != selected):
            raise ValueError("unbalanced application attribution")

    return dict(scope="lan_wifi_conntrack", coverage=window["coverage"],
                id=window["id"], start=window["start"], end=window["end"], interval_ms=duration, unit="bytes",
                dpi_catalogue=catalogue, ct_source_coverage=sources, clients=output,
                attribution=attribution, window_totals={d: window[d] for d in DIRECTIONS},
                outside_selection=remainder, excluded=excluded,
                association_coverage={m: ("observed" if m in grouped else
                                          "no_matched_rows" if m in eligible else "unproven_interval")
                                      for m in clients})


def acknowledged_rates(payload, snapshot, state, info):
    """Read only this association's last authenticated WLAN rate. Never add it to CT."""
    from agent import LocalActivity, session_tag
    recent = info.get("lan_sessions")
    if not isinstance(recent, dict) or not isinstance(recent.get("rates"), dict):
        return {}
    sampled = recent.get("sampled")
    now = time.monotonic()
    if type(sampled) not in (int, float) or not 0 <= now - sampled <= 75:
        return {}
    age = round((now - sampled) * 1000)
    boot_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    # A short live-view counter interval may be followed by an idle
    # heartbeat. Keep the labelled ACK visible until the next poll is due.
    lan = info.get("lan")
    target = lan.get("target_seconds") if isinstance(lan, dict) else None
    next_poll = target * 1000 + 1500 if type(target) is int and 1 <= target <= 14 else 0
    result = {}
    for key, links, on_lan in LocalActivity.sessions(payload, snapshot, state):
        if not on_lan:
            continue
        item = recent["rates"].get(session_tag(key))
        if (not isinstance(item, dict) or not all(count(item.get(k)) for k in ("up", "down", "interval_ms"))
                or not 250 <= item["interval_ms"] <= 75000):
            continue
        period = item.get("counter_ms", item["interval_ms"])
        if not count(period) or not 250 <= period <= item["interval_ms"] or age > max(5000, 2 * period, next_poll):
            continue
        ip = snapshot.get("_be14_lease_ips", {}).get(key[1])
        confirmed = bool(ip and len(links) == 1 and links[0].sta.get("ip") == ip
                         and item.get("binding_confirmed") is True)
        observed = dict(at=info["at"], sample_age_ms=age, interval_ms=item["interval_ms"],
                        binding_confirmed=confirmed,
                        fingerprint_ipv4=confirmed and item.get("fingerprint_ipv4") is True,
                        up_bps=item["up"] * 8, down_bps=item["down"] * 8)
        # A different client's successful delivery must not appear here.
        # The last app window may be older than this WLAN rate sample.
        sent = item.get("application_window")
        fields = ("inform_at", "start", "end", "applications", "up", "down")
        if (confirmed and snapshot.get("dpi_reporting") is True and isinstance(sent, dict)
                and count(sent.get("observed_ms")) and 0 <= boot_ms - sent["observed_ms"] < 120000
                and isinstance(sent.get("id"), str) and re.fullmatch("[0-9a-f]{24}", sent["id"])
                and all(count(sent.get(k)) for k in fields) and sent["start"] < sent["end"]
                and sent["applications"] and sent["up"] + sent["down"]):
            observed["last_application_inform"] = dict(
                {k: sent[k] for k in fields}, id=sent["id"], unit="bytes", ucg_accounting="unverified")
        if all(count(item.get(k)) for k in ("counter_ms", "raw_up", "raw_down")):
            observed.update(counter_interval_ms=item["counter_ms"],
                            counter_up_bps=item["raw_up"] * 8, counter_down_bps=item["raw_down"] * 8)
        if count(recent.get("inform_at")) and all(
                count(item.get(k)) for k in ("up_bytes", "down_bytes", "delta_up", "delta_down")):
            observed.update(inform_at=recent["inform_at"],
                            wlan_bytes=dict(up=item["up_bytes"], down=item["down_bytes"]),
                            delta_bytes=dict(up=item["delta_up"], down=item["delta_down"]))
        scores = item.get("scores")
        if (isinstance(scores, list) and len(scores) == len(links)
                and all(s is None or type(s) is int and 60 <= s <= 100 for s in scores)):
            observed["experience"] = [dict(radio=link.vap["radio"], satisfaction=score)
                                      for link, score in zip(links, scores) if score is not None]
            ages = item.get("score_age_ms")
            if (isinstance(ages, list) and len(ages) == len(scores)
                    and all(n is None or count(n) and n <= 5000 for n in ages)):
                for entry, ms in zip(observed["experience"], (n for n, s in zip(ages, scores) if s is not None)):
                    if ms is not None:
                        entry["measurement_age_ms"] = age + ms
        result[key[1]] = observed
    return result


def traffic_window():
    try:
        raw = subprocess.check_output(["ubus", "-t", "3", "call", "luci.traffic", "getWindow", "{}"],
                                      timeout=4, stderr=subprocess.DEVNULL)
        if len(raw) <= 131072:
            window = json.loads(raw)
            if isinstance(window, dict) and window.get("coverage") != "unavailable":
                return window, None
    except (OSError, subprocess.SubprocessError):
        return None, "traffic_rpc"
    except (ValueError, RecursionError):
        pass
    return None, "traffic_window"


def applications():
    import agent
    import app_usage
    from agent import inform_mac, lan_clients, local, report_info, state_for, station_report
    window, reason = traffic_window()
    snapshot = local("snapshot")
    state = state_for(snapshot["url"])
    payload = station_report(snapshot, state, inform_mac(snapshot, state, {}))
    if not snapshot.get("_be14_lan") or not snapshot.get("_be14_lan_complete"):
        return dict(coverage="unavailable", reason="lan_inventory", sent_to_ucg=False)
    clients = lan_clients(payload, snapshot)
    try:
        data = (join(window, clients) if window is not None else
                dict(coverage="unavailable", reason=reason, sent_to_ucg=False))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        data = dict(coverage="unavailable", reason="invalid_or_stale_window", sent_to_ucg=False)
    # One local comparison per owner, even for a multi-link device. These
    # windows measure different layers and can have different start times.
    info = report_info(state, with_sessions=True)
    data["application_report"] = app_usage.status(agent, state)
    data["same_window"] = bool(data.get("id") and data["id"] == data["application_report"].get("id"))
    ack = acknowledged_rates(payload, snapshot, state, info)
    if ack:
        # One interface sample for the entire Inform, not one per client.
        data["last_inform"] = {k: info[k] for k in (
            "at", "post_at_ms", "reply_at_ms", "inform_uplink", "lldp_source", "lldp_neighbors") if k in info}
    fields = ("radio", "channel", "signal", "rx_rate", "tx_rate", "nss", "chwidth",
              "is_11be", "is_11ax", "is_11ac", "is_11n")
    data["wireless"] = [
        dict(mac=owner, links=[{k: s[k] for k in fields if k in s} for s in links],
             verified_lan_lease=owner in snapshot.get("_be14_lease_ips", {}),
             verified_ipv4=snapshot.get("_be14_lease_ips", {}).get(owner),
             last_inform_wlan=ack.get(owner)) for owner, links in sorted(clients.items())]
    return data
