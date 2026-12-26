"""Local LAN radio observations for an adopted AP. No device or config I/O."""

MODES = ("is_11n", "is_11ac", "is_11ax", "is_11be")
RETRIES = ("wifi_tx_attempts", "tx_retries")


def retry_pair(sta):
    # _controller_retries supplies two disjoint MPDU counters on MTK.
    pair = tuple(sta.get(k) for k in RETRIES)
    if all(type(v) is int and 0 <= v < 1 << 63 for v in pair):
        return pair


def phy_score(rate, vap):
    """UAP high-band PHY curve. Require measured busy and both self times."""
    if (vap.get("radio") not in ("na", "6e") or type(rate) is not int
            or not 0 < rate <= 0x7fffffff):
        return None
    busy, rx, tx = (vap.get(k) for k in ("cu_total", "cu_self_rx", "cu_self_tx"))
    if not all(type(v) is int and 0 <= v <= 100 for v in (busy, rx, tx)) or rx + tx > busy:
        return None
    effective = rate * (100 - busy + rx + tx) // 100
    if effective < 1000:
        return 0
    low, base = 1000, 60
    for high, top in ((10000, 80), (15000, 90), (25000, 95), (150000, 100)):
        if effective < high:
            return base + (top - base) * (effective - low) // (high - low)
        low, base = high, top
    return 100


def radio_sample(link, now, prior=None, downloaded=0):
    """Called only inside a verified link generation. Return pending ACK state."""
    sta, vap = link.sta, link.vap
    channel = vap.get("channel")
    if (type(channel) is not int or channel <= 0 or sta.get("channel") != channel
            or sta.get("radio") != vap.get("radio")):
        return {}
    context = (channel, vap.get("bw"), vap.get("freq"))
    if not prior or prior.get("context") != context:
        prior = {}
    state = dict(context=context, retry=retry_pair(sta))
    # MTK reports MSDUs for ordinary peers only. An MLD-wide packet
    # counter cannot be attributed to a physical radio.
    packets, first = sta.get("tx_packets"), link.first.get("tx_packets")
    if (not sta.get("is_mlo") and type(packets) is int and type(first) is int
            and 0 <= first <= packets < 1 << 63):
        state["packets"] = packets
        if "packets" in prior and prior["packets"] <= first:
            state["packet_delta"] = packets - prior["packets"]
    if "links" in prior:
        state["prior_links"] = prior["links"]
    # Legacy control frames can temporarily hide a verified association mode.
    # Never carry bitrates, stream counts, MCS, widths or signal into a new sample.
    modes = tuple(k for k in MODES if sta.get(k) is True)
    if modes:
        state["phy"] = (now, modes)
    elif "phy" in prior and 0 < now - prior["phy"][0] <= 60:
        state["phy"] = prior["phy"]
        sta.update(dict.fromkeys(state["phy"][1], True))
    if not prior:
        return state

    # A zero byte delta, a missing counter or too few frames is not evidence
    # of excellent service. Never manufacture loss, DHCP or latency scores.
    scores = {}
    if (state["retry"] and prior.get("retry") and link.first_mpdu
            and all(old <= first <= last for old, first, last in
                    zip(prior["retry"], link.first_mpdu, state["retry"]))):
        clean, retried = (n - o for n, o in zip(state["retry"], prior["retry"]))
        total = clean + retried
        if total <= 0x7fffffff:
            sta.update(wifi_tx_attempts_mov=clean, tx_retries_mov=retried)
            if total >= 30 and downloaded:
                pct = 100 * retried // total
                scores[16] = 100 - 51 * max(0, pct - 25) // 100
    if downloaded and modes:
        score = phy_score(sta.get("tx_rate"), vap)
        if score is not None:
            scores[2] = score
    if not scores:
        return state
    # Radio-only estimate, using the UAP five-observation smoothing and scale.
    # A missing component cannot silently contribute a historic or perfect score.
    samples = prior.get("samples", ())[-4:] + (scores,)
    state["samples"] = samples
    means = {}
    for reason in scores:
        values = [s[reason] for s in samples if reason in s]
        means[reason] = sum(values) // len(values)
    real = min(means.values())
    sta.update(satisfaction=max(60, real), satisfaction_real=real, satisfaction_now=min(scores.values()),
               satisfaction_reason=min(means, key=means.get) if real < 100 else 0,
               anomalies=sum(reason for reason, score in means.items() if score < 80))
    return state


def radio_window(current, rows, samples):
    """One interval per physical radio, based only on accepted LAN links."""
    if (not current.get("up") or not rows or len(rows) != current.get("num_sta")
            or len({s.get("mld_mac", s["mac"]) for s in rows}) != len(rows)
            or any(s.get("channel") != current.get("channel") for s in rows)):
        return
    states = [samples.get(id(s)) for s in rows]
    if not all(states):
        return
    for sample in states:
        sample["links"] = len(rows)
    # Same count rules out departed links. Each survivor must also have
    # a matching previous association, channel, bandwidth and ACK.
    if (any(s.get("prior_links") != len(rows) for s in states)
            or any(k in current for k in ("tx_packets", "tx_retries", "tx_retries_pct"))):
        return
    if all("packet_delta" in s for s in states):
        packets = sum(s["packet_delta"] for s in states)
        if packets <= 0x7fffffff:
            current["tx_packets"] = packets
    if not all("tx_retries_mov" in s and "wifi_tx_attempts_mov" in s for s in rows):
        return
    retries = sum(s["tx_retries_mov"] for s in rows)
    mpdus = retries + sum(s["wifi_tx_attempts_mov"] for s in rows)
    # Aggregate disjoint counters before division. tx_packets counts
    # MSDUs and is never the denominator for the MPDU retry ratio.
    if 0 < mpdus <= 0x7fffffff:
        current.update(tx_retries=retries, tx_retries_pct=round(100 * retries / mpdus, 2))


def radio_summary(payload, lan, samples):
    """No partial averages across mixed BSSes or double-weighted MLDs."""
    vaps = payload.get("vap_table", ())
    by_band = {}
    complete = set()
    for vap in vaps:
        rows = vap.get("sta_table")
        if ((vap["name"], vap["bssid"]) not in lan or not isinstance(rows, list)
                or len(rows) != vap.get("num_sta") or not all(s.get("active") is True for s in rows)):
            continue
        if rows and all(type(s.get("signal")) is int and -127 < s["signal"] < 0 for s in rows):
            vap["avg_client_signal"] = round(sum(s["signal"] for s in rows) / len(rows))
        if rows and all("satisfaction_real" in s for s in rows):
            vap["satisfaction"] = max(60, sum(s["satisfaction_real"] for s in rows) // len(rows))
        complete.add(vap["name"])
        by_band.setdefault(vap["radio"], []).extend(rows)

    def average(rows, count):
        if (rows and len(rows) == count and all("satisfaction_real" in s for s in rows)
                and len({s.get("mld_mac", s["mac"]) for s in rows}) == count):
            return max(60, sum(s["satisfaction_real"] for s in rows) // count)

    stats = {r["radio"]: r for r in payload.get("radio_table_stats", ())}
    for radio in payload.get("radio_table", ()):
        band = radio["radio"]
        if any(v["radio"] == band and v["name"] not in complete for v in vaps):
            continue
        rows = by_band.get(band)
        if band in stats and stats[band].get("num_sta") == radio.get("num_sta"):
            radio_window(stats[band], rows, samples)
        score = average(rows, radio.get("num_sta"))
        # A new, partial athstats object would imply zero channel utilization.
        if score is not None and "athstats" in radio:
            radio["athstats"]["satisfaction"] = score
    if len(complete) == len(vaps):
        score = average([s for group in by_band.values() for s in group], payload.get("num_sta"))
        if score is not None:
            payload["satisfaction"] = score
