"""Verified local radio observations for an adopted AP. No device or config I/O."""

import native_collect

MODES = ("is_11n", "is_11ac", "is_11ax", "is_11be")
# Three quiet heartbeat windows can each contain fewer than 30 MPDUs.
RETRY_WINDOW = 45


def retry_pair(sta):
    # _controller_retries supplies two disjoint MPDU counters on MTK.
    clean, retry = sta.get("wifi_tx_attempts"), sta.get("tx_retries")
    if type(clean) is int and type(retry) is int and 0 <= clean < 1 << 63 and 0 <= retry < 1 << 63:
        return clean, retry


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


def display_rate(sample, prior, seconds, up, down, raw_up=None, raw_down=None, counter_ms=None):
    """Combine at most two consecutive ACK deltas for a single LAN peer.

    A firmware byte update can land on either side of a one-second poll.
    Store only the raw interval, never feed an average into the next one.
    """
    if (seconds <= 2 and sample.get("context") and sample["context"][1] and prior
            and sample["context"] == prior.get("context")):
        sample["delta"] = seconds, up, down
        if "delta" in prior:
            span, rx, tx = prior["delta"]
            if seconds + span <= 3.5:
                seconds += span
                up += rx
                down += tx
                return int(up / seconds), int(down / seconds), round(seconds * 1000)
    if raw_up is not None:
        return raw_up, raw_down, counter_ms
    return int(up / seconds), int(down / seconds), round(seconds * 1000)


def radio_sample(link, now, prior=None, downloaded=0, uploaded=0, clean=None, retried=None):
    """Called only inside a verified link generation. Return pending ACK state."""
    sta, vap = link.sta, link.vap
    channel = vap.get("channel")
    if (type(channel) is not int or channel <= 0 or sta.get("channel") != channel
            or sta.get("radio") != vap.get("radio")):
        return {}
    context = (channel, vap.get("bw"), vap.get("freq"))
    if not prior or prior.get("context") != context:
        prior = {}
    state = dict(context=context, retry=retry_pair(sta), sampled=now)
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

    # The MPDU delta used for radio totals is always exactly one interval.
    # For the score only, pool disjoint low-volume intervals. Keep enough
    # history for quiet 10-15 s heartbeats as well as one-second polls.
    scores = {}
    single = not sta.get("is_mlo") and not sta.get("mld_mac")
    pool = single and type(vap.get("bw")) is int and vap["bw"] > 0
    continuous = False
    if state["retry"] and prior.get("retry") and link.first_mpdu:
        # None requests Python arithmetic. A negative native result marks
        # a discontinuity, even if the final counters recovered.
        if clean is None:
            a, b = prior["retry"]
            x, y = state["retry"]
            if a <= link.first_mpdu[0] <= x and b <= link.first_mpdu[1] <= y:
                clean, retried = x - a, y - b
            else:
                clean = -1
        if clean >= 0 and clean + retried <= 0x7fffffff:
            total = clean + retried
            continuous = True
            sta.update(wifi_tx_attempts_mov=clean, tx_retries_mov=retried)
            if pool and (downloaded or uploaded) and total:
                start = prior.get("sampled", now)
                if "partial" in prior:
                    since, frames, retries = prior["partial"]
                    if 0 < now - since <= RETRY_WINDOW and frames + total <= 0x7fffffff:
                        start = since
                        total += frames
                        retried += retries
                if total < 30 and 0 < now - start < RETRY_WINDOW:
                    state["partial"] = start, total, retried
            elif pool and not total and "partial" in prior and 0 < now - prior["partial"][0] < RETRY_WINDOW:
                state["partial"] = prior["partial"]
            if total >= 30 and (downloaded or (single and uploaded)):
                pct = 100 * retried // total
                scores[16] = 100 - 51 * max(0, pct - 25) // 100
    if downloaded and modes:
        score = phy_score(sta.get("tx_rate"), vap)
        if score is not None:
            scores[2] = score
    # Only a real, recent measurement can bridge a short idle gap. Keep
    # its original timestamp and never count it as another observation.
    stable = pool and continuous and 0 < now - prior.get("scored_at", -10) <= 5
    if not scores:
        if stable and "quality" in prior and not downloaded and not uploaded:
            for field in ("samples", "quality", "scored_at"):
                state[field] = prior[field]
            sta.update(state["quality"])
            state["held_ms"] = round((now - state["scored_at"]) * 1000)
        return state
    # Radio-only estimate, using the UAP five-observation smoothing and scale.
    # A missing component cannot silently contribute a historic or perfect score.
    keep = not single or (continuous and (stable or "held_ms" not in prior))
    history = prior.get("samples", ()) if keep else ()
    samples = history[-4:] + (scores,)
    state["samples"] = samples
    means = {}
    for reason in scores:
        values = [s[reason] for s in samples if reason in s]
        means[reason] = sum(values) // len(values)
    real = min(means.values())
    state["scored_at"] = now
    state["quality"] = dict(satisfaction=max(60, real), satisfaction_real=real,
                            satisfaction_reason=min(means, key=means.get) if real < 100 else 0,
                            anomalies=sum(reason for reason, score in means.items() if score < 80))
    sta.update(state["quality"], satisfaction_now=min(scores.values()))
    return state


def radio_window(current, rows, samples):
    """One interval per physical radio, based only on accepted local links."""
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
    totals = native_collect.radio_totals(rows, states)
    if totals is not None:
        current.update(totals)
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


def radio_summary(payload, ports, samples):
    """No partial averages across mixed BSSes or double-weighted MLDs."""
    vaps = payload.get("vap_table", ())
    by_band = {}
    complete = set()
    for vap in vaps:
        rows = vap.get("sta_table")
        if ((vap["name"], vap["bssid"]) not in ports or not isinstance(rows, list)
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
        # Network keeps the operational score separately from the configured
        # radio. Only supply it for a complete, aligned single-link census.
        current = stats.get(band)
        if (score is not None and current and current.get("up") and len(rows) == current.get("num_sta")
                and all(s.get("channel") == current.get("channel") and not s.get("is_mlo")
                        and not s.get("mld_mac") for s in rows)):
            current["satisfaction"] = score
        # A new, partial athstats object would imply zero channel utilization.
        if score is not None and "athstats" in radio:
            radio["athstats"]["satisfaction"] = score
    if len(complete) == len(vaps):
        score = average([s for group in by_band.values() for s in group], payload.get("num_sta"))
        if score is not None:
            payload["satisfaction"] = score
