"""Read only synthetic debugfs records with a host build of the CLI."""
import json
from pathlib import Path
import subprocess
import tempfile
import time

source = Path(__file__).resolve().parents[1] / "src/status.c"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    cli = root / "status"
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    f'-DSYSROOT="{root}"', source, "-ljson-c", "-o", cli], check=True)
    nodes = root / "sys/kernel/debug/hnat"
    nodes.mkdir(parents=True)
    stats, snap = nodes / "hnat_stats", nodes / "tops_snapshot"

    def read(*args):
        return json.loads(subprocess.check_output([cli, *args], timeout=4))

    assert read("--traffic")["coverage"] == "missing"
    for arg in ("0", "51", "-1", "5a"):
        assert subprocess.run([cli, "--traffic", arg]).returncode == 2
    keys = "ALL BIND IPV4 IPV6 OTHER INVALID UNBOUND FIN BUCKET_B0 BUCKET_B1 BUCKET_B2 BUCKET_B3 BUCKET_B4"
    raw = "STATS_VERSION=2\nPPE_NUM=2\nAVAILABLE_PPE0=1\n" + "".join(
        f"{k}_PPE0={v}\n" for k, v in zip(keys.split(), [12,7,5,2,0,3,1,1,1,0,0,1,1]))
    stats.write_text(raw + "AVAILABLE_PPE1=0\n")
    data = read("--buckets")
    assert data["coverage"] == "partial" and not data["ppe"][1]["available"]
    assert data["ppe"][0]["ge3"] == 2 and data["ppe"][0]["full4"] == 1
    stats.write_text(raw.replace("BUCKET_B4_PPE0=1", "BUCKET_B4_PPE0=2"))
    assert read("--buckets")["coverage"] == "inconsistent"

    header = ("version=1 source=host_ppe_deltas scope=init_net_zone0_routed_tcp_udp "
              "key_tuple=original comparison_only=1 clock=boottime\n")
    snap.write_text(header + "ready=0 seq=0 rates=unknown\nbackend=host lease_s=30\n")
    assert read("--traffic")["coverage"] == "warming"

    def row(group, key, direction, b):
        p = b // 10
        return (f"group={group} key={key} dir={direction} bytes={b} packets={p} "
                f"delta_bytes={b} delta_packets={p} Bps={b or 'unknown'} pps={p or 'unknown'}\n")

    end = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    body = header + (
        f"ready=1 seq=2 epoch_ns=1 start_ns={end-10**9} end_ns={end} "
        "interval_ns=1000000000 age_ns=0 max_age_ns=3000000000 rates=observed reason=ok\n"
        "lost_events=0 delta_lost_events=0 overflow=0 delta_overflow=0 keys_per_group=128 ways=4\n"
        "totals=observed_since_epoch deltas=observed_since_previous_snapshot rate_units=bytes_packets_per_second "
        "rounding=floor no_sample=unknown groups=independent other=bucket_full rate_basis=read_clear_deltas\n")
    body += row("total", "all", "both", 200)
    for direction in ("original", "reply"):
        body += row("total", "all", direction, 100)
        for i in range(3):
            body += row("ppe", i, direction, 100 if i == 0 else 0)
        for key, n in [("192.0.2.1", 30), ("2001:db8::1", 60), ("other", 10)]:
            body += row("src", key, direction, n)
        body += row("dst", "192.0.2.2", direction, 100)
        body += row("service", "tcp/443", direction, 100)
    body += "backend=host lease_s=30 rows_per_ppe=1024 quiet_rounds=20 idle_policy=observe_only\n"
    for i in range(3):
        body += (f"poll_ppe={i} poll_reads=10 poll_coalesced=2 coalesce_enabled=1\n"
                 f"batch_ppe={i} reads=1 carriers=2 merged_carriers=1 dirty=0 lost=0 idle=0 marked=0 revived=0\n"
                 f"peak_ppe={i} slot=unknown\n")
    body += ("ip_cps_enabled=0 ip_cps_limit=0 ip_cps_policy_blocked=0 ip_cps_candidates=0 "
             "ip_cps_deferred=0 ip_cps_collisions=0 ip_cps_overflow=0\n")
    snap.write_text(body)
    assert "groups" not in read("--snapshot")
    data = read("--traffic", "1")
    assert data["coverage"] == "observed", data
    assert [r["key"] for r in data["groups"]["original"]["src"]] == ["2001:db8::1", "other"]
    assert data["groups"]["sampling"][2]["merged_carriers"] == "1"
    assert data["groups"]["cps"]["ip_cps_enabled"] == "0"
    assert data["groups"]["reply"]["service"][0]["Bps"] == "100"
    for bad in (body.replace("tcp/443", "udp/65536"), body.replace("Bps=60", "Bps=61"),
                body.replace("2001:db8::1", "192.0.2.1"), body.split("backend=")[0],
                body.replace(row("src", "other", "reply", 10), ""), body + "x"*262144):
        snap.write_text(bad)
        result = read("--traffic")
        assert "groups" not in result and result["coverage"] != "observed"
    snap.write_text(body.replace(f"start_ns={end-10**9} end_ns={end}", "start_ns=1 end_ns=1000000001"))
    assert read("--traffic")["coverage"] == "stale"
    snap.write_text(body.replace("rates=observed reason=ok", "rates=unknown reason=missing_input")
                    .replace("lost_events=0 delta_lost_events=0", "lost_events=1 delta_lost_events=1")
                    .replace("Bps=200 pps=20", "Bps=unknown pps=unknown"))
    data = read("--traffic")
    assert data["coverage"] == "unknown" and "groups" not in data
    print("Traffic and bucket fixtures passed")

    tops = nodes / "tops_status"
    assert read("--tops")["coverage"] == "missing"
    raw = """enabled=1
shm_pa=0x54000000
mapped=1
shm_hits=9007199254740993
hw_fallbacks=3
shm_skips=5
ct_sync_ms=1000
ct_sync_rounds=11
dirty_drained=12
ct_refreshed=7
idle_reap_en=1
idle_ct_sec=5
idle_reaped=4
idle_ct_shortened=2
idle_skipped_active=1
ct_acct_en=1
ct_acct_updates=203
magic=0x544b414d
version=1
ppe_mask=0x7
foe_cnt=32768
mode_flags=0x1b
acct_off=0x1000
evt_prod=32
dirty_bm_off=0x185000
dirty_bm_words=1024
ka_coalesced=41
v4_magic=0x54563430
v4_idle_thresh=20
v4_idle_marked=4
v4_idle_revived=1
v4_agg_updates=8
v4_agg_overflow=0
v4_cps_limit=0
v4_cps_passed=5
v4_cps_dropped=0
"""
    raw += "".join(f"core{i}: hb={i} mib_ok=1 mib_err=0 ka_rx=7 ka_hit=4 other=0 last_foe=1 last_crsn=0x4\n"
                   for i in range(5))
    tops.write_text(raw)
    result = read("--tops")
    assert result["coverage"] == "observed" and result["freshness"] == "unknown"
    assert result["data"]["cores"][4]["hb"] == "4" and "shm_pa" not in result["data"]
    assert result["data"]["shm_hits"] == "9007199254740993"
    for old, new, kind in [
        ("enabled=1", "enabled=0", "disabled"), ("mapped=1", "mapped=0", "unmapped"),
        ("version=1", "version=2", "unsupported"), ("core4:", "core3:", "invalid"),
        ("0x54563430", "0x0", "unsupported"), ("hb=0", "hb=4294967296", "invalid"),
        ("shm_hits", "other", "invalid"), ("acct_off=0x1000", "acct_off=0x0", "unsupported")
    ]:
        tops.write_text(raw.replace(old, new))
        result = read("--tops")
        assert result["coverage"] == kind and "data" not in result, result
    for malformed in (raw[:-1], raw + "junk\n", raw + "x"*8192, raw.replace("hb=0", "hb=\0")):
        tops.write_text(malformed)
        assert "data" not in read("--tops")

    snap.write_text(body)
    assert read("--cps")["coverage"] == "disabled"
    base = body.replace("enabled=0 ip_cps_limit=0", "enabled=1 ip_cps_limit=3").replace(
        "ip_cps_candidates=0 ip_cps_deferred=0", "ip_cps_candidates=8 ip_cps_deferred=2")
    first = "ip_cps_source family=4 source=192.0.2.1 window_s=4 candidates=5 deferred=2\n"
    second = "ip_cps_source family=6 source=2001:db8::1 window_s=3 candidates=3 deferred=0\n"
    footer = "ip_cps_rows=2 ip_cps_truncated=0 ip_cps_omitted=0\n"
    snap.write_text(base + first + second + footer)
    data = read("--cps")
    assert data["coverage"] == "observed" and data["data"]["sources"][1]["family"] == "6"
    assert "192.0.2.1" not in json.dumps(read("--traffic").get("groups", {}).get("cps"))
    for bad in (first + first + footer, first + second, first + footer,
                first.replace("family=4", "family=6") + second + footer,
                first.replace("deferred=2", "deferred=4") + second + footer,
                first + second + footer + "extra\n"):
        snap.write_text(base + bad)
        assert "data" not in read("--cps")
    sample = "".join(first.replace("192.0.2.1", f"192.0.2.{i}") for i in range(64))
    snap.write_text(base + sample + "ip_cps_rows=64 ip_cps_truncated=1 ip_cps_omitted=15\n")
    assert read("--cps")["coverage"] == "partial"
    print("TOPS and CPS fixtures passed")
