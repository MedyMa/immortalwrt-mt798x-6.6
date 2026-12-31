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
