"""Read operating statistics for an adopted AP from Linux procfs and sysfs."""

from pathlib import Path
import re


def read_text(path):
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return ""


def cpu_times(proc):
    # guest and guest_nice are already included in user and nice.
    fields = read_text(proc / "stat").partition("\n")[0].split()
    ticks = fields[1:9]
    if fields[:1] == ["cpu"] and len(ticks) >= 4 and all(t.isdecimal() for t in ticks):
        return tuple(map(int, ticks))


def memory_stats(proc):
    fields = {}
    for line in read_text(proc / "meminfo").splitlines():
        match = re.fullmatch(r"(MemTotal|MemAvailable|MemFree|Buffers|Cached):\s+(\d+) kB", line)
        if match:
            fields[match[1]] = int(match[2]) * 1024
    keys = {"MemTotal": "mem_total", "MemFree": "mem_free", "Buffers": "mem_buffer", "Cached": "mem_cached"}
    result = {key: fields[name] for name, key in keys.items() if name in fields}
    if 0 <= fields.get("MemAvailable", -1) <= fields.get("MemTotal", -1) and fields.get("MemTotal"):
        result["mem_used"] = fields["MemTotal"] - fields["MemAvailable"]
    return result


def temperature(path):
    raw = read_text(path)
    if re.fullmatch(r"-?\d{1,6}", raw):
        value = int(raw) / 1000
        if -40 <= value <= 150:
            return value


def sensors(sys):
    temps, fans, cpu = [], [], []
    zones = set()
    for zone in sorted((sys / "thermal").glob("thermal_zone[0-9]*")):
        name = read_text(zone / "type")
        value = temperature(zone / "temp")
        if name and value is not None:
            zones.add(name.replace("-", "_"))
            temps.append({"name": name, "type": "temperature", "value": value})
            if re.fullmatch(r"cpu(?:[-_]\d+)?[-_]thermal", name):
                cpu.append(value)
    for hwmon in sorted((sys / "hwmon").glob("hwmon[0-9]*")):
        chip = read_text(hwmon / "name") or hwmon.name
        # The thermal framework can also export the same zones as hwmon.
        if chip.replace("-", "_") not in zones:
            for sensor in sorted(hwmon.glob("temp[0-9]*_input")):
                value = temperature(sensor)
                if value is not None:
                    name = sensor.name.split("_")[0]
                    label = read_text(hwmon / (name + "_label")) or name
                    temps.append({"name": f"{chip} {label}", "type": "temperature", "value": value})
        for counter in sorted(hwmon.glob("fan[0-9]*_input")):
            rpm = read_text(counter)
            if rpm.isdecimal():
                fan = counter.name.split("_")[0]
                label = read_text(hwmon / (fan + "_label")) or fan
                fans.append({"name": f"{chip} {label}", "rpm": int(rpm)})
    report = {}
    if temps:
        report.update(has_temperature=True, temperatures=temps)
    if cpu:
        report["general_temperature"] = round(max(cpu))
    if fans:
        report.update(has_fan=True, fan_table=fans)
    return report


class SystemStats:
    def __init__(self, proc=Path("/proc"), sys=Path("/sys/class")):
        self.proc, self.sys = proc, sys
        self.previous_cpu = None

    def report(self, uptime):
        stats = memory_stats(self.proc)
        usage = {"uptime": str(uptime)}
        if "mem_used" in stats:
            usage["mem"] = f"{100 * stats['mem_used'] / stats['mem_total']:.1f}"
        loads = read_text(self.proc / "loadavg").split()[:3]
        if len(loads) == 3 and all(re.fullmatch(r"\d+(?:\.\d+)?", load) for load in loads):
            stats.update(zip(("loadavg_1", "loadavg_5", "loadavg_15"), loads))
        prev, self.previous_cpu = self.previous_cpu, cpu_times(self.proc)
        if prev and self.previous_cpu and len(prev) == len(self.previous_cpu):
            delta = [new - old for new, old in zip(self.previous_cpu, prev)]
            total = sum(delta)
            if total > 0 and min(delta) >= 0:
                busy = total - sum(delta[3:5])
                stats["cpu"] = round(100 * busy / total, 1)
                usage["cpu"] = str(stats["cpu"])
        report = sensors(self.sys)
        # Network's UAP projection retains sys_stats even when a model has
        # no dedicated temperature or fan column in its device details.
        for key in ("general_temperature", "temperatures", "fan_table"):
            if key in report:
                stats[key] = report[key]
        report["system-stats"] = usage
        if stats:
            report["sys_stats"] = stats
        return report
