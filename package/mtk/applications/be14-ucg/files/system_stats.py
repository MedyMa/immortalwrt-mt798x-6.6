"""Read operating statistics for an adopted AP from Linux procfs and sysfs."""

from pathlib import Path
import re

import native_collect

_PROC = Path("/proc")


def read_text(path):
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return ""


def cpu_times(proc):
    # guest and guest_nice are already included in user and nice.
    try:
        with (proc / "stat").open() as stream:
            fields = stream.readline().split()
    except (OSError, UnicodeError):
        return None
    ticks = fields[1:9]
    if fields[:1] == ["cpu"] and len(ticks) >= 4 and all(t.isdecimal() for t in ticks):
        return tuple(map(int, ticks))


def memory_stats(proc):
    fields = {}
    try:
        with (proc / "meminfo").open() as stream:
            for line in stream:
                match = re.fullmatch(r"(MemTotal|MemAvailable|MemFree|Buffers|Cached):\s+(\d+) kB", line.rstrip())
                if match:
                    fields[match[1]] = int(match[2]) * 1024
                    if len(fields) == 5:
                        break
    except (OSError, UnicodeError):
        return {}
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


def _sensor_inputs(sys):
    zones = set()
    for zone in sorted((sys / "thermal").glob("thermal_zone[0-9]*")):
        name = read_text(zone / "type")
        value = temperature(zone / "temp")
        if name and value is not None:
            zones.add(name.replace("-", "_"))
            yield name, "", round(value * 1000), False
    for hwmon in sorted((sys / "hwmon").glob("hwmon[0-9]*")):
        chip = read_text(hwmon / "name") or hwmon.name
        # Enumerate each chip once. Read the live inputs every heartbeat,
        # excluding thermal zones that already supplied a temperature.
        exported = chip.replace("-", "_") in zones
        for sensor in sorted(hwmon.glob("*_input")):
            if not exported and re.fullmatch(r"temp[0-9].*_input", sensor.name):
                value = temperature(sensor)
                if value is not None:
                    name = sensor.name.split("_")[0]
                    label = read_text(hwmon / (name + "_label")) or name
                    yield chip, label, round(value * 1000), False
            elif re.fullmatch(r"fan[0-9].*_input", sensor.name):
                rpm = read_text(sensor)
                if rpm.isdecimal():
                    fan = sensor.name.split("_")[0]
                    label = read_text(hwmon / (fan + "_label")) or fan
                    yield chip, label, int(rpm), True


def sensors(sys):
    temps, fans, cpu = [], [], []
    inputs = native_collect.sensors(sys) if sys == Path("/sys/class") else None
    if inputs is None:
        inputs = _sensor_inputs(sys)
    for chip, label, raw, fan in inputs:
        name = f"{chip} {label}" if label else chip
        if fan:
            fans.append({"name": name, "rpm": raw})
        else:
            value = raw / 1000
            temps.append({"name": name, "type": "temperature", "value": value})
            if not label and re.fullmatch(r"cpu(?:[-_]\d+)?[-_]thermal", name):
                cpu.append(value)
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

    def _sample(self):
        if self.proc == _PROC:
            sample = native_collect.system(self.previous_cpu)
            if sample is not None:
                stats, self.previous_cpu = sample
                return stats
        stats = memory_stats(self.proc)
        prev, self.previous_cpu = self.previous_cpu, cpu_times(self.proc)
        if prev and self.previous_cpu and len(prev) == len(self.previous_cpu):
            delta = [new - old for new, old in zip(self.previous_cpu, prev)]
            total = sum(delta)
            if total > 0 and min(delta) >= 0:
                busy = total - sum(delta[3:5])
                stats["cpu"] = round(100 * busy / total, 1)
        return stats

    def report(self, uptime):
        stats = self._sample()
        usage = {"uptime": str(uptime)}
        if "mem_used" in stats:
            usage["mem"] = f"{100 * stats['mem_used'] / stats['mem_total']:.1f}"
        loads = native_collect.loadavg() if self.proc == _PROC else None
        if loads is None:
            loads = read_text(self.proc / "loadavg").split()[:3]
            if not all(re.fullmatch(r"\d+(?:\.\d+)?", load) for load in loads):
                loads = []
        if len(loads) == 3:
            stats.update(zip(("loadavg_1", "loadavg_5", "loadavg_15"), loads))
        if "cpu" in stats:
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
