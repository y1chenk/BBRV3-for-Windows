"""Summarize one Windows lab run from its raw receiver, relay and host samples."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def stamp(utc):
    # PowerShell timestamps have seven fractional digits. Python 3.9 accepts six.
    return datetime.fromisoformat(re.sub(r"(?<=\.\d{6})\d+", "", utc).replace("Z", "+00:00"))


def delta(start, end, key):
    a, b = start.get(key), end.get(key)
    if a is None or b is None or b < a:
        return None
    return b - a


def rate(value, seconds):
    return value / seconds if value is not None and seconds > 0 else None


def summarize(folder):
    result, env = read(folder / "result.json"), read(folder / "environment.json")
    start, end = (read(folder / f"counters-{when}.json") for when in ("start", "end"))
    seconds = delta(start, end, "monotonic_s")
    if seconds is None:
        seconds = (stamp(end["utc"]) - stamp(start["utc"])).total_seconds()
    nic = {}
    initial = {a["Name"]: a for a in start["nic"]}
    for b in end["nic"]:
        a = initial.get(b["Name"], {})
        nic[b["Name"]] = {
            "tx_unicast_pps": rate(delta(a, b, "SentUnicastPackets"), seconds),
            "rx_unicast_pps": rate(delta(a, b, "ReceivedUnicastPackets"), seconds),
            "rx_discards": delta(a, b, "ReceivedDiscardedPackets"),
            "tx_discards": delta(a, b, "OutboundDiscardedPackets"),
            "rx_errors": delta(a, b, "ReceivedPacketErrors"),
            "tx_errors": delta(a, b, "OutboundPacketErrors"),
        }
    out = {"mode": env["mode"], "flows_requested": env["flows"],
           "controller_verified": result["controller_verified"],
           "receiver_goodput_bps": result.get("receiver_goodput_bps") if result["controller_verified"] else None,
           "receiver_payload_bytes": result.get("receiver_payload_bytes") if result["controller_verified"] else None,
           "iperf_sender_retransmits": result.get("iperf_sender_retransmits"),
           "host_sampling_interval_s": seconds, "adapters": nic,
           "host_context_switches_per_s": rate(delta(start, end, "host_context_switches"), seconds),
           "host_native_tcp_v4_retrans": delta(start, end, "native_tcp_v4_retrans"),
           "relay_cpu_percent_one_logical_cpu": result.get("relay_cpu_percent_one_logical_cpu")}
    cpu = {}
    peak_private = None
    first = None
    last = None
    with (folder / "samples.jsonl").open(encoding="utf-8-sig") as f:
        for line in f:
            sample = json.loads(line)
            for core in sample.get("logical_cpu", []):
                percent = core.get("PercentProcessorTime")
                if percent is not None:
                    name = core["Name"]
                    count, total, peak = cpu.get(name, (0, 0, 0))
                    cpu[name] = (count + 1, total + percent, max(peak, percent))
            private = sample.get("relay_private_bytes")
            if private is not None:
                peak_private = max(peak_private or 0, private)
            if sample.get("metrics", {}).get("workers"):
                if first is None:
                    first = sample
                last = sample
    out["host_logical_cpu_samples_percent"] = {
        core: {"count": count, "mean": total / count, "max": peak}
        for core, (count, total, peak) in cpu.items()
    }
    out["relay_sampled_peak_private_bytes"] = peak_private
    if first is not None and first is not last:
        workers = {w["id"]: w for w in first["metrics"]["workers"]}
        increments = [delta(workers.get(w["id"], {}), w, "rx_packets") for w in last["metrics"]["workers"]]
        captured = sum(increments) if len(workers) == len(increments) and None not in increments else None
        span = last["elapsed_s"] - first["elapsed_s"]
        worker_cycles = delta(first, last, "relay_process_cycles")
        metrics = ("accelerated_total", "bypassed_total", "probe_timeouts", "injection_errors")
        out.update({"relay_sampling_interval_s": span, "relay_capture_pps": rate(captured, span),
                    "process_cycles_per_captured_packet": worker_cycles / captured if captured and worker_cycles is not None else None,
                    "relay_counter_deltas": {key: delta(first["metrics"], last["metrics"], key) for key in metrics},
                    "relay_worker_final_counters": last["metrics"]["workers"]})
    return out


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    print(json.dumps(summarize(cli.parse_args().folder), indent=2, ensure_ascii=False))
