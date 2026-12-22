# SPDX-License-Identifier: Apache-2.0
"""Read-only Linux, VPP stats and independent measurement inputs."""
import json
import math
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

INPUT = Path("/inputs")
NET = Path("/sys/class/net")
SOCKET = Path("/stats/stats.sock")
QUEUE = re.compile(r"rx[_-]?(?:queue[_-]?|q)?(\d+)[_.-]packets|rx_packets_(\d+)|queue_(\d+)_rx_packets")


NIC_COUNTERS = ("rx_unicast_total", "policy_drops_total", "rx_missed_total", "flow_entries", "flow_capacity")
HELP = {
    "source_up": "One when a telemetry source returned usable measurements.",
    "worker_packets_total": "Packets processed by a Spillway VPP graph node.",
    "vpp_rx_loss_total": "VPP receive losses by interface and reason.",
    "rx_queue_packets_total": "Packets received on a hardware RX queue.",
    "linux_rx_packets_total": "Packets received by a Linux interface.",
    "linux_rx_missed_errors_total": "NIC receive misses reported to Linux.",
    "linux_rx_dropped_total": "Receive drops reported by Linux.",
    "linux_rx_errors_total": "Receive errors reported by Linux.",
    "nic_rx_missed_total": "Receive misses measured by a NIC or DPDK driver.",
    "nic_rx_unicast_total": "Unicast packets received at the physical port.",
    "nic_policy_drops_total": "Hardware policy counter, estimated from sideband matches on the lab X710.",
    "nic_flow_entries": "Occupied hardware flow entries.",
    "nic_flow_capacity": "Maximum entries in the measured hardware flow table.",
    "legitimate_bytes_total": "Verified legitimate payload bytes delivered downstream.",
    "processing_seconds": "Processing time of measured packets in seconds.",
}


def metric(name, value, **labels):
    if type(value) is not int or value < 0:
        raise ValueError(name)
    tags = ",".join(f"{k}={json.dumps(str(v), ensure_ascii=False)}" for k, v in labels.items())
    return f"spillway_{name}" + ("{" + tags + "}" if tags else "") + f" {value}"


def command(*args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=3, text=True, check=True).stdout


def vpp_stats(text, cores):
    match = re.search(r"([0-9]+)(?:[.]0+)? /sys/num_worker_threads", text)
    if not match:
        raise ValueError("worker count missing")
    workers = int(match[1])
    names = dict(re.findall(r"\[(\d+)\]: (.+) /if/names", text))
    for index, thread, count, path in re.findall(r"\[(\d+) @ (\d+)\]: (\d+) packets (\S+)", text):
        if int(thread) > workers:  # VPP can allocate an extra vector slot.
            continue
        if path in ("/nodes/fastacl-filter/vectors", "/nodes/fastacl-filter-l2/vectors"):
            yield metric("worker_packets_total", int(count), thread=thread,
                         core=cores.get(thread, "unmapped"), node=path.split("/")[2])
        elif path in ("/if/rx-miss", "/if/rx-no-buf") and index in names:
            yield metric("vpp_rx_loss_total", int(count), interface=names[index],
                         thread=thread, reason=path.split("/")[-1])


def driver_stats(device, text, config):
    counters = {k: int(v) for k, v in re.findall(r"^\s*([^\s:]+):\s*(\d+)\s*$", text, re.M)}
    queues = {}
    for key, value in counters.items():
        match = QUEUE.fullmatch(key)
        if match:
            queue = next(g for g in match.groups() if g is not None)
            if queue in queues:
                raise ValueError("ambiguous queue")
            queues[queue] = value
    for queue, value in queues.items():
        yield metric("rx_queue_packets_total", value, device=device, queue=queue)
    for key in NIC_COUNTERS:
        if key in config:
            source = config[key]
            value = source if key == "flow_capacity" and type(source) is int else counters[source]
            yield metric("nic_" + key, value, device=device)


def measurements(data):
    if "legitimate_bytes_total" in data:
        yield metric("legitimate_bytes_total", data["legitimate_bytes_total"])
    if "processing_seconds_bucket" in data:
        buckets = data["processing_seconds_bucket"]
        if "+Inf" not in buckets or len(buckets) < 2:
            raise ValueError("incomplete histogram")
        previous, count = 0, 0
        for bound in sorted(buckets, key=float):
            limit = float(bound)
            if not (previous < limit and (math.isfinite(limit) or bound == "+Inf")) or buckets[bound] < count:
                raise ValueError("invalid histogram")
            previous, count = limit, buckets[bound]
            yield metric("processing_seconds_bucket", count, le=bound)
    for device, values in data.get("hardware", {}).items():
        for key in NIC_COUNTERS:
            if key in values:
                yield metric("nic_" + key, values[key], device=device)
        for queue, value in values.get("rx_queues", {}).items():
            yield metric("rx_queue_packets_total", value, device=device, queue=queue)


def read_json(path):
    with path.open("rb") as stream:
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        raise ValueError("snapshot too large")
    return json.loads(raw)


def collect():
    lines = []
    for name, help_text in HELP.items():
        kind = "counter" if name.endswith("_total") else "gauge"
        if name == "processing_seconds":
            kind = "histogram"
        lines.extend([f"# HELP spillway_{name} {help_text}", f"# TYPE spillway_{name} {kind}"])
    seen = set()

    def add(source, read):
        try:
            batch = list(read())
            keys = {line.rsplit(" ", 1)[0] for line in batch}
            if len(keys) != len(batch) or keys & seen:
                raise ValueError("duplicate series")
            seen.update(keys)
            lines.extend(batch)
            ok = bool(batch)
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
            ok = False
        lines.append(metric("source_up", int(ok), source=source))

    config = read_json(INPUT / "config.json")
    if SOCKET.is_socket():
        add("vpp", lambda: vpp_stats(command(
            "vpp_get_stats", "socket-name", str(SOCKET), "dump", "^/sys/num_worker_threads$",
            "^/nodes/fastacl-filter/vectors$", "^/nodes/fastacl-filter-l2/vectors$", "^/if/names$", "^/if/rx-miss$", "^/if/rx-no-buf$"
        ), config.get("cores", {})))
    else:
        lines.append(metric("source_up", 0, source="vpp"))

    lines.append(metric("source_up", int(any(line.startswith("spillway_worker_packets_total{")
                                            for line in lines)), source="workers"))

    for device, mapping in config.get("interfaces", {}).items():
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", device):
            raise ValueError("invalid interface")
        add("linux/" + device, lambda: (
            metric("linux_" + key + "_total", int((NET / device / "statistics" / key).read_text()), device=device)
            for key in ("rx_packets", "rx_missed_errors", "rx_dropped", "rx_errors")
        ))
        add("driver/" + device, lambda: driver_stats(device, command("ethtool", "-S", device), mapping))

    def snapshot(path):
        if not 0 <= time.time() - path.stat().st_mtime <= 60:
            raise ValueError("stale measurements")
        return measurements(read_json(path))

    if (INPUT / "x710.json").exists():
        add("x710", lambda: snapshot(INPUT / "x710.json"))
    add("measurements", lambda: snapshot(INPUT / "measurements.json"))
    return ("\n".join(lines) + "\n").encode()


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def do_GET(self):
        if self.path != "/metrics":
            return self.send_error(404)
        try:
            body = collect()
        except (ValueError, OSError, AttributeError, TypeError):
            return self.send_error(500, "Check config.json")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 9189), Handler).serve_forever()
