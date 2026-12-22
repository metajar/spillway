# SPDX-License-Identifier: Apache-2.0
"""Compare the independent stats collector with the actual filter counter."""

import sys
import time
from pathlib import Path

from scapy.all import IP, UDP, Raw

from vpp_harness import VPPInstance

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from monitoring import collector


class MonitoredVPP(VPPInstance):
    def _write_config(self):
        super()._write_config()
        conf = self.vpp_conf.read_text().replace("statseg {", "statseg {\n  per-node-counters on")
        self.vpp_conf.write_text(conf)


def test_collector_counts_worker_packets(tmp_path, monkeypatch):
    vpp = MonitoredVPP(workers=1)
    (tmp_path / "config.json").write_text("{}")
    monkeypatch.setattr(collector, "INPUT", tmp_path)
    monkeypatch.setattr(collector, "SOCKET", vpp.stats_sock)
    vpp.start()
    try:
        packets = [IP(src="198.18.0.1", dst="10.90.0.1") / UDP(sport=1000 + i, dport=80) / Raw(b"ok")
                   for i in range(10)]
        assert len(vpp.send_and_capture(packets)) == len(packets)
        assert vpp.get_counters().total_processed == len(packets)
        deadline = time.monotonic() + 20
        while True:
            lines = collector.collect().decode().splitlines()
            workers = [line for line in lines if line.startswith("spillway_worker_packets_total{")]
            if sum(int(line.split()[-1]) for line in workers) == len(packets):
                break
            assert time.monotonic() < deadline, lines
            time.sleep(0.5)
        assert len(workers) == 4  # main and worker for each of L2 and L3
    finally:
        vpp.stop()
