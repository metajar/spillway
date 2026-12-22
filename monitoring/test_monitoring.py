# SPDX-License-Identifier: Apache-2.0
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import collector
import setup_stack


class MonitoringTests(unittest.TestCase):
    def test_vpp_thread_and_interface_indices_are_distinct(self):
        stats = """2.00 /sys/num_worker_threads
[3]: HundredGig0/0/0 /if/names
[3 @ 2]: 4 packets /if/rx-miss
[0 @ 2]: 220 packets /nodes/fastacl-filter-l2/vectors
[0 @ 3]: 0 packets /nodes/fastacl-filter-l2/vectors"""
        self.assertEqual(list(collector.vpp_stats(stats, {"2": 8})), [
            'spillway_vpp_rx_loss_total{interface="HundredGig0/0/0",thread="2",reason="rx-miss"} 4',
            'spillway_worker_packets_total{thread="2",core="8",node="fastacl-filter-l2"} 220',
        ])

    def test_only_configured_counters_are_policy_drops(self):
        stats = "rx_drops: 500\nrx_queue_1_packets: 77\nrx-0.packets: 93\nacl_drop: 20\nflows: 3"
        plain = list(collector.driver_stats("nic", stats, {}))
        self.assertEqual(len(plain), 2)
        self.assertEqual(plain, list(collector.driver_stats("nic", stats.replace("rx-0.packets", "rx0_packets"), {})))
        self.assertIn('spillway_rx_queue_packets_total{device="nic",queue="0"} 93', plain)
        config = {"policy_drops_total": "acl_drop", "flow_entries": "flows", "flow_capacity": 64}
        mapped = list(collector.driver_stats("nic", stats, config))
        self.assertIn('spillway_nic_policy_drops_total{device="nic"} 20', mapped)
        self.assertIn('spillway_nic_flow_capacity{device="nic"} 64', mapped)

    def test_unicast_counter_is_independent_of_sideband_matches(self):
        hardware = {"nic": {"policy_drops_total": 20, "rx_unicast_total": 19}}
        metrics = list(collector.measurements({"hardware": hardware}))
        self.assertIn('spillway_nic_rx_unicast_total{device="nic"} 19', metrics)
        self.assertIn('spillway_nic_policy_drops_total{device="nic"} 20', metrics)

    def test_hardware_loss_is_separate_from_policy(self):
        metrics = list(collector.measurements({"hardware": {"port0": {"rx_missed_total": 17}}}))
        self.assertEqual(metrics, ['spillway_nic_rx_missed_total{device="port0"} 17'])

    def test_probe_requires_cumulative_buckets(self):
        for buckets in ({"1": 4}, {"1": 5, "+Inf": 3}, {"NaN": 2, "+Inf": 5}):
            with self.assertRaises(ValueError):
                list(collector.measurements({"processing_seconds_bucket": buckets}))

    def test_stale_or_missing_inputs_are_not_zero(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(collector, "INPUT", Path(directory)):
            path = Path(directory) / "measurements.json"
            (path.parent / "config.json").write_text("{}")
            path.write_text(json.dumps({"legitimate_bytes_total": 32,
                                        "processing_seconds_bucket": {"0.001": 3, "+Inf": 7}}))
            response = collector.collect()
            self.assertIn(b'spillway_processing_seconds_bucket{le="+Inf"} 7', response)
            self.assertIn(b'spillway_legitimate_bytes_total 32', response)
            os.utime(path, (0, 0))
            response = collector.collect()
            self.assertNotIn(b'\nspillway_legitimate_bytes_total ', response)
            self.assertIn(b'spillway_source_up{source="measurements"} 0', response)

    def test_alerts_use_exported_metrics(self):
        root = Path(__file__).parent
        alerts = (root / "provisioning/alerting/spillway.yaml").read_text()
        application = (root.parent / "webui/intelligence.py").read_text()
        names = set(re.findall(r"\b(?:fastacl|spillway)_\w+_total\b", alerts))
        self.assertEqual(len(names), 3)
        for name in names:
            self.assertTrue(name.removeprefix("spillway_") in collector.HELP
                            or f"# TYPE {name} counter" in application, name)

    def test_setup_preserves_credentials_and_mappings(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, SPILLWAY_TOKEN="viewer-token"):
            previous = Path.cwd()
            try:
                os.chdir(directory)
                setup_stack.setup()
                admin = Path("runtime/admin").read_text()
                config = Path("runtime/inputs/config.json")
                config.write_text('{"cores":{"1":4}}')
                setup_stack.setup()
                self.assertEqual(Path("runtime").stat().st_mode & 0o777, 0o700)
                self.assertEqual(Path("runtime/admin").read_text(), admin)
                self.assertEqual(json.loads(config.read_text())["cores"], {"1": 4})
                boards = list(Path("runtime/dashboards").glob("*.json"))
                self.assertEqual(len(boards), 2)
                for board in boards:
                    self.assertNotIn("viewer-token", board.read_text())
                    panels = json.loads(board.read_text())["panels"]
                    self.assertEqual(len(panels), len({p["id"] for p in panels}))
            finally:
                os.chdir(previous)
