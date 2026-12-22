# SPDX-License-Identifier: Apache-2.0
"""Packets that the kernel drops before VPP reads them, on a real AF_PACKET interface."""

import signal
import socket
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vpp_harness import VPPInstance
from webui.backend import VPPBackend
from webui.intelligence import render_prometheus_metrics
from webui.storage import ControlPlaneStore

FRAME = b"\xff" * 6 + b"\x02\xfe\x00\x00\x00\x09" + b"\x88\xb5" + bytes(1000)


class HostVPP(VPPInstance):
    def _write_config(self):
        super()._write_config()
        conf = self.vpp_conf.read_text().replace(
            "plugin fastacl_plugin.so", "plugin af_packet_plugin.so { enable }\n  plugin fastacl_plugin.so")
        self.vpp_conf.write_text(conf.replace(f"path {self.plugin_dir}",
                                              f"path {self.plugin_dir}:/usr/lib/x86_64-linux-gnu/vpp_plugins"))


@pytest.fixture(params=[0, 1], ids=["main", "worker"])
def host_vpp(request):
    ip = ["ip", "link"]
    subprocess.run([*ip, "add", "name", "ring-tx", "type", "veth", "peer", "name", "ring-rx"], check=True)
    vpp = HostVPP(workers=request.param, setup_topology=False)
    try:
        for name in ("ring-tx", "ring-rx"):
            subprocess.run([*ip, "set", name, "addrgenmode", "none", "up"], check=True)
        vpp.start()
        vpp.cli("create host-interface name ring-rx")
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
            sender.bind(("ring-tx", 0))
            yield vpp, VPPBackend(vpp_client=vpp.vpp), sender
    finally:
        vpp.stop()
        subprocess.run([*ip, "del", "ring-tx"], check=True)


def _received(backend):
    return next((i["rx_packets"], i["rx_miss"]) for i in backend.list_interfaces() if i["name"] == "host-ring-rx")


def _send_while_stopped(vpp, sender, count):
    vpp.proc.send_signal(signal.SIGSTOP)
    try:
        for _ in range(count):
            sender.send(FRAME)
    finally:
        vpp.proc.send_signal(signal.SIGCONT)


def test_ring_overflow_counts_every_lost_packet(host_vpp):
    vpp, backend, sender = host_vpp
    vpp.cli("set interface state host-ring-rx up")
    time.sleep(2.5)
    for _ in range(100):
        sender.send(FRAME)
    time.sleep(2.5)
    assert _received(backend) == (100, 0)

    _send_while_stopped(vpp, sender, 20000)
    time.sleep(3)
    received, missed = _received(backend)
    assert missed > 0
    assert received + missed == 20100

    time.sleep(2)
    assert _received(backend) == (received, missed)  # each loss counts once
    with closing(ControlPlaneStore(":memory:")) as store:
        metrics = render_prometheus_metrics(backend, store).splitlines()
    assert f'fastacl_interface_rx_miss_total{{interface="host-ring-rx"}} {missed}' in metrics


def test_full_ring_of_a_down_interface_is_no_loss(host_vpp):
    vpp, backend, sender = host_vpp
    for _ in range(20000):
        sender.send(FRAME)
    time.sleep(2.5)
    vpp.cli("set interface state host-ring-rx up")
    time.sleep(3)
    assert _received(backend)[1] == 0
