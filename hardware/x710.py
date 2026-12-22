# SPDX-License-Identifier: Apache-2.0
"""Opt-in lab controller for a single, operator-approved UDP4 flow on an idle X710."""
import ctypes
import fcntl
import http.client
import json
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from webui.models import RuleSpec

ROOT = Path("/opt/spillway")
STATUS = ROOT / "monitoring/runtime/inputs/x710.json"
OWNER = ROOT / "status/owned.json"


def write(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data))
    temporary.replace(path)


def capacity(device):
    # Linux ETHTOOL_GRXCLSRLCNT returns table size in ethtool_rxnfc.data.
    buffer = ctypes.create_string_buffer(512)
    struct.pack_into("I", buffer, 0, 0x2E)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        fcntl.ioctl(sock, 0x8946, struct.pack("16sP", device.encode(), ctypes.addressof(buffer)))
    return struct.unpack_from("Q", buffer, 8)[0] & 0x7fffffff


def get(endpoint):
    connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=2)
    try:
        token = (ROOT / "viewer").read_text().strip()
        connection.request("GET", "/api/" + endpoint, headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"{endpoint} returned {response.status}")
        return json.load(response)
    finally:
        connection.close()


class Controller:
    def __init__(self, device, src, dst, sport, dport):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", device):
            raise ValueError("invalid device")
        self.device = device
        self.spec = RuleSpec.from_dict({"order": 1, "action": {"type": "drop"}, "match": {
            "src": src + "/32", "dst": dst + "/32", "proto": 17, "src_port": int(sport), "dst_port": int(dport)}})
        if self.spec.match.is_ip6:
            raise ValueError("IPv4 required")
        self.flow = ["flow-type", "udp4", "src-ip", src, "dst-ip", dst, "src-port", sport,
                     "dst-port", dport, "action", "-1", "loc", "0"]
        self.expected = ["Filter: 0", "Rule Type: UDP over IPv4", f"Src IP addr: {src} mask: 0.0.0.0",
                         f"Dest IP addr: {dst} mask: 0.0.0.0", "TOS: 0x0 mask: 0x0",
                         f"Src port: {sport} mask: 0x0", f"Dest port: {dport} mask: 0x0", "Action: Drop"]
        self.owner = {"device": device, "flow": self.flow}

    def tool(self, operation, *args):
        return subprocess.check_output(["/usr/sbin/ethtool", operation, self.device, *args],
                                       text=True, timeout=3, env={"LC_ALL": "C"})

    def table(self):
        text = self.tool("-u")
        if re.search(r"^Total 0 rules$", text, re.M) and "Filter:" not in text:
            return False
        # Do not adopt or delete another operator's entries, even at the reserved location.
        if not OWNER.exists() or json.loads(OWNER.read_text()) != self.owner:
            raise RuntimeError("unowned Flow Director table")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if lines[2:] != self.expected:
            raise RuntimeError("unexpected Flow Director rule, inspect ethtool -u")
        return True

    def request(self):
        rows = get("offload")["rules"]
        if len(rows) != 1 or not rows[0].get("offload_info"):
            return None
        info = rows[0]["offload_info"]
        rules = get("rules")["rules"]
        if len(rules) != 1:
            return None
        rule = rules[0]
        if (rule["rule_index"] != info["rule_index"] or rule["source"] != "manual"
                or rule["match"] != self.spec.match.to_dict() or rule["action"] != self.spec.action.to_dict()):
            return None
        for iface in get("interfaces")["interfaces"]:
            if (iface["sw_if_index"] == info["sw_if_index"] and iface["fastacl_enabled"]
                    and iface["name"] == "host-" + self.device and iface["admin_up"] and iface["link_up"]):
                return {**{k: info[k] for k in ("rule_index", "sw_if_index", "updated_at")},
                        "generation": rule["stats"]["generation"]}
        return None

    def clear(self):
        STATUS.unlink(missing_ok=True)
        if OWNER.exists():
            if self.table():
                self.tool("-N", "delete", "0")
                if self.table():
                    raise RuntimeError("hardware removal was not confirmed")
            OWNER.unlink()

    def sync(self):
        request = self.request()
        active = self.table()
        if request and not active:
            write(OWNER, self.owner)
            self.tool("-N", *self.flow)
            if not self.table():
                raise RuntimeError("offload not confirmed")
        elif not request and (active or OWNER.exists()):
            self.clear()
        # Only an exclusive table containing our one drop makes sideband matches drops.
        stats = self.tool("-S")
        counter = re.search(r"port\.fdir_sb_match:\s*(\d+)", stats)
        if not counter:
            raise RuntimeError("missing sideband match counter")
        values = {"flow_entries": int(bool(request)), "flow_capacity": capacity(self.device),
                  "policy_drops_total": int(counter[1])}
        unicast = re.search(r"port\.rx_unicast:\s*(\d+)", stats)
        if unicast:
            values["rx_unicast_total"] = int(unicast[1])
        write(STATUS, {"request": request, "hardware": {self.device: values}})


def main():
    controller = Controller(*sys.argv[1:])
    if not controller.tool("-i").startswith("driver: i40e\n"):
        raise RuntimeError("i40e required")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        while True:
            controller.sync()
            time.sleep(1)
    finally:
        controller.clear()


if __name__ == "__main__":
    main()
