# SPDX-License-Identifier: Apache-2.0
"""Start VPP with every startup.conf the documentation prints.

Run it in the integration test image, which builds the plugin first:

  docker run --rm -v "$PWD:/src:ro" fastacl-vpp-test:2510 python3 /src/docker/startup_conf_test.py
"""

import html
import os
from pathlib import Path
import re
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parent.parent
DOCS = ("README.md", "pubhtml/docs/quickstart.html", "pubhtml/docs/reference.html", "pubhtml/index.html")
# What no test container has: the documented directory, 32 cores, 24 GB, huge pages and the NIC.
SUBSTITUTIONS = (
    (r"(path) \S+/lib/vpp_plugins", rf"\1 {os.environ['FASTACL_PLUGIN_PATH']}"),
    (r"main-heap-size 12G\s+main-heap-page-size 2M", "main-heap-size 1G"),
    (r"statseg \{ size 12G \}", "statseg { size 256M }"),
    (r"buffers-per-numa 2097152", "buffers-per-numa 16384"),
    (r"corelist-workers 1-31", "corelist-workers 1"),
    (r"dpdk \{( no-pci)?", "dpdk { no-hugetlb no-pci vdev net_null0"),
    (r"dev 0000:81:00.0 \{(?:[^{}]|\{[^{}]*\})*\}", ""),
)


def printed_configs():
    for name in DOCS:
        text = (REPO / name).read_text()
        pattern = r"^```\w*\n(.*?)^```" if name.endswith(".md") else r"<pre[^>]*>(.*?)</pre>"
        for block in re.findall(pattern, text, re.S | re.M):
            block = html.unescape(block)
            if re.match(r"(plugins|fastacl|memory)\s*\{", block):
                yield name, block


def vppctl(command):
    return subprocess.run(["vppctl", *command.split()], capture_output=True, text=True).stdout


def check(config):
    for pattern, replacement in SUBSTITUTIONS:
        config = re.sub(pattern, replacement, config)
    if "dpdk {" not in config:
        config += "\ndpdk { no-hugetlb no-pci }\n"
    # The packaged file has the unix, api-segment and socksvr stanzas. Without api-trace, as documented.
    packaged = re.sub(r"^api-trace\s*\{.*?^\}", "", Path("/etc/vpp/startup.conf").read_text(), flags=re.S | re.M)
    if not re.search(r"^\s*(add-)?path ", config, re.M):
        config = f"plugins {{ add-path {os.environ['FASTACL_PLUGIN_PATH']} }}\n{config}"
    Path("/tmp/startup.conf").write_text(f"{packaged}\n{config}")
    with open("/tmp/vpp.out", "w+") as out:
        vpp = subprocess.Popen(["vpp", "-c", "/tmp/startup.conf"], stdout=out, stderr=out)
        try:
            deadline = time.monotonic() + 60
            while not (plugins := set(re.findall(r"(\w+_plugin\.so)", vppctl("show plugins")))):
                if vpp.poll() is not None or time.monotonic() > deadline:
                    out.seek(0)
                    return f"VPP did not start:\n{out.read()[-1000:]}"
                time.sleep(0.5)
            missing = {"fastacl_plugin.so", "dpdk_plugin.so", "ping_plugin.so", "af_packet_plugin.so"} - plugins
            if missing:
                return f"{len(plugins)} plugins loaded, not {', '.join(sorted(missing))}"
            print(f"  ok, {len(plugins)} plugins", flush=True)
        finally:
            vpp.terminate()
            vpp.wait()


def main():
    version = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "vpp"], text=True)
    subprocess.run(["apt-get", "update", "-qq"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["apt-get", "install", "-y", "-qq", f"vpp-plugin-dpdk={version}"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    Path("/var/log/vpp").mkdir(exist_ok=True)
    configs = list(printed_configs())
    if {name for name, _ in configs} != set(DOCS):
        sys.exit("a documentation file prints no startup.conf any more; update DOCS")
    failed = False
    for name, config in configs:
        # DPDK without a stanza takes every NIC of the host that is down.
        if "plugins {" in config and not re.search(r"^dpdk \{( no-pci \}|.*^  dev )", config, re.M | re.S):
            failed = True
            print(f"{name}: FAILED: the configuration loads plugins without a safe dpdk stanza")
        print(f"{name}: {config.split('{')[0].strip()} ... ({len(config.splitlines())} lines)", flush=True)
        if error := check(config):
            failed = True
            print(f"  FAILED: {error}")
    sys.exit(failed)


if __name__ == "__main__":
    main()
