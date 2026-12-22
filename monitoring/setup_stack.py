# SPDX-License-Identifier: Apache-2.0
import getpass
import json
import os
import secrets
import sys
import time
import urllib.request
from pathlib import Path

from dashboards import dashboards


def setup():
    runtime = Path("runtime")
    runtime.mkdir(mode=0o700, exist_ok=True)
    runtime.chmod(0o700)
    for name in ("inputs", "stats", "dashboards", "prometheus"):
        directory = runtime / name
        directory.mkdir(exist_ok=True)
        directory.chmod(0o755)

    def write(name, text):
        path = runtime / name
        path.write_text(text)
        # Containers run as distinct non-root UIDs and see only their own bind mounts.
        path.chmod(0o644)

    token = os.getenv("SPILLWAY_TOKEN")
    if not token and not (runtime / "prometheus/token").exists():
        token = getpass.getpass("Spillway viewer API token: ").strip()
        if not token:
            raise SystemExit("A viewer token is required")
    if token:
        write("prometheus/token", token.strip())
    if not (runtime / "admin").exists():
        write("admin", secrets.token_urlsafe(30) + "\n")
    if not (runtime / "inputs/config.json").exists():
        interfaces = {d.name: {} for d in Path("/sys/class/net").glob("*") if (d / "device").exists()}
        write("inputs/config.json", json.dumps({"interfaces": interfaces, "cores": {}}, indent=2) + "\n")
    port = int(os.getenv("SPILLWAY_PORT", "8080"))
    if not 1 <= port <= 65535:
        raise SystemExit("Invalid SPILLWAY_PORT")
    write("prometheus/prometheus.yml", f"""global:
  scrape_interval: 30s
  scrape_timeout: 15s
scrape_configs:
  - job_name: spillway
    authorization:
      credentials_file: /etc/prometheus/token
    follow_redirects: false
    static_configs:
      - targets: ['127.0.0.1:{port}']
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: fastacl_rule_.*
        action: drop
  - job_name: collector
    static_configs:
      - targets: ['127.0.0.1:9189']
""")
    for name, dashboard in dashboards().items():
        write(f"dashboards/{name}.json", json.dumps(dashboard, indent=2) + "\n")


def check():
    # First start includes database migrations and the first 30-second scrape.
    deadline = time.monotonic() + 150
    pending = "Grafana or Prometheus"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:3000/api/health", timeout=3) as response:
                ready = json.load(response).get("database") == "ok"
            with urllib.request.urlopen("http://127.0.0.1:9090/api/v1/targets", timeout=3) as response:
                targets = json.load(response)["data"]["activeTargets"]
            healthy = {t["labels"]["job"] for t in targets if t["health"] == "up"}
            missing = {"collector", "spillway"} - healthy
            if ready and not missing:
                return
            pending = ", ".join(sorted(missing)) if ready else "Grafana"
        except OSError:
            pass
        time.sleep(2)
    raise SystemExit(f"Not ready: {pending}. Check docker compose logs and http://127.0.0.1:9090/targets")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    else:
        setup()
