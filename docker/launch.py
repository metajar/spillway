# SPDX-License-Identifier: Apache-2.0
"""Container-only credential checks, readiness and foreground process supervision."""

import http.client
import ipaddress
import itertools
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time

RUN = Path("/run/spillway")
DATA = Path("/var/lib/fastacl")
READY_SECONDS = 60
INTERFACES = Path("/etc/vpp/interfaces.vpp")
NOTHING_SAVED = 3  # exit status of preload
CREDENTIAL_VARS = ("FASTACL_UI_PASS", "FASTACL_UI_PASS_HASH", "FASTACL_UI_SECRET")
WEAK_PASSWORDS = {"fastacl", "password", "password123", "admin", "changeme"}


class StartupError(Exception):
    pass


def check_credentials(args):
    from webui.auth import verify_password

    if args.demo and args.backend == "mock":
        return
    if args.password_hash is not None:
        parts = args.password_hash.split("$")
        try:
            scheme, *params, salt, digest = parts
            if scheme == "scrypt":
                valid = params in ([], ["v2"])
            else:
                valid = scheme == "pbkdf2_sha256" and len(params) == 1 and 100_000 <= int(params[0]) <= 2_000_000
            valid = valid and len(bytes.fromhex(salt)) >= 8 and len(bytes.fromhex(digest)) == 32
        except ValueError:
            valid = False
        if not valid or any(verify_password(word, args.password_hash) for word in WEAK_PASSWORDS):
            raise StartupError("Set FASTACL_UI_PASS_HASH to a supported hash of a strong password.")
    elif not args.password or len(args.password.strip()) < 12 or args.password.casefold() in WEAK_PASSWORDS:
        raise StartupError("Set FASTACL_UI_PASS_HASH or FASTACL_UI_PASS (at least 12 characters) outside mock --demo.")
    if args.secret and len(args.secret.strip()) < 32:
        raise StartupError("Omit FASTACL_UI_SECRET for a random signing key or set at least 32 characters.")

    # Setting a new environment password does not revoke older SQLite credentials.
    db = Path(args.db_path)
    if db.is_file():
        try:
            with sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True) as conn:
                if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone():
                    for (stored,) in conn.execute("SELECT password_hash FROM users"):
                        if any(verify_password(word, stored) for word in WEAK_PASSWORDS):
                            raise StartupError("Revoke the legacy default login in the existing database before starting.")
        except sqlite3.Error as exc:
            raise StartupError(f"Cannot read the database {db} ({exc}). Restore a backup, see webui/README.md.") from exc


def health():
    try:
        host, port = json.loads((RUN / "http.json").read_text())
        conn = http.client.HTTPConnection(host, port, timeout=8)
        try:
            conn.request("GET", "/api/health")
            response = conn.getresponse()
            response.read()  # closing with unread data resets the connection, and the server logs a traceback
            return 0 if response.status == 200 else 1
        finally:
            conn.close()
    except (OSError, ValueError, http.client.HTTPException):
        return 1


def socket_error(path):
    """Why nothing can connect to the Unix socket, or None if something listens on it."""
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(0.2)
            sock.connect(path)
        return None
    except OSError as exc:
        return f"{path}: {exc.strerror or exc}"


class Supervisor:
    def __init__(self):
        self.children = []
        self.stopping = False
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, self.stop)

    def stop(self, _sig, _frame):
        self.stopping = True

    def check(self):
        if self.stopping:
            raise InterruptedError
        for name, proc in self.children:
            status = proc.poll()
            if status is not None:
                raise StartupError(f"{name} exited unexpectedly (status {status}).")

    def start(self, name, cmd, **kwargs):
        self.check()
        print(f"[spillway] Starting {name}", flush=True)
        self.children.append((name, subprocess.Popen(cmd, start_new_session=True, **kwargs)))

    def ready(self, name, cmd, env, seconds, unreachable=lambda: None, **kwargs):
        """Wait until cmd succeeds. An attempt may use all the time left: on a busy host one can take seconds."""
        print(f"[spillway] Waiting up to {seconds}s for {name}", flush=True)
        deadline = time.monotonic() + seconds
        attempt = reason = failure = None
        try:
            while time.monotonic() < deadline:
                self.check()
                if attempt is None:
                    reason = unreachable()
                    if reason is None:
                        attempt = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, **kwargs)
                        reason = failure or "no answer"
                elif attempt.poll() is not None:
                    if attempt.returncode == 0:
                        return
                    output = attempt.communicate()[1].decode(errors="replace").strip()
                    reason = failure = output.splitlines()[-1] if output else f"probe exited with status {attempt.returncode}"
                    attempt = None
                time.sleep(0.1)
        finally:
            if attempt is not None:
                if attempt.poll() is None:
                    attempt.kill()
                    attempt.wait()
                attempt.stderr.close()
        raise StartupError(f"{name} did not become ready within {seconds}s ({reason}).")

    def close(self):
        for _, proc in reversed(self.children):
            self.signal_group(proc, signal.SIGTERM)
        deadline = time.monotonic() + 5
        for _, proc in reversed(self.children):
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                break
        for _, proc in reversed(self.children):
            self.signal_group(proc, signal.SIGKILL)
            proc.wait()

    @staticmethod
    def signal_group(proc, sig):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass


def daemon_options():
    if os.geteuid() != 0:
        return {}
    import grp
    import pwd

    user = pwd.getpwnam("spillway")
    group = grp.getgrnam("vpp").gr_gid
    return {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": [group]}


def vppctl(env, *command, timeout=READY_SECONDS):
    result = subprocess.run(["vppctl", *command], env=env, capture_output=True, text=True, timeout=timeout)
    return result.stdout + result.stderr


# These fail for a rule or IP set that the saved state has already put into VPP.
MAY_BE_SAVED = re.compile(r"\s*fastacl\s+(rule\s+add|ipset\s+create)\s")


def configure_interfaces(env, rules_loaded):
    """Run the operator's VPP commands before the web UI starts: it re-applies saved toggles only once, by name."""
    if not INTERFACES.is_file():
        return
    print(f"[spillway] Running {INTERFACES}", flush=True)
    if not rules_loaded:
        run_file(env, INTERFACES)
        return
    # VPP skips the commands after a failed one, so those which may fail get a file each.
    part = RUN / "interfaces.vpp"
    commands = re.findall(r"(?:[^\n]*\\\n)*(?:[^\n]+\n?|\n)", INTERFACES.read_text())  # a backslash continues a line
    for may_be_saved, group in itertools.groupby(commands, lambda command: bool(MAY_BE_SAVED.match(command))):
        for text in group if may_be_saved else ["".join(group)]:
            part.write_text(text)
            try:
                run_file(env, part)
            except StartupError:
                if not may_be_saved:
                    raise
                # exec does not say why. The saved rules are in VPP, and the web UI removes all others.
                print(f"[spillway] Not applied, since it is saved already or wrong: {text.strip()}", flush=True)


def run_file(env, path):
    output = vppctl(env, "exec", str(path)).strip()
    # vppctl exits with 0 even if a command fails, and VPP skips the commands after it.
    if re.search(r"^(exec|connect):", output, re.M):
        raise StartupError(f"{INTERFACES}: {output}")


def preload(sup, args, env, **kwargs):
    """Put the saved rules into VPP while it has no interfaces, so that nothing passes unfiltered.

    Returns whether there were any. Raises StartupError if they could not be loaded.
    """
    print("[spillway] Loading the saved rules", flush=True)
    # No deadline: a large rule set takes long, and until it is loaded no traffic may pass.
    loader = subprocess.Popen([sys.executable, __file__, "preload", args.api_socket, args.api_json or "", args.db_path],
                              env=env, start_new_session=True, **kwargs)
    try:
        while loader.poll() is None:
            sup.check()
            time.sleep(0.05)
    finally:
        if loader.poll() is None:
            loader.send_signal(signal.SIGINT)  # it removes its copy of the database
            try:
                loader.wait(timeout=2)
            except subprocess.TimeoutExpired:
                loader.kill()
                loader.wait()
    if loader.returncode not in (0, NOTHING_SAVED):
        raise StartupError("the saved rules could not be loaded")
    return loader.returncode == 0


def launch(mode, argv):
    # Not at the top: the health check and the readiness probe also run this file and must stay cheap.
    from webui.__main__ import build_parser

    for name in CREDENTIAL_VARS:
        if os.environ.get(name) == "":
            os.environ.pop(name)
    args = build_parser().parse_args(argv)
    ui = [sys.executable, "-m", "webui"]
    if args.hash_password is not None:
        os.execv(sys.executable, ui + argv)

    sup = Supervisor()
    check_interfaces_at = math.inf
    try:
        check_credentials(args)
        if not 1 <= args.port <= 65535:
            raise StartupError("Set a fixed container HTTP port in the range 1–65535.")
        (RUN / "http.json").write_text(json.dumps(({
            "": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1",
        }.get(args.host, args.host), args.port)))

        ui_user = daemon_options()
        daemon_env = {k: v for k, v in os.environ.items() if k not in CREDENTIAL_VARS}
        if ui_user and Path(args.db_path).parent == DATA:
            # Existing named volumes from root-running images may contain a root-owned DB.
            for path in (DATA, *(Path(args.db_path + ext) for ext in ("", "-wal", "-shm", "-journal"))):
                if path.exists():
                    os.chown(path, ui_user["user"], ui_user["group"], follow_symlinks=False)

        gobgp = "managed" if args.gobgp_managed else args.gobgp_mode
        if mode == "all-in-one" and gobgp != "mock" and not (gobgp == "auto" and args.backend == "mock"):
            configured = os.environ.get("FASTACL_GOBGP_CONF")
            default = Path("/etc/gobgp/gobgpd.toml")
            conf = Path(configured) if configured else default if default.is_file() else RUN / "gobgpd.toml"
            if not conf.is_file() or conf == RUN / "gobgpd.toml":
                conf.parent.mkdir(parents=True, exist_ok=True)
                router_id = ipaddress.IPv4Address(args.gobgp_router_id)
                listen_port = args.gobgp_listen_port if args.gobgp_listen_port is not None else 179
                conf.write_text(f'[global.config]\n  as = {args.gobgp_asn}\n  router-id = "{router_id}"\n  port = {listen_port}\n')
            host = f"[{args.gobgp_host}]" if ":" in args.gobgp_host else args.gobgp_host
            # gobgpd answers RPC before it reads its configuration, and sends READY=1 once that is applied.
            notify_path = RUN / "gobgpd.notify"
            notify_path.unlink(missing_ok=True)
            notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
            notify.bind(str(notify_path))
            if ui_user:
                os.chown(notify_path, ui_user["user"], ui_user["group"])

            def not_configured():
                try:
                    notify.recv(64, socket.MSG_PEEK)
                except BlockingIOError:
                    return "configuration not loaded"

            sup.start("gobgpd", ["gobgpd", "--sdnotify", "-f", str(conf), "--api-hosts", f"{host}:{args.gobgp_port}"],
                      env={**daemon_env, "NOTIFY_SOCKET": str(notify_path)}, **ui_user)
            sup.ready("GoBGP RPC", ["gobgp", "-u", args.gobgp_host, "-p", str(args.gobgp_port), "global"],
                      daemon_env, READY_SECONDS, not_configured)
            # The container owns the daemon even when the UI was asked to manage it.
            os.environ["FASTACL_GOBGP_MANAGED"] = "false"
            argv = [arg for arg in argv if arg != "--gobgp-managed"] + ["--gobgp-mode", "live"]

        if args.backend == "vpp":
            if mode == "all-in-one" and socket_error(args.api_socket):
                conf = os.environ.get("FASTACL_VPP_CONF") or "/etc/vpp/startup.conf"
                if os.environ.get("FASTACL_VPP_CONF") and re.search(r"^\s*api-trace\s*\{[^}]*\bon\b", re.sub(r"#.*", "", Path(conf).read_text()), re.M):
                    print("[spillway] warning: api-trace is on in FASTACL_VPP_CONF; VPP keeps every API message in the main heap and rule batches will exhaust it", file=sys.stderr, flush=True)
                sup.start("VPP", ["vpp", "-c", conf], env=daemon_env)
            sup.ready("VPP API socket", [sys.executable, __file__, "vpp-probe", args.api_socket, args.api_json or ""],
                      daemon_env, READY_SECONDS, lambda: socket_error(args.api_socket), **ui_user)
            if any(name == "VPP" for name, _ in sup.children):
                try:
                    loaded = INTERFACES.is_file() and args.auto_restore and preload(sup, args, daemon_env, **ui_user)
                except StartupError as exc:
                    sup.check()  # VPP itself may be gone
                    os.environ["SPILLWAY_INTERFACES_HELD"] = "1"
                    print(f"[spillway] warning: {exc}, so {INTERFACES} is not run and no traffic passes; "
                          "correct the saved state in the web UI, then restart the container",
                          file=sys.stderr, flush=True)
                else:
                    configure_interfaces(daemon_env, loaded)
                    check_interfaces_at = time.monotonic() + 10

        sup.start("Spillway Web UI", ui + argv, **ui_user)
        while True:
            sup.check()
            if time.monotonic() > check_interfaces_at:
                check_interfaces_at = math.inf
                try:
                    interfaces = vppctl(daemon_env, "show", "interface", timeout=3)
                except subprocess.TimeoutExpired:
                    interfaces = ""  # only a hint: a slow answer must not stop the container
                if set(re.findall(r"^(\S+) +\d+ ", interfaces, re.M)) == {"local0"}:
                    print("[spillway] warning: VPP has no network interface, so nothing is filtered; "
                          "see Attach network interfaces in the quickstart", file=sys.stderr, flush=True)
            time.sleep(0.1)
    except InterruptedError:
        return 0
    except (StartupError, OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        print(f"[spillway] {exc}", file=sys.stderr)
        return 1
    finally:
        sup.close()


if __name__ == "__main__":
    mode, *argv = sys.argv[1:]
    if mode == "health":
        sys.exit(health())
    if mode == "vpp-probe":
        from webui.backend import VPPBackend

        backend = VPPBackend(api_socket=argv[0], api_json=argv[1] or None, client_name="spillway-readiness")
        backend.close()
        sys.exit(0)
    if mode == "preload":
        from webui.__main__ import preload_saved_state
        from webui.backend import VPPBackend

        backend = VPPBackend(api_socket=argv[0], api_json=argv[1] or None, client_name="spillway-preload")
        try:
            loaded = preload_saved_state(backend, argv[2])
        except Exception as exc:
            sys.exit(f"[spillway] Loading the saved rules failed ({type(exc).__name__}: {exc})")
        finally:
            backend.close()
        sys.exit(0 if loaded else NOTHING_SAVED)
    sys.exit(launch(mode, argv))
