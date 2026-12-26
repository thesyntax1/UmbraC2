#!/usr/bin/env python3
"""The real loop, as a check: Go server + Rust beacon + this client.

    python3 tools/e2e_probe.py --beacon build/beacon/umbra-beacon \
        --server-config /tmp/e2e/server.json

Boots the team server (a subprocess of the Go binary named by
--server-bin, default: `umbra-server` on PATH or ./build/umbra-server),
launches the Rust beacon against it, waits for the check-in, then
drives real tasks through the operator protocol — shell echo, sysinfo
— and asserts the output the beacon executed comes back.  Finishes by
asking the beacon to exit and checking that it does.

This is the difference between a framework and a demonstration: the
mock server in tools/mock_server.py can say the protocol works; this
probe proves the two implementations that ship — the Go server and
the Rust beacon — actually speak it to each other, on a machine with
no mocks in the loop.  CI runs it as the `e2e` job.

Exit status is 0 only when every step passed.  On failure the beacon
log tail and the server log tail are printed: in a loop this short,
the logs are the diagnosis.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "operator"))

from umbra_cli.client import OperatorClient  # noqa: E402

MARKER = "UMBRA-E2E-MARKER"


def wait_for_agent(client: OperatorClient, agent_id: str, deadline: float) -> bool:
    while time.time() < deadline:
        try:
            res = client.rpc("agents.list", {})
            if res.ok:
                agents = res.data.get("agents", []) or []
                for agent in agents:
                    if isinstance(agent, dict) and agent.get("id") == agent_id:
                        return True
        except Exception:  # noqa: BLE001 - the server may still be booting
            pass
        time.sleep(0.5)
    return False


def wait_task(client: OperatorClient, task_id: str, deadline: float,
              beacon=None) -> dict:
    last: dict = {}
    while time.time() < deadline:
        if beacon is not None and beacon.poll() is not None:
            raise RuntimeError(
                f"the beacon process exited (code {beacon.poll()}) "
                "before the task finished")
        last = client.task(task_id)
        if last.get("state") in ("done", "failed", "cancelled"):
            return last
        time.sleep(0.5)
    snap = proc_snapshot(beacon.pid) if beacon is not None else ""
    raise TimeoutError(
        f"task {task_id} never finished (last state {last.get('state')!r}); {snap}")


def proc_snapshot(pid: int) -> str:
    # One line that says what the beacon is doing when the probe gives
    # up: sleeping, running, or blocked in the kernel.
    try:
        lines = {}
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                key, _, rest = line.partition(":")
                lines[key] = rest.strip()
        parts = [f"state={lines.get('State', '?')}"]
        for key in ("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
            if key in lines:
                parts.append(f"{key}={lines[key]}")
        try:
            with open(f"/proc/{pid}/wchan") as fh:
                parts.append(f"wchan={fh.read().strip()}")
        except OSError:
            pass
        return "beacon " + " ".join(parts)
    except OSError:
        return "beacon pid gone"


def task_output(task: dict):
    if "out" in task:
        return task["out"]
    return task.get("output")


def as_text(output) -> str:
    if isinstance(output, bytes):
        return output.decode("utf-8", "replace")
    return str(output or "")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--server-bin", default="",
                    help="umbra-server binary (default: ./build/umbra-server, else PATH)")
    ap.add_argument("--beacon", required=True, help="path to the built Rust beacon")
    ap.add_argument("--config-out", default="", help="where to write the server config")
    ap.add_argument("--keep", action="store_true", help="keep the temp state directory")
    args = ap.parse_args()

    server_bin = args.server_bin
    if not server_bin:
        candidate = os.path.join("build", "umbra-server")
        server_bin = candidate if os.path.exists(candidate) else "umbra-server"
    if not os.path.exists(args.beacon):
        print(f"e2e: beacon not found: {args.beacon}", file=sys.stderr)
        return 2

    workdir = tempfile.mkdtemp(prefix="umbra-e2e-")
    agent_port, operator_port = 14001, 14002
    psk = secrets.token_hex(32)
    token = secrets.token_hex(32)
    config = {
        "agent_listen": f"127.0.0.1:{agent_port}",
        "operator_listen": f"127.0.0.1:{operator_port}",
        "http_listen": "",
        "dashboard_listen": "",
        "psk_file": "",
        "agent_psk_env": "UMBRA_AGENT_PSK",
        "operator_token_env": ["UMBRA_OPERATOR_TOKENS"],
        "data_file": os.path.join(workdir, "state.json"),
        "audit_file": os.path.join(workdir, "audit.jsonl"),
        "log_level": "info",
        # The server's cadence is what the beacon sleeps on between
        # check-ins; at the default minute the probe would wait out
        # the very thing it is measuring.
        "beacon": {"sleep": 2, "jitter": 10},
    }
    config_path = args.config_out or os.path.join(workdir, "server.json")
    with open(config_path, "w") as fh:
        json.dump(config, fh, indent=2)

    env = dict(os.environ)
    env["UMBRA_AGENT_PSK"] = psk
    env["UMBRA_OPERATOR_TOKENS"] = f"e2e:admin:{token}"

    server_log = open(os.path.join(workdir, "server.log"), "w+")
    beacon_log = open(os.path.join(workdir, "beacon.log"), "w+")
    server = subprocess.Popen([server_bin, "-config", config_path],
                              stdout=server_log, stderr=subprocess.STDOUT, env=env)
    beacon = None
    client = None
    failed = ""
    try:
        time.sleep(1.5)
        if server.poll() is not None:
            raise RuntimeError(f"the server exited immediately (code {server.returncode})")
        beacon_env = dict(env)
        beacon_env["UMBRA_VERBOSE"] = "1"
        beacon = subprocess.Popen(
            [args.beacon, "--server", f"127.0.0.1:{agent_port}", "--psk", psk,
             "--agent-id", "e2e-agent", "--sleep", "2"],
            stdout=beacon_log, stderr=subprocess.STDOUT, env=beacon_env)
        client = OperatorClient(f"127.0.0.1:{operator_port}", token, "e2e", timeout=20)
        # The server may still be coming up; a refused first connect is
        # not a verdict, so retry briefly instead of failing on boot lag.
        connect_deadline = time.time() + 20
        while True:
            try:
                client.connect()
                break
            except Exception:
                if time.time() >= connect_deadline:
                    raise
                time.sleep(0.5)
        print("e2e: beacon launched, waiting for its check-in...")
        if not wait_for_agent(client, "e2e-agent", time.time() + 45):
            raise RuntimeError("the beacon never checked in (not in agents.list after 45s)")
        print("e2e: agent checked in; running shell echo")
        task_id = client.submit("e2e-agent", "shell", {"cmd": f"echo {MARKER}"})
        done = wait_task(client, task_id, time.time() + 60, beacon)
        if done.get("state") != "done":
            raise RuntimeError(f"shell task ended {done.get('state')}: {done.get('err')}")
        if MARKER not in as_text(task_output(done)):
            raise RuntimeError(f"shell output does not carry the marker: {as_text(done.get('output'))!r}")
        print("e2e: shell output verified")

        print("e2e: running sysinfo")
        task_id = client.submit("e2e-agent", "sysinfo", {})
        done = wait_task(client, task_id, time.time() + 45, beacon)
        if done.get("state") != "done" or not as_text(task_output(done)).strip():
            raise RuntimeError(f"sysinfo ended {done.get('state')} with no output")
        print(f"e2e: sysinfo verified ({len(as_text(done.get('output')))} bytes)")

        print("e2e: asking the beacon to exit")
        client.submit("e2e-agent", "exit", {})
        try:
            beacon.wait(timeout=30)
        except subprocess.TimeoutExpired:
            raise RuntimeError("the beacon did not exit after the exit task")
        print("e2e: PASS — real server, real beacon, real tasks")
        return 0
    except Exception as exc:  # noqa: BLE001 - report, then diagnose from logs
        failed = str(exc)
        print(f"e2e: FAIL: {failed}", file=sys.stderr)
        # One annotation a CI reader can actually see without the log blob.
        print(f"::error::e2e FAIL: {failed}")
        return 1
    finally:
        for proc in (beacon, server):
            if proc is not None and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001,S110
                pass
        if failed or not args.keep:
            try:
                beacon_log.seek(0)
                beacon_tail = beacon_log.readlines()[-20:]
                server_log.seek(0)
                story = [line for line in server_log.readlines()
                         if any(k in line for k in
                                ("handshake", "refused", "closed", "queued",
                                 "agent", "task", "WARN", "ERROR"))]
                server_tail = story[-10:]
                print("--- beacon log (tail) ---")
                print("".join(beacon_tail))
                print("--- server log (story) ---")
                print("".join(server_tail))
                shown = ["beacon: " + line.rstrip() for line in beacon_tail]
                shown += ["server: " + line.strip() for line in server_tail]
                print("::error::e2e log tail " + " | ".join(shown)[:2800])
            except Exception:  # noqa: BLE001,S110
                pass
        server_log.close()
        beacon_log.close()
        if not args.keep and not failed:
            import shutil
            shutil.rmtree(workdir, ignore_errors=True)
        elif not args.keep:
            print(f"e2e: state kept at {workdir}")


if __name__ == "__main__":
    raise SystemExit(main())
