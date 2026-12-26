#!/usr/bin/env python3
"""Measure what a fleet of agents costs the server.

    python3 tools/load_probe.py --server 127.0.0.1:4001 \
        --psk "$(cat /etc/umbra/agent.psk)" --agents 512

Opens N agent sessions against a running team server (the agent PSK
is required; it is the same secret an implant is built with), drives
each through handshake, check-in and a ping/pong, holds them briefly
as a fleet, and reports the numbers a capacity decision is made
from: wall time, handshake throughput, handshake latency percentiles,
and failures by kind.

Nothing is executed on the "agents" — they are protocol-faithful
clients built from the reference implementation (umbra_cli), so the
load is the server's real handshake + registration + session cost,
not a synthetic TCP spray.  Point it at a staging server: five
hundred and twelve registrations is a fleet.

Exit status is 0 only when every agent completed.  A server that
answers with resource exhaustion (refused handshakes, timeouts) is
the finding, and the report says so in the failure kinds.
"""

from __future__ import annotations

import argparse
import os
import socket
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "operator"))

from umbra_cli import crypto, handshake, netio, wire  # noqa: E402


def one_agent(host: str, port: int, psk: bytes, index: int, hold: float,
              results: list, lock: threading.Lock) -> None:
    started = time.perf_counter()
    phase = "connect"
    try:
        sock = socket.create_connection((host, port), timeout=15)
        stream = netio.Stream(sock, timeout=15)
        phase = "handshake"
        hs_started = time.perf_counter()
        result = handshake.client_handshake(
            stream, psk=psk, role=crypto.ROLE_AGENT,
            ident=f"load-{index}",
            meta={"host": f"load-{index}", "os": "linux", "arch": "x86_64",
                  "user": "probe", "pid": os.getpid(), "ver": "load-probe"},
        )
        hs_seconds = time.perf_counter() - hs_started
        phase = "checkin"
        session = result.session
        meta = {"host": f"load-{index}", "os": "linux", "arch": "x86_64",
                "user": "probe", "pid": os.getpid(), "ver": "load-probe"}
        stream.send_frame(session.encrypt(wire.MsgType.CHECKIN, meta))
        phase = "ping"
        stream.send_frame(session.encrypt(wire.MsgType.PING, {"ts": int(time.time())}))
        # The server answers PING with PONG; a CONFIG or an empty
        # TASK_BATCH may arrive first.  Read until PONG or a small
        # frame budget runs out — either proves the direction works.
        pong = False
        for _ in range(4):
            raw = stream.recv_frame()
            msg_type, _body = session.decrypt(raw)
            if msg_type == wire.MsgType.PONG:
                pong = True
                break
        if not pong:
            raise RuntimeError("no PONG within the frame budget")
        if hold > 0:
            time.sleep(hold)
        with lock:
            results.append((True, hs_seconds, time.perf_counter() - started, ""))
    except Exception as exc:  # noqa: BLE001 - the kind is the report
        kind = f"{phase}: {type(exc).__name__}: {exc}"
        with lock:
            results.append((False, 0.0, time.perf_counter() - started, kind))
    finally:
        try:
            sock.close()
        except Exception:  # noqa: BLE001,S110
            pass


def percentile(values: list, pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    at = min(len(ordered) - 1, int(pct / 100 * len(ordered)))
    return ordered[at]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--server", required=True, help="host:port of the agent listener")
    ap.add_argument("--psk", default=os.environ.get("UMBRA_AGENT_PSK", ""),
                    help="hex agent PSK (or UMBRA_AGENT_PSK)")
    ap.add_argument("--agents", type=int, default=512)
    ap.add_argument("--concurrency", type=int, default=64)
    ap.add_argument("--hold", type=float, default=2.0,
                    help="seconds each agent stays connected after check-in")
    args = ap.parse_args()

    host, sep, port_s = args.server.rpartition(":")
    if not sep:
        ap.error("--server must be host:port")
    port = int(port_s)
    try:
        psk = bytes.fromhex(args.psk)
    except ValueError:
        print("load_probe: --psk is not hex", file=sys.stderr)
        return 2
    if len(psk) != 32:
        print(f"load_probe: the agent PSK is {len(psk)} bytes, want 32", file=sys.stderr)
        return 2

    results: list = []
    lock = threading.Lock()
    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = [pool.submit(one_agent, host, port, psk, i, args.hold, results, lock)
                   for i in range(args.agents)]
        for fut in futures:
            fut.result()
    wall = time.perf_counter() - started

    ok = [r for r in results if r[0]]
    failed = [r for r in results if not r[0]]
    hs = [r[1] for r in ok]
    print(f"agents           {args.agents} ({len(ok)} ok, {len(failed)} failed)")
    print(f"wall time        {wall:.2f}s")
    if ok:
        print(f"throughput       {len(ok) / wall:.1f} agents/s")
        print(f"handshake p50    {statistics.median(hs) * 1000:.1f} ms")
        print(f"handshake p95    {percentile(hs, 95) * 1000:.1f} ms")
        print(f"handshake max    {max(hs) * 1000:.1f} ms")
        print(f"session mean     {statistics.mean(r[2] for r in ok):.2f} s "
              f"(incl. {args.hold}s hold)")
    if failed:
        kinds: dict = {}
        for r in failed:
            kinds[r[3]] = kinds.get(r[3], 0) + 1
        print("failures:")
        for kind, count in sorted(kinds.items(), key=lambda kv: -kv[1]):
            print(f"  {count:>4}  {kind}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
