#!/usr/bin/env python3
"""Run verified HTTP/3 through a UDP relay with measured drops and QUIC RTT."""

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
import heapq
import ipaddress
import itertools
import os
from pathlib import Path
import random
import re
import selectors
import socket
import subprocess
import sys
import threading
import time


def relay(front, remote, delay, loss, seed, stop, counters):
    """Give each client a connected upstream socket and delay both directions."""
    randomizer = random.Random(seed)
    pending = []
    sequence = itertools.count()
    upstream = {}
    with selectors.DefaultSelector() as poller, ExitStack() as sockets:
        poller.register(front, selectors.EVENT_READ, None)
        while not stop.is_set():
            now = time.monotonic()
            while pending and pending[0][0] <= now:
                _, _, sender, address, data = heapq.heappop(pending)
                if address is None:
                    sent = sender.send(data)
                else:
                    sent = sender.sendto(data, address)
                if sent != len(data):
                    raise RuntimeError("partial UDP datagram send")
            wait = min(0.05, max(0, pending[0][0] - now)) if pending else 0.05
            for key, _ in poller.select(wait):
                try:
                    data, address = key.fileobj.recvfrom(65535)
                except ConnectionResetError:
                    if key.fileobj is not front:
                        raise
                    # Winsock reports ICMP after a cold client closes its UDP
                    # port while a delayed server datagram is still in flight.
                    counters["closed_client_notifications"] += 1
                    continue
                client = key.data
                direction = "up" if client is None else "down"
                counters[f"{direction}_datagrams"] += 1
                if randomizer.random() < loss:
                    counters[f"{direction}_drops"] += 1
                    continue
                if client is None:
                    sender = upstream.get(address)
                    if sender is None:
                        if len(upstream) == 256:
                            raise RuntimeError("too many distinct client sockets in a round")
                        sender = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                        sender.connect(remote)
                        upstream[address] = sender
                        poller.register(sender, selectors.EVENT_READ, address)
                    target = None
                else:
                    sender, target = front, client
                if len(pending) == 8192:
                    raise RuntimeError("relay queue overflow")
                heapq.heappush(pending, (time.monotonic() + delay, next(sequence), sender, target, data))


def measure(args, remote, scope, mode, workers, delay_ms, loss_pct, repetition):
    counters = Counter()
    errors = []
    stop = threading.Event()
    seed = args.seed + repetition
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as front:
        front.bind(("127.0.0.1", 0))

        def forward():
            try:
                relay(front, remote, delay_ms / 1000, loss_pct / 100, seed, stop, counters)
            except Exception as error:
                errors.append(error)

        thread = threading.Thread(target=forward)
        thread.start()
        env = dict(os.environ,
                   COURIERUST_NETWORK_ROLE="client",
                   COURIERUST_NETWORK_PROTOCOL="h3",
                   COURIERUST_NETWORK_URL=f"https://127.0.0.1:{front.getsockname()[1]}/",
                   COURIERUST_NETWORK_ROOT_DER=str(args.root.resolve()),
                   COURIERUST_NETWORK_MODE=mode,
                   COURIERUST_NETWORK_WORKERS=str(workers),
                   COURIERUST_NETWORK_REQUESTS=str(args.requests),
                   COURIERUST_NETWORK_PAYLOAD=str(args.payload))
        try:
            run = subprocess.run([str(args.binary.resolve())], env=env, stdout=subprocess.PIPE,
                                  text=True, timeout=max(30, 16 * ((args.requests + workers - 1) // workers)))
        except subprocess.TimeoutExpired as error:
            run = None
            print(error, file=sys.stderr, flush=True)
        finally:
            stop.set()
            thread.join()
    row = (f"H3_NETWORK|mode={mode}|workers={workers}|target_requests={args.requests}"
           f"|bytes={args.payload}|status=failed")
    ok = False
    if errors:
        print(f"UDP relay failed: {errors[0]}", file=sys.stderr, flush=True)
    elif run is not None:
        rows = [line for line in run.stdout.splitlines() if line.startswith("H3_NETWORK|")]
        if run.returncode == 0 and len(rows) == 1 and rows[0].endswith("|status=ok"):
            row = rows[0]
            ok = True
        else:
            print(f"HTTP/3 {mode} exited with code {run.returncode}: {run.stdout}", file=sys.stderr, flush=True)
    print(f"{row}|target_scope={scope}|target={remote[0]}:{remote[1]}|repetition={repetition}"
          f"|one_way_delay_ms={delay_ms}|configured_loss_pct={loss_pct}|seed={seed}"
          f"|up_datagrams={counters['up_datagrams']}|up_drops={counters['up_drops']}"
          f"|down_datagrams={counters['down_datagrams']}|down_drops={counters['down_drops']}"
          f"|closed_client_notifications={counters['closed_client_notifications']}", flush=True)
    return ok


@contextmanager
def endpoint(args):
    host = socket.gethostbyname(args.host)
    address = ipaddress.ip_address(host)
    if address.is_unspecified or address.is_multicast:
        raise ValueError("the server address must be unicast and specified")
    if args.local_key is None:
        yield host, args.port
        return
    if not address.is_loopback:
        raise ValueError("--local-key requires a loopback host")
    env = dict(os.environ,
               COURIERUST_NETWORK_ROLE="server",
               COURIERUST_NETWORK_BIND="127.0.0.1:0",
               COURIERUST_NETWORK_HTTP3="1",
               COURIERUST_NETWORK_TLS="1",
               COURIERUST_NETWORK_CERT_DER=str(args.root.resolve()),
               COURIERUST_NETWORK_KEY_DER=str(args.local_key.resolve()),
               COURIERUST_NETWORK_PAYLOAD=str(args.payload),
               COURIERUST_NETWORK_LATENCY_MS="0",
               COURIERUST_NETWORK_THROTTLE_BPS="0",
               COURIERUST_H3_RETRY="1")
    with args.server_log.open("wb") as output:
        peer = subprocess.Popen([str(args.binary.resolve())], env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and peer.poll() is None:
                ready = re.search(rb"status=ready\|bind=127\.0\.0\.1:(\d+)\|protocol=h3\|",
                                  args.server_log.read_bytes())
                if ready:
                    yield "127.0.0.1", int(ready[1])
                    return
                time.sleep(0.05)
            raise RuntimeError(f"HTTP/3 server startup failed, see {args.server_log}")
        finally:
            peer.terminate()
            try:
                peer.wait(timeout=5)
            except subprocess.TimeoutExpired:
                peer.kill()
                peer.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("host", help="IPv4 address or DNS name of the UDP server")
    parser.add_argument("root", type=Path, help="DER trust anchor for the server's 127.0.0.1 identity")
    parser.add_argument("--port", type=int, default=18084)
    parser.add_argument("--payload", type=int, default=1024)
    parser.add_argument("--requests", type=int, default=64)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--seed", type=int, default=4391)
    parser.add_argument("--local-key", type=Path, help="start a local server with this key and the root DER certificate")
    parser.add_argument("--server-log", type=Path, default=Path("h3-network-server.log"))
    parser.add_argument("--smoke", action="store_true", help="run the 0 ms and 10 ms profiles with one worker")
    args = parser.parse_args()
    workers = (1,) if args.smoke else (1, 8, 32)
    if not 1 <= args.port <= 65535 or not max(workers) <= args.requests <= 256:
        parser.error("port must be in 1..65535 and requests in max(workers)..256")
    if args.repetitions <= 0 or args.payload <= 0:
        parser.error("repetitions and payload must be positive")
    profiles = ((0, 0), (10, 0)) if args.smoke else ((0, 0), (10, 0), (25, 0), (0, 0.5), (10, 1))
    failed = False
    with endpoint(args) as remote:
        scope = "loopback" if ipaddress.ip_address(remote[0]).is_loopback else "remote_target"
        for repetition in range(1, args.repetitions + 1):
            for delay_ms, loss_pct in profiles:
                for concurrency in workers:
                    for mode in ("cold", "reuse"):
                        if not measure(args, remote, scope, mode, concurrency, delay_ms, loss_pct, repetition):
                            if args.smoke or (delay_ms == 0 and loss_pct == 0):
                                raise SystemExit(1)
                            failed = True
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
