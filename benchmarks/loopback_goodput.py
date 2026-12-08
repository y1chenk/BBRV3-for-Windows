"""Measure receiver-verified TCP goodput for one or more flows on IPv4 loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import random
import socket
import struct
from threading import Barrier
from time import perf_counter_ns


BLOCK = 64 * 1024
TIMEOUT = 15


def send_stream(conn, ready, block_count, flow):
    payload = bytearray(random.Random(flow).randbytes(BLOCK))
    sent = hashlib.sha256()
    ready.wait()
    for sequence in range(block_count):
        struct.pack_into("!Q", payload, 0, sequence)
        conn.sendall(payload)
        sent.update(payload)
    conn.shutdown(socket.SHUT_WR)
    return sent.hexdigest()


def receive_stream(conn, ready, expected_bytes):
    payload = memoryview(bytearray(BLOCK))
    received = hashlib.sha256()
    size = 0
    ready.wait()
    while count := conn.recv_into(payload):
        size += count
        if size > expected_bytes:
            raise ConnectionError("more bytes received than the workload requested")
        received.update(payload[:count])
    ended = perf_counter_ns()
    if size != expected_bytes:
        raise ConnectionError(f"received {size} of {expected_bytes} bytes")
    return size, received.hexdigest(), ended


def measure(flows, mib_per_flow):
    started = 0

    def start_clock():
        nonlocal started
        started = perf_counter_ns()

    # Connect every pair before releasing a single start barrier for senders and receivers.
    ready = Barrier(2 * flows, action=start_clock, timeout=TIMEOUT)
    requested = mib_per_flow << 20
    with ExitStack() as sockets:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(flows)
            listener.settimeout(TIMEOUT)
            pairs = []
            for _ in range(flows):
                client = sockets.enter_context(socket.create_connection(listener.getsockname(), timeout=TIMEOUT))
                peer, _ = listener.accept()
                peer = sockets.enter_context(peer)
                peer.settimeout(TIMEOUT)
                pairs.append((client, peer))

        with ThreadPoolExecutor(max_workers=2 * flows) as pool:
            readers = [pool.submit(receive_stream, peer, ready, requested) for _, peer in pairs]
            writers = [pool.submit(send_stream, client, ready, requested // BLOCK, flow)
                       for flow, (client, _) in enumerate(pairs)]
            sent = [task.result() for task in writers]
            received = [task.result() for task in readers]

    streams = []
    for flow, (digest, (size, verified, ended)) in enumerate(zip(sent, received)):
        if digest != verified:
            raise ConnectionError(f"flow {flow + 1} failed SHA-256 verification")
        seconds = (ended - started) / 1e9
        streams.append({"flow": flow + 1, "received_bytes": size, "elapsed_s": seconds,
                        "goodput_bps": size * 8 / seconds, "sha256": verified})
    elapsed = max(stream["elapsed_s"] for stream in streams)
    size = sum(stream["received_bytes"] for stream in streams)
    return {"flows": flows, "received_bytes": size, "elapsed_s": elapsed,
            "receiver_goodput_bps": size * 8 / elapsed, "streams": streams}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--flows", type=int, nargs="+", default=[1, 16])
    cli.add_argument("--mib-per-flow", type=int, default=8)
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    if len(args.flows) > 8 or any(not 1 <= count <= 64 for count in args.flows):
        cli.error("choose up to eight trial sizes of 1 to 64 flows")
    if not 1 <= args.mib_per_flow <= 256 or sum(args.flows) * args.mib_per_flow > 4096:
        cli.error("choose 1 to 256 MiB per flow and at most 4 GiB per run")
    result = {
        "scope": "IPv4 loopback and application SHA-256, with no relay or NIC measurements",
        "controller_verified": False,
        "mib_per_flow": args.mib_per_flow,
        "trials": [measure(flows, args.mib_per_flow) for flows in args.flows],
    }
    report = json.dumps(result, indent=2)
    if args.output:
        with args.output.open("x", encoding="utf-8") as out:
            out.write(report + "\n")
    print(report)


if __name__ == "__main__":
    main()
