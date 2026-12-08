"""Bounded TCP echo and connection-churn workload. Uses Python 3.9+ on both peers."""
import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
import math
import socket
import struct
import time
from pathlib import Path


def receive_record(conn):
    data = bytearray()
    while len(data) < 8:
        part = conn.recv(8 - len(data))
        if not part:
            if data:
                raise ConnectionError("incomplete record")
            return None
        data.extend(part)
    return data


def echo(conn):
    with conn:
        conn.settimeout(15)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while (value := receive_record(conn)) is not None:
            conn.sendall(value)


def serve(listener, connections, workers):
    with listener, ThreadPoolExecutor(max_workers=workers) as pool:
        pending = set()
        for _ in range(connections):
            if len(pending) >= 2 * workers:
                finished, pending = wait(pending, return_when=FIRST_COMPLETED)
                for task in finished:
                    task.result()
            conn, _ = listener.accept()
            pending.add(pool.submit(echo, conn))
        for future in pending:
            future.result()


def open_listener(bind, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((bind, port))
        sock.listen(128)
        return sock
    except BaseException:
        sock.close()
        raise


def summary(values):
    ordered = sorted(values)
    return {f"p{p:g}_us": round(ordered[math.ceil(len(values) * p / 100) - 1] / 1000, 3)
            for p in (50, 95, 99, 99.9)}


def run_client(host, port, concurrency, connections, exchanges):
    def session(i):
        durations = []
        started = time.perf_counter_ns()
        with socket.create_connection((host, port), timeout=15) as conn:
            connected = time.perf_counter_ns()
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for sequence in range(exchanges):
                value = struct.pack("!II", i, sequence)
                t0 = time.perf_counter_ns()
                conn.sendall(value)
                if receive_record(conn) != value:
                    raise ConnectionError("echo integrity check failed")
                durations.append(time.perf_counter_ns() - t0)
        return connected - started, durations

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        started = time.perf_counter_ns()
        samples = list(pool.map(session, range(connections)))
        wall = (time.perf_counter_ns() - started) / 1e9
    handshakes = [x for x, _ in samples]
    rtts = [x for _, times in samples for x in times]
    return {"host": host, "port": port, "seconds": wall, "workers": concurrency,
            "completed_connections": connections, "connections_per_second": connections / wall,
            "connect": summary(handshakes), "verified_echoes": len(rtts),
            "echo_rtt": summary(rtts) if rtts else None,
            "method": "closed-loop, nearest-rank percentiles; client scheduling is included"}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=["server", "client", "loopback"])
    cli.add_argument("--host", default="127.0.0.1", help="server bind address or peer IPv4")
    cli.add_argument("--port", type=int, default=5202)
    cli.add_argument("--connections", type=int, default=128)
    cli.add_argument("--exchanges", type=int, default=16, help="zero measures connection churn")
    cli.add_argument("--concurrency", type=int, default=8)
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    if not (1 <= args.connections <= 65536 and 1 <= args.concurrency <= 128 and
            0 <= args.exchanges <= 100000 and args.connections * args.exchanges <= 2_000_000):
        cli.error("choose bounded connection, concurrency and sample counts")
    if args.mode == "server":
        serve(open_listener(args.host, args.port), args.connections, args.concurrency)
        return
    if args.mode == "loopback":
        args.host = "127.0.0.1"
        listener = open_listener(args.host, 0)
        args.port = listener.getsockname()[1]
        with ThreadPoolExecutor(max_workers=1) as pool:
            listener.settimeout(20)
            server = pool.submit(serve, listener, args.connections, args.concurrency)
            result = run_client(args.host, args.port, args.concurrency, args.connections, args.exchanges)
            server.result()
    else:
        result = run_client(args.host, args.port, args.concurrency, args.connections, args.exchanges)
    result["mode"] = args.mode
    text = json.dumps(result, indent=2)
    if args.output:
        with args.output.open("x", encoding="utf-8") as out:
            out.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
