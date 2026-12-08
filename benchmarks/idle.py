"""Sample one Windows relay executable with a private empty allowlist and loopback HTTP port."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.request import build_opener, ProxyHandler


def snapshot(handle):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_times = kernel.GetProcessTimes
    get_times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    cycles = ctypes.c_ulonglong()
    query_cycles = kernel.QueryProcessCycleTime
    query_cycles.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulonglong)]
    values = [wintypes.FILETIME() for _ in range(4)]
    if not get_times(handle, *(ctypes.byref(v) for v in values)) or not query_cycles(handle, ctypes.byref(cycles)):
        raise ctypes.WinError(ctypes.get_last_error())
    cpu_ticks = sum((v.dwHighDateTime << 32) | v.dwLowDateTime for v in values[2:])
    return cpu_ticks, cycles.value


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--exe", type=Path, required=True)
    cli.add_argument("--seconds", type=int, default=30)
    cli.add_argument("--output", type=Path, required=True)
    cli.add_argument("--dll-dir", type=Path, help="location of the matching WinDivert.dll")
    args = cli.parse_args()
    if args.seconds < 1:
        cli.error("duration must be positive")
    exe = args.exe.resolve(strict=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="relay-idle-") as private:
        config = Path(private) / "empty.toml"
        config.write_text(f'target_ips = []\n[telemetry]\nlisten = "127.0.0.1:{port}"\n', encoding="utf-8")
        env = os.environ.copy()
        if args.dll_dir:
            env["PATH"] = str(args.dll_dir.resolve(strict=True)) + os.pathsep + env["PATH"]
        with subprocess.Popen([exe, "--config", config, "run"], cwd=private, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              creationflags=subprocess.CREATE_NO_WINDOW) as relay:
            try:
                opener = build_opener(ProxyHandler({}))
                deadline = time.monotonic() + 20
                while True:
                    if relay.poll() is not None:
                        raise RuntimeError(f"relay exited {relay.returncode}: {relay.stderr.read()!r}")
                    try:
                        with opener.open(f"http://127.0.0.1:{port}/metrics", timeout=1) as reply:
                            state = json.load(reply)
                        if state["targets"] or state["flows"]:
                            raise RuntimeError("private endpoint was not idle")
                        break
                    except URLError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.1)
                time.sleep(1)
                start = time.perf_counter()
                before, cycles = snapshot(int(relay._handle))
                time.sleep(args.seconds)
                after, end_cycles = snapshot(int(relay._handle))
                elapsed = time.perf_counter() - start
                if relay.poll() is not None:
                    raise RuntimeError("relay exited during the idle interval")
            finally:
                # This process was started with zero targets and lives only for this test.
                relay.terminate()
                relay.wait(timeout=10)
    sec_cpu = (after - before) / 10_000_000
    result = {"exe_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
              "duration_s": elapsed, "cpu_s": sec_cpu, "cycles": end_cycles - cycles,
              "percent_of_one_logical_cpu": 100 * sec_cpu / elapsed, "flows": 0, "targets": 0,
              "scope": "whole process, including telemetry and configuration reload"}
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
