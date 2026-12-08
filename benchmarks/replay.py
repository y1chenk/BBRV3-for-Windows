"""Compare optimized builds of the same IPv4/TCP workload. Requires Windows and Rust."""
import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
from pathlib import Path


TARGET = "x86_64-pc-windows-msvc"
HERE = Path(__file__).resolve().parent


def build(source, work, label):
    directory = work / label
    directory.mkdir()
    # Copy the lockfile so the same versions as that revision are used.
    shutil.copy(source / "Cargo.lock", directory / "Cargo.lock")
    manifest = directory / "Cargo.toml"
    manifest.write_text(
        '[package]\nname = "relay-packet-replay"\nversion = "0.0.0"\nedition = "2024"\n'
        '[[bin]]\nname = "replay"\npath = ' + json.dumps((HERE / "replay.rs").as_posix()) +
        '\n[dependencies]\nbbr3-edge-relay = { path = ' + json.dumps(source.as_posix()) + ' }\n',
        encoding="utf-8",
    )
    target = directory / "target"
    subprocess.run(["cargo", "build", "--offline", "--manifest-path", str(manifest),
                    "--target", TARGET, "--release", "--target-dir", str(target)], check=True)
    output = target / TARGET / "release"
    # The vendored build emits the DLL to OUT_DIR on some Cargo versions.
    env = os.environ.copy()
    dll_paths = [str(path.parent) for path in output.glob("build/**/WinDivert.dll")]
    env["PATH"] = os.pathsep.join([str(output), *dll_paths, env["PATH"]])
    return output / "replay.exe", env


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--after", type=Path, default=HERE.parent)
    parser.add_argument("--rounds", type=int, default=4096)
    parser.add_argument("--repetitions", type=int, default=7)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.rounds < 1 or args.repetitions < 1:
        parser.error("rounds and repetitions must be positive")
    sources = {"after": args.after.resolve()}
    if args.before:
        sources = {"before": args.before.resolve(), **sources}
    with tempfile.TemporaryDirectory(prefix="relay-packet-replay-") as work:
        builds = {k: build(v, Path(work), k) for k, v in sources.items()}
        samples = {k: [] for k in builds}
        for trial in range(args.repetitions + 1):
            # First pass is warm-up. Alternate order for paired observations.
            for k in (list(builds) if trial % 2 else list(reversed(builds))):
                exe, env = builds[k]
                sample = json.loads(subprocess.check_output([exe, str(args.rounds)], env=env))
                if trial:
                    samples[k].append(sample)
        signatures = {(s["operations"], s["check"]) for group in samples.values() for s in group}
        if len(signatures) != 1:
            raise RuntimeError("workloads differed across runs")
        result = {"scope": "single-thread in-memory IPv4/TCP parse, validate, rewrite and checksum",
                  "windows": platform.version(), "rustc": subprocess.check_output(["rustc", "-Vv"], text=True).strip(),
                  "rounds": args.rounds, "repetitions": args.repetitions, "samples": samples,
                  "medians": {k: {"ns_per_packet": statistics.median(s["wall_ns"] / s["operations"] for s in group),
                                  "cycles_per_packet": statistics.median(s["thread_cycles"] / s["operations"] for s in group),
                                  "allocation_calls": statistics.median(s["allocation_calls"] for s in group)}
                              for k, group in samples.items()}}
        with args.output.open("x", encoding="utf-8") as out:
            json.dump(result, out, indent=2)
        print(json.dumps(result["medians"], indent=2))


if __name__ == "__main__":
    main()
