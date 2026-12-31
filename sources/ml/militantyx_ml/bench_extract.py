"""E8 extractor throughput / memory benchmark (synthetic workload unless --pcap is given)."""

import argparse
import hashlib
import json
import os
import platform
import random
import re
import resource
import shutil
import statistics
import struct
import subprocess
import sys
import time
from pathlib import Path

from militantyx_ml.synthetic_pcap import eth_ipv4

WINDOW_SECONDS = 60
MIN_WINDOWS = 30
TIME_BIN = "/usr/bin/time"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def generate_pcap(path, packets, hosts, seed=1):
    """Stream-write a classic PCAP of interleaved TCP/UDP conversations.

    Workstations 10.0.0.1..hosts talk to a pool of external hosts. Timestamps are
    monotonic and span MIN_WINDOWS+ windows of 60 s.
    """
    rng = random.Random(seed)
    hosts = max(1, min(hosts, 250))
    externals = [f"198.51.{100 + i // 250}.{1 + i % 250}" for i in range(400)]
    span_us = (MIN_WINDOWS + 2) * WINDOW_SECONDS * 1_000_000
    step_us = max(1, span_us // max(1, packets))
    base_sec = 1_700_000_000
    pool_size = 400
    pool = []

    def new_conv():
        host = f"10.0.0.{1 + rng.randrange(hosts)}"
        peer = rng.choice(externals)
        tcp = rng.random() < 0.8
        return {
            "host": host,
            "peer": peer,
            "proto": 6 if tcp else 17,
            "sport": rng.randint(1024, 65000),
            "dport": rng.choice((443, 443, 80, 22, 8080) if tcp else (53, 123, 443)),
            "left": rng.randint(4, 60),
        }

    pool = [new_conv() for _ in range(pool_size)]
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        buf = []
        for i in range(packets):
            idx = rng.randrange(pool_size)
            conv = pool[idx]
            outbound = rng.random() < 0.45
            if outbound:
                size = rng.choice((60, 66, 74, 120, 300, 576))
                frame = eth_ipv4(
                    conv["host"], conv["peer"], conv["proto"],
                    conv["sport"], conv["dport"], size,
                )  # fmt: skip
            else:
                size = rng.choice((66, 576, 1400, 1500, 1500))
                frame = eth_ipv4(
                    conv["peer"], conv["host"], conv["proto"],
                    conv["dport"], conv["sport"], size,
                )  # fmt: skip
            ts_us = i * step_us
            buf.append(
                struct.pack(
                    "<IIII",
                    base_sec + ts_us // 1_000_000,
                    ts_us % 1_000_000,
                    len(frame),
                    len(frame),
                )
            )
            buf.append(frame)
            conv["left"] -= 1
            if conv["left"] <= 0:
                pool[idx] = new_conv()
            if len(buf) >= 20000:
                out.write(b"".join(buf))
                buf.clear()
        out.write(b"".join(buf))


def time_command():
    """Return (prefix, parser) for peak RSS measurement via /usr/bin/time, or None."""
    if not os.access(TIME_BIN, os.X_OK):
        return None
    system = platform.system()
    if system == "Darwin":
        return [TIME_BIN, "-l"], r"(\d+)\s+maximum resident set size", 1
    if system == "Linux":
        return [TIME_BIN, "-v"], r"Maximum resident set size \(kbytes\):\s*(\d+)", 1024
    return None


def run_once(cmd):
    wrapper = time_command()
    if wrapper is not None:
        prefix, pattern, unit = wrapper
        start = time.perf_counter()
        proc = subprocess.run(prefix + cmd, capture_output=True, text=True)
        seconds = time.perf_counter() - start
        match = re.search(pattern, proc.stderr)
        if match:
            return proc, seconds, int(match.group(1)) * unit, "usr_bin_time"
        # wrapper output unparseable: fall through to rusage on a rerun is wasteful; report None
        return proc, seconds, None, "usr_bin_time_unparsed"
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    start = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    seconds = time.perf_counter() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    unit = 1 if platform.system() == "Darwin" else 1024
    # RUSAGE_CHILDREN maxrss is a running max over all children: only meaningful if it grew.
    rss = after * unit if after > before else None
    return proc, seconds, rss, "getrusage"


def git_commit():
    try:
        repo = Path(__file__).resolve().parents[3]
        out = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        )  # fmt: skip
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extractor", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--packets", type=int, default=1_000_000)
    parser.add_argument("--hosts", type=int, default=50)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--pcap", type=Path, default=None)
    parser.add_argument("--build-type", default=None, help="label only (e.g. Release)")
    args, extract_args = parser.parse_known_args(argv)

    if args.out.exists():
        parser.error(f"refusing to reuse existing output dir: {args.out}")
    if not args.extractor.is_file():
        parser.error(f"extractor not found: {args.extractor}")
    if args.repeat < 1 or args.packets < 1:
        parser.error("--repeat and --packets must be >= 1")
    args.out.mkdir(parents=True)

    if args.pcap is not None:
        pcap = args.pcap
        synthetic = False
    else:
        pcap = args.out / "synthetic.pcap"
        generate_pcap(pcap, args.packets, args.hosts)
        synthetic = True
    if "--targets" not in extract_args:
        extract_args += ["--targets", "10.0.0.0/24"]

    runs = []
    quality = None
    for n in range(args.repeat):
        run_dir = args.out / f"run{n}"
        cmd = [
            str(args.extractor), "extract", "--pcap", str(pcap),
            "--out", str(run_dir), *extract_args,
        ]  # fmt: skip
        proc, seconds, rss, method = run_once(cmd)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            raise SystemExit(f"extract failed (exit {proc.returncode}) on run {n}")
        runs.append({"seconds": seconds, "peak_rss_bytes": rss, "rss_method": method})
        if quality is None and (run_dir / "quality.json").is_file():
            quality = json.loads((run_dir / "quality.json").read_text())
        if n < args.repeat - 1:
            shutil.rmtree(run_dir)  # keep only the last run's artifacts

    pcap_bytes = pcap.stat().st_size
    packets = args.packets if synthetic else None
    if quality is not None:
        for key in ("records", "packets_total", "packets"):
            if isinstance(quality.get(key), int):
                packets = quality[key]
                break
    median_s = statistics.median(r["seconds"] for r in runs)
    rss_values = [r["peak_rss_bytes"] for r in runs if r["peak_rss_bytes"] is not None]
    result = {
        "workload": "synthetic" if synthetic else "existing_pcap",
        "note": "synthetic workload, not a real-traffic measurement"
        if synthetic
        else None,
        "extractor": str(args.extractor),
        "extractor_sha256": sha256_file(args.extractor),
        "build_type": args.build_type,
        "pcap": str(pcap),
        "pcap_bytes": pcap_bytes,
        "packets": packets,
        "hosts": args.hosts if synthetic else None,
        "quality": quality,
        "windows": (quality or {}).get("windows_emitted"),
        "flows": (quality or {}).get("flows_total"),
        "runs": runs,
        "median_seconds": median_s,
        "median_packets_per_second": packets / median_s if packets else None,
        "median_mb_per_second": pcap_bytes / 1e6 / median_s,
        "max_peak_rss_bytes": max(rss_values) if rss_values else None,
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "python": sys.version.split()[0],
        },
        "git_commit": git_commit(),
    }
    (args.out / "bench.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
