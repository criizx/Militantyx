import json
import subprocess
import sys
from pathlib import Path

import pytest

EXTRACTOR = Path(__file__).resolve().parents[3] / ".build" / "checks" / "militantyx"


@pytest.mark.skipif(not EXTRACTOR.is_file(), reason="extractor not built")
def test_bench_extract_smoke(tmp_path):
    out = tmp_path / "bench"
    subprocess.run(
        [
            sys.executable, "-m", "militantyx_ml.bench_extract",
            "--extractor", str(EXTRACTOR), "--out", str(out),
            "--packets", "20000", "--repeat", "1", "--build-type", "Debug",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    data = json.loads((out / "bench.json").read_text())
    assert data["packets"] == 20000
    assert len(data["extractor_sha256"]) == 64
    assert len(data["runs"]) == 1 and data["runs"][0]["seconds"] > 0
    assert data["median_packets_per_second"] > 0
    assert data["pcap_bytes"] > 0 and data["host"]["cpu_count"]
    assert data["quality"] is not None
    assert data["windows"] >= 30 and data["flows"] > 0
    with pytest.raises(subprocess.CalledProcessError):
        subprocess.run(
            [sys.executable, "-m", "militantyx_ml.bench_extract",
             "--extractor", str(EXTRACTOR), "--out", str(out)],
            check=True, capture_output=True,
        )  # fmt: skip
