import json
from pathlib import Path

import pytest

from militantyx_ml.dashboard_demo import VARIANTS, main

REPO_ROOT = Path(__file__).resolve().parents[3]
CPP_BIN = REPO_ROOT / ".build" / "checks" / "militantyx"


def test_dashboard_demo_outputs(tmp_path, capsys):
    if not CPP_BIN.exists():
        pytest.skip("C++ militantyx binary not built in .build/checks")
    extracts, results = tmp_path / "extracts", tmp_path / "results"
    argv = [
        "--extractor",
        str(CPP_BIN),
        "--extracts",
        str(extracts),
        "--results",
        str(results),
    ]
    main([*argv, "--work", str(tmp_path / "work")])
    summary = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert summary["synthetic"] is True

    meta = json.loads((results / "dashboard_meta.json").read_text())
    assert meta["synthetic"] is True
    comparison = json.loads((results / "comparison.json").read_text())
    assert comparison["schema"] == "militantyx-comparison-v1"
    assert comparison["synthetic"] is True
    assert [r["label"] for r in comparison["rows"]] == list(VARIANTS)
    run_dirs = sorted(p for p in results.iterdir() if p.is_dir())
    expected = sorted(f"{v}-s{s}" for v in VARIANTS for s in (42, 43))
    assert [p.name for p in run_dirs] == expected
    for row in comparison["rows"]:
        assert row["runs"] == [f"{row['variant']}-s{s}" for s in (42, 43)]
    labels = set()
    for run in run_dirs:
        assert (run / "metrics.json").is_file()
        assert (run / "scores.ndjson").is_file()
        metrics = json.loads((run / "metrics.json").read_text())
        assert {"held_out_exfil", "held_out_beacon"} <= set(metrics["by_scenario"])
        # Every run carries its variant and test provenance, like the real pipeline.
        source = metrics.get("baseline") or metrics
        assert source["variant"] == run.name.split("-s")[0]
        assert source["test_sha256"]
        for line in (run / "scores.ndjson").read_text().splitlines():
            labels.add(json.loads(line)["label"])
    assert -1 in labels
    for cap in ("cap-train", "cap-val", "cap-cal", "cap-test"):
        for name in (
            "graphs.json",
            "flows.ndjson",
            "flow-window-slices.ndjson",
            "quality.json",
        ):
            assert (extracts / cap / name).is_file()

    with pytest.raises(SystemExit):
        main(argv)
    assert (results / "dashboard_meta.json").is_file()
