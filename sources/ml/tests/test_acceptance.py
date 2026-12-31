"""Acceptance scenarios T02-T21 (docs/ACCEPTANCE_SCENARIOS.md) that are observable outside C++ unit tests.

C++-level parser/FlowTable variants live in sources/core/tests/{parsing,flow}/acceptance_*_test.cpp.
Here: CLI-level T02-T08 (need a built ``militantyx``), labels T13-T16, threshold T18-T19, metrics T20-T21.
T17 (lineage check) has no implementation and is deliberately not faked.
"""

import json
import os
import struct
import subprocess
from pathlib import Path

import numpy as np
import pytest

from militantyx_ml.data import HOST_WINDOW_V1_FEATURES, validate_splits
from militantyx_ml.evaluate import compute_metrics
from militantyx_ml.labels import join_and_split, load_split_manifest
from militantyx_ml.synthetic_pcap import eth_ipv4, write_pcap

REPO = Path(__file__).resolve().parents[3]
A, B, C = "10.0.0.10", "10.0.0.20", "198.51.100.10"
ACK = 0x10


def _binary():
    candidates = [os.environ.get("MILITANTYX_BIN"), REPO / ".build/checks/militantyx"]
    for cand in candidates:
        if cand and Path(cand).exists():
            return str(cand)
    pytest.skip("militantyx binary not built (.build/checks/militantyx)")


def t01_records():
    f = eth_ipv4
    return [
        (0, 0, f(A, C, 6, 50000, 443, 60, ACK)),
        (1, 0, f(C, A, 6, 443, 50000, 100, ACK)),
        (2, 0, f(A, C, 6, 50000, 443, 80, ACK)),
        (59, 0, f(C, A, 6, 443, 50000, 60, ACK)),
        (60, 0, f(A, C, 6, 50000, 443, 120, ACK)),
        (60, 0, f(B, C, 17, 53000, 53, 70)),
        (61, 0, f(C, B, 17, 53, 53000, 90)),
        (119, 0, f(C, A, 6, 443, 50000, 40, ACK)),
        (120, 0, f(A, C, 6, 50000, 443, 60, ACK)),
    ]


def extract(tmp_path, name, *, pcap_bytes=None, records=None, expect_ok=True):
    pcap = tmp_path / f"{name}.pcap"
    if pcap_bytes is not None:
        pcap.write_bytes(pcap_bytes)
    else:
        write_pcap(pcap, records)
    out = tmp_path / f"{name}-out"
    res = subprocess.run(
        [
            _binary(),
            "extract",
            "--pcap",
            str(pcap),
            "--targets",
            f"{A},{B}",
            "--window-ms",
            "60000",
            "--origin-ms",
            "0",
            "--capture-id",
            "fixture",
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
    )
    if expect_ok:
        assert res.returncode == 0, res.stderr
    return res, out


def quality(out):
    return json.loads((out / "quality.json").read_text())


def graphs(out):
    return json.loads((out / "graphs.json").read_text())


def test_t01_baseline_extract_counts(tmp_path):
    """Sanity precondition for the T02-T08 variants (golden values live in C++ T01)."""
    _, out = extract(tmp_path, "t01", records=t01_records())
    q = quality(out)
    assert (q["records"], q["accepted"], q["rejected"], q["outside_scope"]) == (
        9,
        9,
        0,
        0,
    )
    assert q["payload_truncated"] == 0 and q["flows_total"] == 2
    assert len(graphs(out)["graphs"]) == 3


def test_t02_truncated_payload_keeps_features(tmp_path):
    """T02 Payload truncated payload, headers complete: accepted, flagged, features unchanged."""
    _, base = extract(tmp_path, "base", records=t01_records())
    recs = t01_records()
    sec, usec, frame = recs[1]
    # Record keeps IP total_length=100 in the header but stores only 14+20+20+10 bytes.
    cut = frame[: 14 + 20 + 20 + 10]
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for i, (s, u, fr) in enumerate(recs):
        if i == 1:
            chunks.append(struct.pack("<IIII", s, u, len(cut), len(fr)) + cut)
        else:
            chunks.append(struct.pack("<IIII", s, u, len(fr), len(fr)) + fr)
    _, out = extract(tmp_path, "t02", pcap_bytes=b"".join(chunks))
    q = quality(out)
    assert q["payload_truncated"] == 1
    assert q["accepted"] == 9 and q["rejected"] == 0
    assert graphs(out)["graphs"] == graphs(base)["graphs"]


def test_t03_incomplete_tcp_header_is_rejected(tmp_path):
    """T03 rejected/header_truncated counted; not silently accepted."""
    recs = t01_records()
    recs[1] = (recs[1][0], 0, recs[1][2][: 14 + 20 + 10])
    _, out = extract(tmp_path, "t03", records=recs)
    q = quality(out)
    assert q["rejected"] == 1 and q["issues"]["truncated_header"] == 1
    assert q["accepted"] == 8


def test_t03_affected_window_marked_degraded(tmp_path):
    recs = t01_records()
    recs[1] = (recs[1][0], 0, recs[1][2][: 14 + 20 + 10])
    _, out = extract(tmp_path, "t03b", records=recs)
    gs = graphs(out)["graphs"]
    assert gs[0]["status"] == "degraded" and gs[0]["rejected_packets"] == 1
    assert all(g["status"] == "ok" for g in gs[1:])


def test_t04_ipv4_fragment_excluded_from_flows(tmp_path):
    """T04 MF=1 packet counted under fragmented_ipv4 and not accounted in any flow."""
    recs = t01_records()
    frame = bytearray(recs[2][2])
    frame[20] |= 0x20  # MF flag
    recs[2] = (recs[2][0], 0, bytes(frame))
    _, base = extract(tmp_path, "base", records=t01_records())
    _, out = extract(tmp_path, "t04", records=recs)
    q = quality(out)
    assert q["issues"]["fragmented_ipv4"] == 1 and q["rejected"] == 1
    assert q["accepted"] == 8
    assert graphs(out)["graphs"][0]["x"] != graphs(base)["graphs"][0]["x"]


def test_t05_non_monotonic_capture_fails_without_artifact(tmp_path):
    """T05 packet at 58 s after 59 s: extraction fails, no graphs.json."""
    recs = t01_records()[:3] + [
        (59, 0, eth_ipv4(C, A, 6, 443, 50000, 60, ACK)),
        (58, 0, eth_ipv4(A, C, 6, 50000, 443, 120, ACK)),
    ]
    res, out = extract(tmp_path, "t05", records=recs, expect_ok=False)
    assert res.returncode != 0
    assert not (out / "graphs.json").exists()


def _write_pcap_variant(path, records, *, big_endian, nano):
    e = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    chunks = [struct.pack(f"{e}IHHIIII", magic, 2, 4, 0, 0, 65535, 1)]
    for sec, usec, frame in records:
        frac = usec * 1000 if nano else usec
        chunks.append(struct.pack(f"{e}IIII", sec, frac, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def test_t06_endianness_and_precision_do_not_change_semantics(tmp_path):
    """T06 LE/micro vs BE/nano: same graphs/flows/slices; only byte-dependent hash differs."""
    recs = t01_records()
    outs = {}
    for name, (be, nano) in {
        "le_micro": (False, False),
        "be_nano": (True, True),
    }.items():
        pcap = tmp_path / f"{name}.pcap"
        _write_pcap_variant(pcap, recs, big_endian=be, nano=nano)
        _, outs[name] = extract(tmp_path, name, pcap_bytes=pcap.read_bytes())
    a, b = outs["le_micro"], outs["be_nano"]
    assert graphs(a) == graphs(b)
    for artifact in ("flows.ndjson", "flow-window-slices.ndjson"):
        assert (a / artifact).read_text() == (b / artifact).read_text(), artifact
    qa, qb = quality(a), quality(b)
    assert qa["pcap_sha256"] != qb["pcap_sha256"]
    qa.pop("pcap_sha256")
    qb.pop("pcap_sha256")
    assert qa == qb


def test_t07_partial_record_header_is_fatal(tmp_path):
    """T07 incomplete record header after packet 8: source fatal, no complete artifact."""
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = b"".join(
        struct.pack("<IIII", s, u, len(f), len(f)) + f for s, u, f in t01_records()
    )
    res, out = extract(
        tmp_path, "t07", pcap_bytes=header + body + b"\x01" * 7, expect_ok=False
    )
    assert res.returncode != 0
    assert not (out / "graphs.json").exists()


def test_t08_header_only_pcap_is_normal_eof_without_windows(tmp_path):
    """T08 records=0: reader EOF is normal; no graph windows are produced."""
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    res, out = extract(tmp_path, "t08", pcap_bytes=header, expect_ok=False)
    if res.returncode == 0:
        q = quality(out)
        assert q["records"] == 0 and q["windows_emitted"] == 0
        assert graphs(out)["graphs"] == []
    else:
        pytest.fail(f"header-only PCAP extraction failed: {res.stderr}")


def test_t08_dataset_without_coverage_is_ineligible(tmp_path):
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    _, out = extract(tmp_path, "t08b", pcap_bytes=header, expect_ok=False)
    q = quality(out)
    assert q["eligible"] is False and q["ineligible_reason"] == "no_records"


# ---------------------------------------------------------------- T13-T16 labels


def _graph(capture_id, window, nodes=(A, B, C), targets=(True, True, False)):
    n = len(nodes)
    return {
        "capture_id": capture_id,
        "window_id": str(window),
        "window_start_ms": window * 60000,
        "window_end_ms": (window + 1) * 60000,
        "node_ids": list(nodes),
        "x": [[0.0] * len(HOST_WINDOW_V1_FEATURES) for _ in range(n)],
        "edges": [[0, 2], [2, 0]],
        "target_mask": list(targets),
        "evidence_refs": [["f0"], [], ["f0"]],
    }


def _write_graphs(path, capture_id, windows=3):
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "window_ms": 60000,
                "feature_names": list(HOST_WINDOW_V1_FEATURES),
                "graphs": [_graph(capture_id, w) for w in range(windows)],
            }
        )
    )
    return path


def _split_yaml(path, mapping, held_out=()):
    lines = ["captures:"]
    for cap, (split, group) in mapping.items():
        lines += [f"  {cap}:", f"    group_id: {group}", f"    split: {split}"]
    if held_out:
        lines.append("held_out_scenarios:")
        lines += [f"  - {s}" for s in held_out]
    path.write_text("\n".join(lines) + "\n")
    return path


def _four_split_setup(tmp_path, test_label_rows, train_rows=None):
    caps = {
        "cap-train": ("train", "g-train"),
        "cap-val": ("validation", "g-val"),
        "cap-cal": ("calibration", "g-cal"),
        "cap-test": ("test", "g-test"),
    }
    files = [_write_graphs(tmp_path / f"{c}.json", c) for c in caps]
    rows = ["capture_id,host_ip,start_ms,end_ms,scenario,label"]
    for c in ("cap-val", "cap-cal"):
        rows.append(f"{c},*,0,180000,benign,0")
    rows += train_rows or ["cap-train,*,0,180000,benign,0"]
    rows += test_label_rows
    labels = tmp_path / "labels.csv"
    labels.write_text("\n".join(rows) + "\n")
    return files, labels, _split_yaml(tmp_path / "split.yaml", caps)


def _test_labels(tmp_path, rows):
    files, labels, split = _four_split_setup(tmp_path, rows)
    out = tmp_path / "out"
    join_and_split(files, labels, split, out)
    return json.loads((out / "test.json").read_text())["graphs"]


def test_t13_label_applies_only_to_its_window(tmp_path):
    """T13 malicious interval inside window 1 labels only A/window1."""
    gs = _test_labels(
        tmp_path,
        [
            "cap-test,*,0,180000,benign,0",
            "cap-test,10.0.0.10,70000,100000,exfil,1",
        ],
    )
    assert [g["labels"][0] for g in gs] == [0, 1, 0]
    assert gs[1]["labels"][1] == 0  # B untouched
    assert gs[0]["scenario"] != "exfil" and gs[2]["scenario"] != "exfil"


def test_t14_partial_normal_label_is_unknown_not_normal(tmp_path):
    """T14 normal label covering only part of the window yields -1."""
    gs = _test_labels(
        tmp_path,
        ["cap-test,10.0.0.10,0,30000,benign,0", "cap-test,10.0.0.20,0,180000,benign,0"],
    )
    assert gs[0]["labels"][0] == -1
    assert gs[0]["labels"][1] == 0
    # No row at all for A in windows 1-2 -> unknown as well.
    assert gs[1]["labels"][0] == -1 and gs[2]["labels"][0] == -1


def test_t15_unknown_context_allowed_malicious_context_rejected(tmp_path):
    """T15 targets normal, context C unknown: usable for train/val/cal (C is only a
    message-passing neighbour, never trained on or scored). A known-malicious context
    host or an unknown target still rejects the window."""
    for split_cap in ("cap-train", "cap-val", "cap-cal"):
        for c_label, a_label, ok in ((-1, 0, True), (1, 0, False), (0, -1, False)):
            sub = tmp_path / f"{split_cap}-{c_label}-{a_label}"
            sub.mkdir()
            rows = [
                f"{split_cap},10.0.0.10,0,180000,benign,{a_label}",
                f"{split_cap},10.0.0.20,0,180000,benign,0",
                f"{split_cap},198.51.100.10,0,180000,context,{c_label}",
            ]
            files, labels, split = _four_split_setup(
                sub, ["cap-test,*,0,180000,benign,0"]
            )
            text = labels.read_text().splitlines()
            text = [ln for ln in text if not ln.startswith(f"{split_cap},")]
            labels.write_text("\n".join(text + rows) + "\n")
            if ok:
                join_and_split(files, labels, split, sub / "out")
                name = {"cap-train": "train", "cap-val": "validation"}.get(
                    split_cap, "calibration"
                )
                gs = json.loads((sub / "out" / f"{name}.json").read_text())["graphs"]
                assert [g["labels"] for g in gs] == [[0, 0, -1]] * 3
                assert all(g["scenario"] == "benign" for g in gs)
            else:
                with pytest.raises(ValueError, match="verified-normal"):
                    join_and_split(files, labels, split, sub / "out")


def test_degraded_windows_dropped_from_normal_splits_kept_in_test(tmp_path):
    files, labels, split = _four_split_setup(tmp_path, ["cap-test,*,0,180000,benign,0"])
    for path in files:
        data = json.loads(path.read_text())
        data["graphs"][1]["status"] = "degraded"
        data["graphs"][1]["rejected_packets"] = 2
        path.write_text(json.dumps(data))
    report = join_and_split(files, labels, split, tmp_path / "out")
    for name in ("train", "validation", "calibration"):
        assert report["splits"][name]["degraded_dropped"] == 1
        gs = json.loads((tmp_path / "out" / f"{name}.json").read_text())["graphs"]
        assert [g["window_id"] for g in gs] == ["0", "2"]
    test = json.loads((tmp_path / "out" / "test.json").read_text())["graphs"]
    assert [g["status"] for g in test] == ["ok", "degraded", "ok"]


def test_t16_same_group_in_train_and_test_is_rejected(tmp_path):
    """T16 two captures of one group across splits: rejected before any scaler fit."""
    manifest = _split_yaml(
        tmp_path / "split.yaml",
        {"cap-1": ("train", "session-X"), "cap-2": ("test", "session-X")},
    )
    with pytest.raises(ValueError, match="multiple splits"):
        load_split_manifest(manifest)
    # Second line of defence on already-built datasets.
    ds = {
        "window_ms": 60000,
        "feature_names": list(HOST_WINDOW_V1_FEATURES),
        "graphs": [],
    }

    def mk(cap):
        d = dict(ds)
        g = _graph(cap, 0)
        g.update(group_id="session-X", labels=[0, 0, 0])
        d["graphs"] = [g]
        return d

    with pytest.raises(ValueError, match="groups overlap"):
        validate_splits(mk("cap-1"), mk("cap-2"), mk("cap-3"), mk("cap-4"))


# ---------------------------------------------------------------- T18-T21


def test_t18_threshold_quantile_on_calibration():
    """T18 formula used in train.py/baselines.py: q=.75 'higher' -> .5, empirical FPR 0.

    The formula is inline in train_autoencoder/run_host_baseline (no standalone
    function), so this checks the exact expression those call sites use.
    """
    scores = np.array([0.1, 0.2, 0.2, 0.5])
    fpr = 0.25
    threshold = float(np.quantile(scores, 1 - fpr, method="higher"))
    assert threshold == 0.5
    assert float(np.mean(scores > threshold)) == 0.0


def test_t19_equal_score_and_threshold_is_not_an_alert():
    """T19 strict '>' : score == threshold gives no alert (confusion matrix level)."""
    records = [
        {
            "target": True,
            "label": 0,
            "score": 0.5,
            "window_start_ms": 0,
            "window_end_ms": 60000,
            "scenario": "benign",
        }
    ]
    m = compute_metrics(records, 0.5)
    assert m["fp"] == 0 and m["tn"] == 1
    records[0]["score"] = np.nextafter(0.5, 1.0)
    assert compute_metrics(records, 0.5)["fp"] == 1


def _t20_records(with_unknown=True):
    rows = []
    for label, score in zip([0, 0, 1, 1], [0.1, 0.8, 0.9, 0.2]):
        rows.append(
            {
                "target": True,
                "label": label,
                "score": score,
                "window_start_ms": 0,
                "window_end_ms": 60000,
                "scenario": "s",
            }
        )
    if with_unknown:
        rows.append(
            {
                "target": True,
                "label": -1,
                "score": 0.99,
                "window_start_ms": 0,
                "window_end_ms": 60000,
                "scenario": "s",
            }
        )
    # Context node must not contribute.
    rows.append(
        {
            "target": False,
            "label": 0,
            "score": 0.99,
            "window_start_ms": 0,
            "window_end_ms": 60000,
            "scenario": "s",
        }
    )
    return rows


def test_t20_confusion_matrix_excludes_unknown():
    m = compute_metrics(_t20_records(), 0.5)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 1)
    assert m["precision"] == m["recall"] == m["f1"] == 0.5
    assert m["known_labels"] == 4 and m["unknown_target_labels"] == 1


def test_t21_false_alerts_per_benign_node_hour():
    m = compute_metrics(_t20_records(), 0.5)
    assert m["benign_node_hours"] == pytest.approx(2 * 60 / 3600)
    assert m["false_alerts_per_benign_node_hour"] == pytest.approx(30.0)


def test_t20_undefined_metrics_are_explicit():
    rows = [r for r in _t20_records() if r["label"] == 0 and r["target"]]
    m = compute_metrics(rows, 0.5)
    assert m["recall"] is None and m["average_precision"] is None
    assert "recall" in m["undefined_metric_reasons"]
