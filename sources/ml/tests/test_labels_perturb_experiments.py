"""Tests for labels.py (join+split), perturb.py (E5 PCAP), and experiments.py (bootstrap CI)."""

import ipaddress
import json
import struct
import subprocess
from pathlib import Path

import pytest

from militantyx_ml.data import HOST_WINDOW_V1_FEATURES, load_dataset
from militantyx_ml.experiments import bootstrap_ci_by_group, compare_result_dirs
from militantyx_ml.labels import join_and_split
from militantyx_ml.perturb import _ipv4_checksum, _read_pcap, perturb_pcap


def _unlabeled_graphs(capture_id, n_windows=2):
    graphs = []
    for k in range(n_windows):
        graphs.append(
            {
                "capture_id": capture_id,
                "window_id": str(k),
                "window_start_ms": k * 60000,
                "window_end_ms": (k + 1) * 60000,
                "node_ids": ["10.0.0.10", "10.0.0.20", "198.51.100.10"],
                "x": [[0.0] * len(HOST_WINDOW_V1_FEATURES) for _ in range(3)],
                "edges": [[0, 2], [2, 0]],
                "target_mask": [True, True, False],
                "evidence_refs": [["f0"], [], ["f0"]],
            }
        )
    return {
        "schema_version": 1,
        "window_ms": 60000,
        "feature_names": list(HOST_WINDOW_V1_FEATURES),
        "graphs": graphs,
    }


def test_labels_join_split_and_conflict_rules(tmp_path):
    g_files = []
    for cap in ("cap-train", "cap-val", "cap-cal", "cap-test"):
        p = tmp_path / f"{cap}.json"
        p.write_text(json.dumps(_unlabeled_graphs(cap, n_windows=3)), encoding="utf-8")
        g_files.append(p)

    # cap-train/val/cal: wildcard verified-normal covering [0, 180000)
    # cap-test:
    #   window 0 [0,60000): 10.0.0.10 malicious (c2_beacon), others normal via wildcard
    #   window 1 [60000,120000): 10.0.0.10 has exact 0 and 1 -> 1 (malicious wins);
    #                            10.0.0.20 has exact -1 and 1 -> 1 (malicious beats unknown)
    #   window 2 [120000,180000): 10.0.0.20 has partial 0 [120000,150000) plus -1
    #                            [150000,160000) -> -1; 10.0.0.10 has no row -> -1
    labels_csv = tmp_path / "labels.csv"
    labels_csv.write_text(
        "\n".join(
            [
                "capture_id,host_ip,start_ms,end_ms,scenario,label",
                "cap-train,*,0,180000,benign,0",
                "cap-val,*,0,180000,benign,0",
                "cap-cal,*,0,180000,benign,0",
                "cap-test,*,0,120000,benign,0",
                "cap-test,10.0.0.10,10000,20000,c2_beacon,1",
                "cap-test,10.0.0.10,60000,120000,benign,0",
                "cap-test,10.0.0.10,70000,80000,c2_beacon,1",
                "cap-test,10.0.0.20,90000,95000,unknown,-1",
                "cap-test,10.0.0.20,92000,93000,c2_beacon,1",
                "cap-test,10.0.0.20,120000,150000,benign,0",
                "cap-test,10.0.0.20,150000,160000,unknown,-1",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    split_yaml = tmp_path / "split.yaml"
    split_yaml.write_text(
        "\n".join(
            [
                "captures:",
                "  cap-train:",
                "    group_id: sess-train",
                "    split: train",
                "  cap-val:",
                "    group_id: sess-val",
                "    split: validation",
                "  cap-cal:",
                "    group_id: sess-cal",
                "    split: calibration",
                "  cap-test:",
                "    group_id: sess-test",
                "    split: test",
                "held_out_scenarios:",
                "  - c2_beacon",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "splits"
    report = join_and_split(g_files, labels_csv, split_yaml, out_dir)
    assert report["splits"]["test"]["target_malicious"] == 3
    test_ds = load_dataset(out_dir / "test.json")
    assert test_ds["graphs"][0]["labels"] == [1, 0, 0]
    assert test_ds["graphs"][0]["scenario"] == "c2_beacon"
    # 1+0 -> 1 for 10.0.0.10; 1+(-1) -> 1 for 10.0.0.20
    assert test_ds["graphs"][1]["labels"] == [1, 1, 0]
    # Partial 0 + (-1) on 10.0.0.20 -> -1; uncovered 10.0.0.10 -> -1
    assert test_ds["graphs"][2]["labels"] == [-1, -1, -1]

    # Verify held-out scenario leakage into train is rejected.
    bad_labels = tmp_path / "bad_labels.csv"
    bad_labels.write_text(
        labels_csv.read_text(encoding="utf-8")
        + "cap-train,10.0.0.10,0,10000,c2_beacon,1\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Held-out scenario"):
        join_and_split(
            g_files,
            bad_labels,
            split_yaml,
            tmp_path / "bad_splits",
            allow_train_contamination=True,
        )

    # A '+'-joined scenario ("c2_beacon+scan") must not hide a held-out atom.
    joined_labels = tmp_path / "joined_labels.csv"
    joined_labels.write_text(
        labels_csv.read_text(encoding="utf-8")
        + "cap-train,10.0.0.10,0,10000,c2_beacon,1\n"
        + "cap-train,10.0.0.10,0,10000,scan,1\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Held-out scenario"):
        join_and_split(
            g_files,
            joined_labels,
            split_yaml,
            tmp_path / "joined_splits",
            allow_train_contamination=True,
        )


def _build_eth_ipv4_packet(src_ip, dst_ip, proto, src_port, dst_port, payload=b"hello"):
    eth = bytes(12) + b"\x08\x00"
    if proto == 6:
        transport = (
            struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0, 0x50, 0x10, 4096, 0, 0)
            + payload
        )
    else:
        udp_len = 8 + len(payload)
        transport = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    total_len = 20 + len(transport)
    ip_hdr = bytearray(
        struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            total_len,
            1,
            0,
            64,
            proto,
            0,
            ipaddress.IPv4Address(src_ip).packed,
            ipaddress.IPv4Address(dst_ip).packed,
        )
    )
    csum = _ipv4_checksum(ip_hdr)
    struct.pack_into("!H", ip_hdr, 10, csum)
    return eth + bytes(ip_hdr) + transport


def _write_test_pcap(path, packets, *, little=True, nano=False):
    endian = "<" if little else ">"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    header = struct.pack(f"{endian}IHHIIII", magic, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    scale = 1 if nano else 1000
    for ts_ns, frame in packets:
        sec = ts_ns // 1_000_000_000
        frac = (ts_ns % 1_000_000_000) // scale
        chunks.append(struct.pack(f"{endian}IIII", sec, frac, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


@pytest.mark.parametrize("little,nano", [(True, False), (False, True)])
def test_perturb_pcap_roundtrip_mtu_checksum_and_cpp_decode(tmp_path, little, nano):
    in_pcap = tmp_path / "in.pcap"
    out_pcap = tmp_path / "out.pcap"
    manifest_path = tmp_path / "manifest.json"
    p_attacker_tcp = _build_eth_ipv4_packet(
        "10.0.0.10", "198.51.100.1", 6, 50000, 443, b"abcde"
    )
    p_attacker_udp = _build_eth_ipv4_packet(
        "10.0.0.10", "198.51.100.1", 17, 53000, 53, b"dns!"
    )
    p_benign = _build_eth_ipv4_packet(
        "10.0.0.20", "198.51.100.2", 6, 50001, 443, b"keep-me"
    )
    p_large = _build_eth_ipv4_packet(
        "10.0.0.10", "198.51.100.1", 6, 50002, 443, b"x" * 1400
    )
    _write_test_pcap(
        in_pcap,
        [
            (1_000_000_000, p_attacker_tcp),
            (1_500_000_000, p_benign),
            (2_000_000_000, p_attacker_udp),
            (2_500_000_000, p_large),
        ],
        little=little,
        nano=nano,
    )

    manifest = perturb_pcap(
        in_pcap,
        out_pcap,
        attacker_ips=["10.0.0.10"],
        delay_max_s=2.0,
        pad_max_bytes=500,
        mtu=1500,
        seed=42,
        manifest_path=manifest_path,
    )
    assert manifest["counts"]["total_records"] == 4
    assert manifest["counts"]["matched_attacker_packets"] == 3
    assert manifest["counts"]["skipped_non_target_or_unsupported"] == 1
    assert manifest_path.exists()

    _, out_records = _read_pcap(out_pcap)
    timestamps = [r["ts_ns"] for r in out_records]
    assert timestamps == sorted(timestamps)
    benign_matches = [r for r in out_records if r["data"] == p_benign]
    assert len(benign_matches) == 1 and benign_matches[0]["ts_ns"] == 1_500_000_000
    for rec in out_records:
        frame = rec["data"]
        total_len = struct.unpack(">H", frame[16:18])[0]
        assert total_len <= 1500
        # Verify IPv4 header checksum is valid (sum of header words including checksum == 0xFFFF).
        hdr = frame[14:34]
        total = 0
        for i in range(0, len(hdr), 2):
            total += (hdr[i] << 8) | hdr[i + 1]
            total = (total & 0xFFFF) + (total >> 16)
        assert total == 0xFFFF

    # Cross-check with compiled C++ militantyx binary if built.
    repo_root = Path(__file__).resolve().parents[3]
    cpp_bin = repo_root / ".build" / "checks" / "militantyx"
    if cpp_bin.exists():
        res = subprocess.run(
            [str(cpp_bin), "--pcap", str(out_pcap)],
            capture_output=True,
            text=True,
            check=True,
        )
        summary = json.loads(res.stdout)
        assert summary["records"] == 4
        assert summary["accepted"] == 4
        assert summary["rejected"] == 0


def test_bootstrap_ci_by_group_and_compare_table(tmp_path):
    records = []
    for g in range(6):
        records.append(
            {
                "capture_id": f"c{g}",
                "group_id": f"g{g}",
                "scenario": "benign",
                "window_id": "0",
                "node_id": "h1",
                "window_start_ms": 0,
                "window_end_ms": 60000,
                "label": 0,
                "status": "scored",
                "score": 0.2 if g < 5 else 0.9,
                "target": True,
                "alert": g == 5,
            }
        )
        records.append(
            {
                "capture_id": f"c{g}",
                "group_id": f"g{g}",
                "scenario": "attack",
                "window_id": "1",
                "node_id": "h1",
                "window_start_ms": 60000,
                "window_end_ms": 120000,
                "label": 1,
                "status": "scored",
                "score": 1.5,
                "target": True,
                "alert": True,
            }
        )
    ci = bootstrap_ci_by_group(records, threshold=0.5, n_resamples=100, seed=42)
    assert ci["n_groups"] == 6
    assert ci["small_sample_warning"] is False
    assert ci["metrics"]["recall"]["point"] == 1.0
    assert ci["metrics"]["recall"]["ci_low"] == 1.0

    # Prepare two mock result dirs for compare_result_dirs
    for name in ("B1", "N1"):
        d = tmp_path / name
        d.mkdir()
        (d / "scores.ndjson").write_text(
            "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
        )
        (d / "metrics.json").write_text(
            json.dumps(
                {
                    "threshold": 0.5,
                    "average_precision": 0.95 if name == "N1" else 0.85,
                    "precision": 0.8571,
                    "recall": 1.0,
                    "f1": 0.923,
                    "false_alerts_per_benign_node_hour": 10.0,
                    "tp": 6,
                    "fp": 1,
                    "fn": 0,
                    "tn": 5,
                    "target_observations": 12,
                    "scored_target_observations": 12,
                    "not_applicable_target_observations": 0,
                }
            ),
            encoding="utf-8",
        )
    table = compare_result_dirs(
        [("B1", tmp_path / "B1"), ("N1", tmp_path / "N1")], n_resamples=50, seed=42
    )
    assert "| B1 |" in table["markdown"]
    assert "| N1 |" in table["markdown"]
    assert len(table["rows"]) == 2


def test_exclude_history_warmup_drops_flagged_windows(tmp_path):
    caps = ("cap-train", "cap-val", "cap-cal", "cap-test")
    files = []
    for cap in caps:
        graphs = []
        for w in range(3):
            graphs.append(
                {
                    "capture_id": cap,
                    "window_id": str(w),
                    "window_start_ms": w * 60000,
                    "window_end_ms": (w + 1) * 60000,
                    "history_complete": w >= 1,
                    "node_ids": ["10.0.0.10"],
                    "x": [[0.0] * len(HOST_WINDOW_V1_FEATURES)],
                    "edges": [],
                    "target_mask": [True],
                    "evidence_refs": [[]],
                }
            )
        path = tmp_path / f"{cap}.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "window_ms": 60000,
                    "feature_names": list(HOST_WINDOW_V1_FEATURES),
                    "graphs": graphs,
                }
            )
        )
        files.append(path)
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "capture_id,host_ip,start_ms,end_ms,scenario,label\n"
        + "".join(f"{c},*,0,180000,benign,0\n" for c in caps)
    )
    split = tmp_path / "split.yaml"
    split.write_text(
        "captures:\n"
        + "".join(
            f"  {c}: {{split: {s}, group_id: g-{s}}}\n"
            for c, s in zip(caps, ("train", "validation", "calibration", "test"))
        )
    )
    kept = join_and_split(files, labels, split, tmp_path / "keep")
    assert kept["splits"]["train"]["graphs"] == 3
    assert kept["exclude_history_warmup"] is False
    report = join_and_split(
        files, labels, split, tmp_path / "drop", exclude_history_warmup=True
    )
    for name in ("train", "validation", "calibration", "test"):
        assert report["splits"][name]["graphs"] == 2
        assert report["splits"][name]["warmup_dropped"] == 1
    assert (
        load_dataset(tmp_path / "drop" / "test.json")["graphs"][0]["window_id"] == "1"
    )

    # Graphs without the flag (v1 / older extractions) are an explicit error.
    legacy = json.loads(files[0].read_text())
    for graph in legacy["graphs"]:
        del graph["history_complete"]
    files[0].write_text(json.dumps(legacy))
    with pytest.raises(ValueError, match="history_complete"):
        join_and_split(
            files, labels, split, tmp_path / "legacy", exclude_history_warmup=True
        )
    # Non-boolean values are rejected by the dataset validator.
    legacy["graphs"][0]["history_complete"] = 1
    files[0].write_text(json.dumps(legacy))
    with pytest.raises(ValueError, match="history_complete must be a boolean"):
        join_and_split(files, labels, split, tmp_path / "bad")
