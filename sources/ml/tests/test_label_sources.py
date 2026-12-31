"""Tests for label_sources.py converters."""

import csv
import json

import pytest

from militantyx_ml.data import HOST_WINDOW_V1_FEATURES, load_dataset
from militantyx_ml.label_sources import (
    convert_cicids2017,
    convert_ctu13,
    convert_events,
    main,
)
from militantyx_ml.labels import join_and_split, load_labels_csv, load_split_manifest

H = "10.0.0.10"
H2 = "10.0.0.20"
EXT = "198.51.100.10"


def _write(path, text):
    path.write_text(text, encoding="utf-8")
    return path


def _captures(tmp_path, body=None):
    return _write(
        tmp_path / "captures.csv",
        body
        or "capture_id,group_id,split\n"
        "c-train,g1,train\nc-val,g2,validation\nc-cal,g3,calibration\nc-test,g4,test\n",
    )


def _events(tmp_path, rows):
    return _write(
        tmp_path / "events.csv",
        "capture_id,host_ip,start,end,kind,scenario\n" + "\n".join(rows) + "\n",
    )


def _run_events(tmp_path, rows, tz=None, captures=None, **kw):
    return convert_events(
        _events(tmp_path, rows),
        captures or _captures(tmp_path),
        tmp_path / "labels.csv",
        tmp_path / "split.yaml",
        timezone_name=tz,
        **kw,
    )


def test_events_timezone_and_mapping(tmp_path):
    rows = [
        "c-train,*,2024-01-01T10:00:00,2024-01-01T11:00:00,benign,",
        f"c-test,{H},2024-01-01T10:10:00,2024-01-01T10:20:00,malicious,sliver",
        f"c-test,{H},2024-01-01T10:20:00,2024-01-01T10:30:00,malicious,sliver",
        f"c-test,{H2},1000,2000,emulated_anomaly,newapp",
        f"c-test,{H2},3000,4000,unknown,",
    ]
    with pytest.raises(ValueError, match="requires --timezone"):
        _run_events(tmp_path, rows)
    assert not (tmp_path / "labels.csv").exists()
    summary = _run_events(tmp_path, rows, tz="+03:00")
    got = load_labels_csv(tmp_path / "labels.csv")
    c2 = [r for r in got if r["scenario"] == "sliver"]
    assert len(c2) == 1  # adjacent intervals merged
    # 10:10 +03:00 == 07:10 UTC
    assert c2[0]["start_ms"] == 1704093000000
    assert c2[0]["end_ms"] - c2[0]["start_ms"] == 20 * 60_000
    emu = [r for r in got if r["scenario"] == "emulated:newapp"]
    assert emu and emu[0]["label"] == 1
    assert any(r["label"] == -1 and r["scenario"] == "unknown" for r in got)
    assert any(r["host_ip"] == "*" and r["label"] == 0 for r in got)
    manifest = load_split_manifest(tmp_path / "split.yaml")
    assert manifest["held_out_scenarios"] == ["emulated:newapp", "sliver"]
    assert manifest["captures"]["c-test"] == {"group_id": "g4", "split": "test"}
    assert summary["rows_by_label"]["1"] == 2


def test_events_held_out_override_and_epoch(tmp_path):
    _run_events(
        tmp_path,
        [f"c-test,{H},1000,2000,malicious,sliver"],
        held_out=["sliver"],
    )
    assert load_split_manifest(tmp_path / "split.yaml")["held_out_scenarios"] == [
        "sliver"
    ]


@pytest.mark.parametrize(
    "row,match",
    [
        ("c-x,*,1,2,benign,", "missing from captures"),
        (f"c-train,{H},1,2,malicious,s", "not 'test'"),
        (f"c-val,{H},1,2,emulated_anomaly,s", "not 'test'"),
        (f"c-test,{H},5,2,benign,", "end < start"),
        ("c-test,10.0.0.999,1,2,benign,", "Invalid IPv4"),
        ("c-test,*,1,2,malicious,s", "wildcard"),
        (f"c-test,{H},1,2,weird,", "invalid kind"),
    ],
)
def test_events_validation_errors(tmp_path, row, match):
    with pytest.raises(ValueError, match=match):
        _run_events(tmp_path, [row])


def test_events_group_in_multiple_splits(tmp_path):
    caps = _captures(tmp_path, "capture_id,group_id,split\na,g,train\nb,g,test\n")
    with pytest.raises(ValueError, match="multiple splits"):
        _run_events(tmp_path, ["a,*,1,2,benign,"], captures=caps)


def test_refuse_overwrite(tmp_path):
    _write(tmp_path / "labels.csv", "x")
    with pytest.raises(FileExistsError):
        _run_events(tmp_path, ["c-test,*,1,2,benign,"])
    assert (tmp_path / "labels.csv").read_text() == "x"


# ----------------------------------------------------------------------------- CTU

CTU_HEADER = (
    "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,"
    "TotPkts,TotBytes,SrcBytes,Label\n"
)


def _flow(start, dur, src, dst, label):
    return f"{start},{dur},tcp,{src},1000,->,{dst},80,S_RA,0,0,3,200,100,{label}\n"


def _ctu(tmp_path, flows, name="ctu.binetflow", **kw):
    path = _write(tmp_path / name, CTU_HEADER + "".join(flows))
    args = dict(
        binetflow=path,
        capture_id="ctu-test",
        scenario="ctu13-42-neris",
        infected_ips=[H],
        normal_ips=[H2],
        capture_start="2011/08/10 09:00:00",
        capture_end="2011/08/10 09:03:00",
        out_path=tmp_path / (name + ".labels.csv"),
        timezone_name="+00:00",
    )
    args["capture_start"] = "2011-08-10T09:00:00"
    args["capture_end"] = "2011-08-10T09:03:00"
    args.update(kw)
    return convert_ctu13(**args), args["out_path"]


def _synth_graphs(tmp_path, capture_id):
    graphs = []
    for k in range(3):
        base = 1312966800000  # 2011-08-10T09:00:00Z
        graphs.append(
            {
                "capture_id": capture_id,
                "window_id": str(k),
                "window_start_ms": base + k * 60000,
                "window_end_ms": base + (k + 1) * 60000,
                "node_ids": [H, H2, EXT],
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


def test_ctu13_normal_coverage_minus_background_and_join(tmp_path):
    flows = [
        # window 0: infected host botnet + background in same window
        _flow(
            "2011/08/10 09:00:10.500000", "5.0", H, EXT, "flow=From-Botnet-V42-TCP-CC1"
        ),
        _flow(
            "2011/08/10 09:00:20.000000",
            "1.0",
            H,
            EXT,
            "flow=Background-TCP-Established",
        ),
        # window 1: normal host has a background flow -> unknown
        _flow(
            "2011/08/10 09:01:30.000000",
            "2.0",
            EXT,
            H2,
            "flow=Background-UDP-Established",
        ),
        # window 2: normal host only has a normal flow -> 0
        _flow(
            "2011/08/10 09:02:10.000000", "2.0", H2, EXT, "flow=From-Normal-V42-Stribog"
        ),
        _flow(
            "2011/08/10 09:02:15.000000", "2.0", H2, EXT, "weird-label"
        ),  # unmatched -> unknown
    ]
    summary, out = _ctu(tmp_path, flows)
    assert summary["unmatched_flows"] == 1
    assert summary["unmatched_label_strings"] == {"weird-label": 1}
    rows = load_labels_csv(out)
    assert not any(r["host_ip"] == H and r["label"] == 0 for r in rows)
    botnet = [r for r in rows if r["label"] == 1]
    assert botnet[0]["start_ms"] == 1312966810500
    assert botnet[0]["end_ms"] == 1312966815500
    zero = [r for r in rows if r["host_ip"] == H2 and r["label"] == 0]
    assert zero[0]["start_ms"] == 1312966800000  # starts at capture start

    # Join: window 0 infected=1, window 1 normal host=-1, window 2 normal host with
    # unmatched flow inside -> -1, so use a 4th-free check on window 0 for H2 = 0.
    g = tmp_path / "g.json"
    g_json = _synth_graphs(tmp_path, "ctu-test")
    g.write_text(json.dumps(g_json))
    labels = tmp_path / "joined_labels.csv"
    labels.write_text(out.read_text())
    split = _write(
        tmp_path / "split.yaml",
        "captures:\n  ctu-test:\n    group_id: g\n    split: test\n"
        "held_out_scenarios: [ctu13-42-neris]\n",
    )
    # join_and_split needs all four splits; reuse the same graphs for other captures
    # that are fully normal via wildcard.
    files, extra = [g], []
    manifest = "captures:\n  ctu-test:\n    group_id: g\n    split: test\n"
    for name, sp in (("a", "train"), ("b", "validation"), ("c", "calibration")):
        cap = f"cap-{name}"
        p = tmp_path / f"{cap}.json"
        p.write_text(json.dumps(_synth_graphs(tmp_path, cap)))
        files.append(p)
        extra.append(f"{cap},*,1312966800000,1312966980000,benign,0")
        manifest += f"  {cap}:\n    group_id: g-{name}\n    split: {sp}\n"
    manifest += "held_out_scenarios: [ctu13-42-neris]\n"
    split.write_text(manifest)
    labels.write_text(out.read_text() + "\n".join(extra) + "\n")
    join_and_split(files, labels, split, tmp_path / "splits")
    ds = load_dataset(tmp_path / "splits" / "test.json")
    w0, w1, w2 = (gr["labels"] for gr in ds["graphs"])
    assert w0[0] == 1  # infected: botnet + background -> 1
    assert w0[1] == 0  # normal host, no background in window 0
    assert w1[1] == -1  # background flow touches normal host
    assert w2[1] == -1  # unmatched label string also makes window unknown


def test_ctu13_requires_timezone_and_no_overwrite(tmp_path):
    flows = [_flow("2011/08/10 09:00:10.5", "1", H, EXT, "From-Botnet")]
    with pytest.raises(ValueError, match="timezone"):
        _ctu(tmp_path, flows, timezone_name=None)
    summary, out = _ctu(tmp_path, flows, timezone_name="+03:00")
    # local 09:00:10.5 at +03:00 == 06:00:10.5Z
    assert [r for r in load_labels_csv(out) if r["label"] == 1][0][
        "start_ms"
    ] == 1312956010500
    with pytest.raises(FileExistsError):
        _ctu(tmp_path, flows, timezone_name="+03:00")


def test_ctu13_merges_overlapping_botnet_flows(tmp_path):
    flows = [
        _flow("2011/08/10 09:00:10.0", "10", H, EXT, "From-Botnet"),
        _flow("2011/08/10 09:00:15.0", "10", EXT, H, "To-Botnet"),
        _flow("2011/08/10 09:00:25.0", "1", H, EXT, "From-Botnet"),
    ]
    _, out = _ctu(tmp_path, flows, normal_ips=[])
    rows = [r for r in load_labels_csv(out) if r["label"] == 1]
    assert len(rows) == 1 and rows[0]["end_ms"] - rows[0]["start_ms"] == 16000


# ------------------------------------------------------------------------- CICIDS

CIC_HEADER = " Source IP, Destination IP, Timestamp, Flow Duration, Label\n"


def _cic(tmp_path, lines, **kw):
    path = _write(tmp_path / "cic.csv", CIC_HEADER + "\n".join(lines) + "\n")
    args = dict(
        csv_paths=[path],
        capture_id="cic",
        targets=["192.168.10.0/24"],
        out_path=tmp_path / "cic_labels.csv",
        timezone_name="-03:00",
    )
    args.update(kw)
    return convert_cicids2017(**args), args["out_path"]


def test_cicids_minute_widening_formats_and_benign_span(tmp_path):
    lines = [
        "192.168.10.50,172.16.0.1,7/7/2017 3:30,2000000,DoS Hulk",
        "172.16.0.1,192.168.10.50,07/07/2017 03:35:20 PM,1000000,Web Attack � Brute Force",
        "192.168.10.50,8.8.8.8,3/7/2017 8:55:12,500000,BENIGN",
        "1.1.1.1,2.2.2.2,3/7/2017 8:55,10,DoS Hulk",
    ]
    summary, out = _cic(
        tmp_path, lines, benign_span=("2017-07-03T09:00:00", "2017-07-03T17:00:00")
    )
    assert summary["flows_dropped_no_target_endpoint"] == 1
    rows = load_labels_csv(out)
    hulk = [r for r in rows if r["scenario"] == "cicids2017:dos-hulk"][0]
    # 03:30 local (-03:00) == 06:30Z; start floored to the minute (already is)
    assert hulk["start_ms"] == 1499409000000
    assert hulk["end_ms"] == hulk["start_ms"] + 60_000 + 2000
    web = [r for r in rows if r["scenario"] == "cicids2017:web-attack-brute-force"][0]
    # 03:35:20 PM = 15:35:20 local = 18:35:20Z; seconds present -> not widened
    assert web["start_ms"] == 1499452520000
    assert web["end_ms"] == web["start_ms"] + 1000
    zero = [r for r in rows if r["label"] == 0]
    assert [r["host_ip"] for r in zero] == ["192.168.10.50"]
    assert zero[0]["start_ms"] == 1499083200000 + 0  # 09:00 local == 12:00Z
    assert summary["rows_by_label"] == {"0": 1, "1": 2}


def test_cicids_benign_does_not_create_label_zero(tmp_path):
    lines = ["192.168.10.50,8.8.8.8,3/7/2017 8:55,500000,BENIGN"]
    summary, out = _cic(tmp_path, lines)
    assert summary["rows"] == 0
    assert load_labels_csv(out) == []


def test_cicids_requires_timezone_and_no_overwrite(tmp_path):
    lines = ["192.168.10.50,8.8.8.8,3/7/2017 8:55,5,DoS Hulk"]
    with pytest.raises(ValueError, match="timezone"):
        _cic(tmp_path, lines, timezone_name="")
    _cic(tmp_path, lines)
    with pytest.raises(FileExistsError):
        _cic(tmp_path, lines)


def test_cli_events_prints_summary(tmp_path, capsys):
    ev = _events(tmp_path, [f"c-test,{H},1000,2000,malicious,sliver"])
    cap = _captures(tmp_path)
    main(
        [
            "events",
            "--events",
            str(ev),
            "--captures",
            str(cap),
            "--out-labels",
            str(tmp_path / "l.csv"),
            "--out-split",
            str(tmp_path / "s.yaml"),
        ]
    )
    assert json.loads(capsys.readouterr().out)["rows"] == 1
    with open(tmp_path / "l.csv", newline="") as f:
        assert next(csv.reader(f)) == [
            "capture_id",
            "host_ip",
            "start_ms",
            "end_ms",
            "scenario",
            "label",
        ]
    with pytest.raises(SystemExit):
        main(
            [
                "events",
                "--events",
                str(ev),
                "--captures",
                str(cap),
                "--out-labels",
                str(tmp_path / "l.csv"),
                "--out-split",
                str(tmp_path / "s2.yaml"),
            ]
        )
