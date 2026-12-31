"""Build labels.csv (and split.yaml) from external ground-truth sources.

Subcommands: ``events`` (own testbed journal), ``ctu13`` (Argus .binetflow),
``cicids2017`` (CICFlowMeter "TrafficLabelling" CSV).

All outputs use the format read by ``labels.py``:
``capture_id,host_ip,start_ms,end_ms,scenario,label`` (epoch ms UTC). Existing
outputs are never overwritten. Adjacent/overlapping intervals of the same
(capture_id, host_ip, scenario, label) are merged and rows are sorted
deterministically. A JSON summary is printed to stdout.

Shared rule: label 0 is emitted only for explicitly verified normal evidence;
anything else is unknown (-1). Precedence at join time (``labels.py``) is
1 > -1 > 0, so unknown/benign rows never hide a malicious interval.

Notes on external formats:
* CTU-13 (Argus) flows and militantyx flows use different timeouts and
  segmentation, so labels are interval-based per host, never per flow_id.
  Label strings that match no known keyword (or several) are reported as
  unmatched/ambiguous and treated as unknown.
* CICFlowMeter timestamps often have minute resolution (``3/7/2017 8:55``), so
  the true flow start is anywhere inside that minute. Malicious intervals are
  widened to [floor(ts, minute), floor(ts, minute) + 60 s + duration] so the
  real activity is always covered (over-labelling by <= 1 minute is preferred
  to missing malicious windows). Timestamps carrying seconds are not widened.
"""

import argparse
import csv
import ipaddress
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import yaml

from .labels import VALID_SPLITS

LABEL_FIELDS = ["capture_id", "host_ip", "start_ms", "end_ms", "scenario", "label"]
EVENT_KINDS = ("benign", "malicious", "emulated_anomaly", "unknown")


# --------------------------------------------------------------------------- shared


def parse_timezone(text):
    """'+03:00' / '-03:00' / 'UTC' / 'Z' / IANA name -> tzinfo."""
    if text is None or not str(text).strip():
        raise ValueError("A --timezone is required for naive timestamps")
    text = str(text).strip()
    if text.upper() in ("UTC", "Z"):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})?", text)
    if m:
        delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0))
        return timezone(delta if m.group(1) == "+" else -delta)
    try:
        return ZoneInfo(text)
    except Exception as exc:
        raise ValueError(f"Unknown timezone {text!r}") from exc


def _to_ms(dt, tz):
    if dt.tzinfo is None:
        if tz is None:
            raise ValueError(f"Naive timestamp {dt.isoformat()} requires --timezone")
        dt = dt.replace(tzinfo=tz)
    delta = dt - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86_400 + delta.seconds) * 1000 + delta.microseconds // 1000


def parse_time_ms(raw, tz):
    """Epoch-ms integer or ISO-8601 -> epoch ms. Naive ISO needs ``tz``."""
    text = str(raw).strip()
    if not text:
        raise ValueError("Empty timestamp")
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    iso = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError as exc:
        raise ValueError(f"Unparseable timestamp {text!r}") from exc
    return _to_ms(dt, tz)


def _check_ipv4(text, what="host_ip"):
    try:
        ipaddress.IPv4Address(text)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 {what}: {text!r}") from exc


def _refuse_existing(*paths):
    for p in paths:
        if Path(p).exists():
            raise FileExistsError(f"Refusing to overwrite existing output: {p}")


def merge_rows(rows):
    """Merge adjacent/overlapping rows with same (capture, host, scenario, label); sort."""
    groups = {}
    for r in rows:
        key = (r["capture_id"], r["host_ip"], r["scenario"], r["label"])
        groups.setdefault(key, []).append((r["start_ms"], r["end_ms"]))
    merged = []
    for (cap, host, scen, label), spans in groups.items():
        spans.sort()
        cur_s, cur_e = spans[0]
        for s, e in spans[1:]:
            if s <= cur_e:
                cur_e = max(cur_e, e)
            else:
                merged.append((cap, host, cur_s, cur_e, scen, label))
                cur_s, cur_e = s, e
        merged.append((cap, host, cur_s, cur_e, scen, label))
    merged.sort()
    return [dict(zip(LABEL_FIELDS, m)) for m in merged]


def write_labels(rows, out_path):
    rows = merge_rows(rows) if rows else []
    with Path(out_path).open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=LABEL_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    by_label, by_scenario = {}, {}
    for r in rows:
        by_label[str(r["label"])] = by_label.get(str(r["label"]), 0) + 1
        key = f"{r['scenario']}|{r['label']}"
        by_scenario[key] = by_scenario.get(key, 0) + 1
    return {
        "out_labels": str(out_path),
        "rows": len(rows),
        "rows_by_label": dict(sorted(by_label.items())),
        "rows_by_scenario_label": dict(sorted(by_scenario.items())),
    }


def _read_csv(path, encoding="utf-8-sig"):
    with Path(path).open(
        "r", encoding=encoding, errors="replace", newline=""
    ) as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames:
            raise ValueError(f"{path}: no header")
        reader.fieldnames = [f.strip() for f in reader.fieldnames]
        for line_no, raw in enumerate(reader, start=2):
            yield (
                line_no,
                {
                    (k or ""): (v.strip() if isinstance(v, str) else v)
                    for k, v in raw.items()
                },
            )


def _require_columns(path, columns, needed):
    missing = [c for c in needed if c not in columns]
    if missing:
        raise ValueError(f"{path}: missing columns {missing}")


def _subtract(span, holes):
    """Remove sorted/merged `holes` from span=(lo, hi); returns list of pieces."""
    lo, hi = span
    pieces = []
    cur = lo
    for hs, he in holes:
        if he <= cur:
            continue
        if hs >= hi:
            break
        if hs > cur:
            pieces.append((cur, hs))
        cur = max(cur, he)
    if cur < hi:
        pieces.append((cur, hi))
    return pieces


def _merge_spans(spans):
    out = []
    for s, e in sorted(spans):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


# --------------------------------------------------------------------------- events


def convert_events(
    events_path,
    captures_path,
    out_labels,
    out_split,
    *,
    timezone_name=None,
    held_out=None,
):
    _refuse_existing(out_labels, out_split)
    tz = parse_timezone(timezone_name) if timezone_name else None

    captures = {}
    group_split = {}
    cap_rows = list(_read_csv(captures_path))
    for line_no, raw in cap_rows:
        if line_no == 2:
            _require_columns(
                captures_path, raw.keys(), ("capture_id", "group_id", "split")
            )
        cid, gid, split = raw["capture_id"], raw["group_id"], raw["split"]
        if not cid or not gid:
            raise ValueError(
                f"{captures_path} line {line_no}: empty capture_id/group_id"
            )
        if split not in VALID_SPLITS:
            raise ValueError(f"{captures_path} line {line_no}: invalid split {split!r}")
        if cid in captures:
            raise ValueError(
                f"{captures_path} line {line_no}: duplicate capture {cid!r}"
            )
        if group_split.setdefault(gid, split) != split:
            raise ValueError(f"Group {gid!r} assigned to multiple splits")
        captures[cid] = {"group_id": gid, "split": split}
    if not captures:
        raise ValueError(f"{captures_path}: no captures")

    rows = []
    kinds = {}
    for line_no, raw in _read_csv(events_path):
        if line_no == 2:
            _require_columns(
                events_path,
                raw.keys(),
                ("capture_id", "host_ip", "start", "end", "kind", "scenario"),
            )
        where = f"{events_path} line {line_no}"
        cid, host, kind, scen = (
            raw["capture_id"],
            raw["host_ip"],
            raw["kind"],
            raw["scenario"],
        )
        if cid not in captures:
            raise ValueError(f"{where}: capture_id {cid!r} missing from captures.csv")
        if kind not in EVENT_KINDS:
            raise ValueError(f"{where}: invalid kind {kind!r}")
        if host == "*":
            if kind in ("malicious", "emulated_anomaly"):
                raise ValueError(f"{where}: wildcard host not allowed for {kind}")
        else:
            try:
                _check_ipv4(host)
            except ValueError as exc:
                raise ValueError(f"{where}: {exc}") from exc
        try:
            start = parse_time_ms(raw["start"], tz)
            end = parse_time_ms(raw["end"], tz)
        except ValueError as exc:
            raise ValueError(f"{where}: {exc}") from exc
        if end < start:
            raise ValueError(f"{where}: end < start")
        if kind in ("malicious", "emulated_anomaly"):
            if captures[cid]["split"] != "test":
                raise ValueError(
                    f"{where}: {kind} event in capture {cid!r} whose split is "
                    f"{captures[cid]['split']!r}, not 'test'"
                )
            if not scen:
                raise ValueError(f"{where}: scenario required for {kind}")
        if kind == "malicious":
            label = 1
        elif kind == "emulated_anomaly":
            label, scen = 1, f"emulated:{scen}"
        elif kind == "benign":
            label, scen = 0, scen or "benign"
        else:
            label, scen = -1, scen or "unknown"
        kinds[kind] = kinds.get(kind, 0) + 1
        rows.append(
            {
                "capture_id": cid,
                "host_ip": host,
                "start_ms": start,
                "end_ms": end,
                "scenario": scen,
                "label": label,
            }
        )

    scenarios = sorted({r["scenario"] for r in rows if r["label"] == 1})
    held = sorted(set(held_out)) if held_out else scenarios
    manifest = {
        "captures": {cid: dict(captures[cid]) for cid in sorted(captures)},
        "held_out_scenarios": held,
    }
    summary = write_labels(rows, out_labels)
    with Path(out_split).open("x", encoding="utf-8") as stream:
        yaml.safe_dump(manifest, stream, sort_keys=True)
    summary.update(
        {
            "out_split": str(out_split),
            "events_by_kind": dict(sorted(kinds.items())),
            "held_out_scenarios": held,
        }
    )
    return summary


# --------------------------------------------------------------------------- CTU-13


def classify_ctu_label(text):
    """-> ('malicious'|'normal'|'unknown', 'ok'|'unmatched'|'ambiguous')."""
    low = text.lower()
    hits = [k for k in ("botnet", "normal", "background") if k in low]
    if not hits:
        return "unknown", "unmatched"
    if len(hits) > 1:
        return "unknown", "ambiguous"
    return {"botnet": "malicious", "normal": "normal", "background": "unknown"}[
        hits[0]
    ], "ok"


def _parse_ctu_time(text, tz):
    text = text.strip()
    for fmt in ("%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return _to_ms(datetime.strptime(text, fmt), tz)
        except ValueError:
            continue
    raise ValueError(f"Unparseable CTU-13 StartTime {text!r}")


def convert_ctu13(
    binetflow,
    capture_id,
    scenario,
    infected_ips,
    normal_ips,
    capture_start,
    capture_end,
    out_path,
    *,
    timezone_name,
):
    _refuse_existing(out_path)
    tz = parse_timezone(timezone_name)
    infected, normal = set(infected_ips), set(normal_ips or ())
    for ip in infected | normal:
        _check_ipv4(ip, "host")
    if infected & normal:
        raise ValueError(
            f"Hosts in both infected and normal lists: {sorted(infected & normal)}"
        )
    if not infected:
        raise ValueError("At least one infected IP is required")
    cs, ce = parse_time_ms(capture_start, tz), parse_time_ms(capture_end, tz)
    if ce <= cs:
        raise ValueError("--capture-end must be after --capture-start")

    rows = []
    non_normal = {ip: [] for ip in normal}
    unmatched, ambiguous = {}, {}
    n_flows = n_ignored = 0
    for line_no, raw in _read_csv(binetflow):
        if line_no == 2:
            _require_columns(
                binetflow,
                raw.keys(),
                ("StartTime", "Dur", "SrcAddr", "DstAddr", "Label"),
            )
        n_flows += 1
        src, dst = raw["SrcAddr"], raw["DstAddr"]
        ends = {src, dst}
        if not (ends & infected) and not (ends & normal):
            n_ignored += 1
            continue
        try:
            start = _parse_ctu_time(raw["StartTime"], tz)
            dur = float(raw["Dur"]) if raw["Dur"] else 0.0
        except ValueError as exc:
            raise ValueError(f"{binetflow} line {line_no}: {exc}") from exc
        if dur < 0:
            dur = 0.0
        end = start + int(round(dur * 1000))
        kind, status = classify_ctu_label(raw["Label"])
        if status == "unmatched":
            unmatched[raw["Label"]] = unmatched.get(raw["Label"], 0) + 1
        elif status == "ambiguous":
            ambiguous[raw["Label"]] = ambiguous.get(raw["Label"], 0) + 1
        for ip in ends & infected:
            if kind == "malicious":
                rows.append(_row(capture_id, ip, start, end, scenario, 1))
            elif kind != "normal":
                rows.append(_row(capture_id, ip, start, end, f"{scenario}:unknown", -1))
        if kind != "normal":
            for ip in ends & normal:
                non_normal[ip].append((start, end))
                rows.append(_row(capture_id, ip, start, end, f"{scenario}:unknown", -1))

    for ip, spans in non_normal.items():
        holes = _merge_spans(spans)
        for lo, hi in _subtract((cs, ce), holes):
            rows.append(_row(capture_id, ip, lo, hi, f"{scenario}:normal", 0))

    summary = write_labels(rows, out_path)
    summary.update(
        {
            "flows_read": n_flows,
            "flows_ignored_no_listed_host": n_ignored,
            "unmatched_label_strings": dict(sorted(unmatched.items())),
            "unmatched_flows": sum(unmatched.values()),
            "ambiguous_label_strings": dict(sorted(ambiguous.items())),
            "ambiguous_flows": sum(ambiguous.values()),
        }
    )
    return summary


def _row(cap, host, start, end, scen, label):
    return {
        "capture_id": cap,
        "host_ip": host,
        "start_ms": start,
        "end_ms": end,
        "scenario": scen,
        "label": label,
    }


# --------------------------------------------------------------------------- CIC-IDS2017

_CIC_FORMATS = (
    ("%d/%m/%Y %H:%M:%S", False),
    ("%d/%m/%Y %I:%M:%S %p", False),
    ("%d/%m/%Y %H:%M", True),
    ("%d/%m/%Y %I:%M %p", True),
)


def parse_cic_time(text, tz):
    """-> (epoch ms, minute_resolution). Day-first (d/m/Y) is assumed."""
    text = text.strip()
    for fmt, minute_only in _CIC_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return _to_ms(dt, tz), minute_only
    raise ValueError(f"Unparseable CIC-IDS2017 Timestamp {text!r}")


def normalize_attack(name):
    out = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return out or "unnamed"


def convert_cicids2017(
    csv_paths,
    capture_id,
    targets,
    out_path,
    *,
    timezone_name,
    benign_span=None,
    scenario_prefix="cicids2017",
):
    _refuse_existing(out_path)
    tz = parse_timezone(timezone_name)
    nets = [ipaddress.ip_network(t, strict=False) for t in targets]
    if not nets:
        raise ValueError("--targets is required")

    def is_target(ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in nets)

    span = None
    if benign_span:
        span = (parse_time_ms(benign_span[0], tz), parse_time_ms(benign_span[1], tz))
        if span[1] <= span[0]:
            raise ValueError("--benign-span END must be after START")

    rows = []
    seen_hosts = set()
    dropped = unlabeled = negative_dur = flows = widened = attack_in_span = 0
    for path in csv_paths:
        for line_no, raw in _read_csv(path):
            if line_no == 2:
                _require_columns(
                    path,
                    raw.keys(),
                    (
                        "Source IP",
                        "Destination IP",
                        "Timestamp",
                        "Flow Duration",
                        "Label",
                    ),
                )
            flows += 1
            hosts = {
                h for h in (raw["Source IP"], raw["Destination IP"]) if is_target(h)
            }
            if not hosts:
                dropped += 1
                continue
            seen_hosts |= hosts
            label_text = raw["Label"]
            if not label_text:
                unlabeled += 1
                continue
            if label_text.upper() == "BENIGN":
                continue  # benign flows alone never create label 0
            try:
                ts, minute_only = parse_cic_time(raw["Timestamp"], tz)
                dur_us = float(raw["Flow Duration"])
            except ValueError as exc:
                raise ValueError(f"{path} line {line_no}: {exc}") from exc
            if dur_us < 0:
                negative_dur += 1
                dur_us = 0.0
            dur_ms = int(round(dur_us / 1000))
            if minute_only:
                start = ts - ts % 60_000
                end = start + 60_000 + dur_ms
                widened += 1
            else:
                start, end = ts, ts + dur_ms
            if span and start < span[1] and end > span[0]:
                attack_in_span += 1
            scen = f"{scenario_prefix}:{normalize_attack(label_text)}"
            for h in hosts:
                rows.append(_row(capture_id, h, start, end, scen, 1))

    if span:
        for h in sorted(seen_hosts):
            rows.append(
                _row(capture_id, h, span[0], span[1], f"{scenario_prefix}:benign", 0)
            )

    summary = write_labels(rows, out_path)
    summary.update(
        {
            "flows_read": flows,
            "flows_dropped_no_target_endpoint": dropped,
            "flows_without_label": unlabeled,
            "negative_durations_clamped": negative_dur,
            "intervals_widened_to_minute": widened,
            "target_hosts_seen": len(seen_hosts),
            "attack_flows_overlapping_benign_span": attack_in_span,
        }
    )
    return summary


# --------------------------------------------------------------------------- CLI


def _build_parser():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    ev = sub.add_parser("events", help="own testbed journal -> labels.csv + split.yaml")
    ev.add_argument("--events", required=True)
    ev.add_argument("--captures", required=True)
    ev.add_argument("--out-labels", required=True)
    ev.add_argument("--out-split", required=True)
    ev.add_argument(
        "--timezone", help="e.g. +03:00 or Europe/Moscow (for naive ISO times)"
    )
    ev.add_argument("--held-out", nargs="*", help="default: all label-1 scenarios")

    ct = sub.add_parser("ctu13", help="CTU-13 .binetflow -> labels.csv")
    ct.add_argument("--binetflow", required=True)
    ct.add_argument("--capture-id", required=True)
    ct.add_argument("--scenario", required=True)
    ct.add_argument("--infected-ips", nargs="+", required=True)
    ct.add_argument("--normal-ips", nargs="*", default=[])
    ct.add_argument("--capture-start", required=True)
    ct.add_argument("--capture-end", required=True)
    ct.add_argument("--timezone", required=True)
    ct.add_argument("--out", required=True)

    ci = sub.add_parser("cicids2017", help="CICFlowMeter CSV -> labels.csv")
    ci.add_argument("--csv", nargs="+", required=True)
    ci.add_argument("--capture-id", required=True)
    ci.add_argument("--targets", nargs="+", required=True)
    ci.add_argument("--benign-span", nargs=2, metavar=("START", "END"))
    ci.add_argument("--scenario-prefix", default="cicids2017")
    ci.add_argument("--timezone", required=True)
    ci.add_argument("--out", required=True)
    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "events":
            summary = convert_events(
                args.events,
                args.captures,
                args.out_labels,
                args.out_split,
                timezone_name=args.timezone,
                held_out=args.held_out,
            )
        elif args.cmd == "ctu13":
            summary = convert_ctu13(
                args.binetflow,
                args.capture_id,
                args.scenario,
                args.infected_ips,
                args.normal_ips,
                args.capture_start,
                args.capture_end,
                args.out,
                timezone_name=args.timezone,
            )
        else:
            summary = convert_cicids2017(
                args.csv,
                args.capture_id,
                args.targets,
                args.out,
                timezone_name=args.timezone,
                benign_span=args.benign_span,
                scenario_prefix=args.scenario_prefix,
            )
    except (ValueError, FileExistsError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(summary, indent=2, allow_nan=False))


if __name__ == "__main__":
    sys.exit(main())
