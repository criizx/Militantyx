"""PCAP timing/padding perturbation for Experiment E5 (NetMasquerade-inspired robustness)."""

import argparse
import hashlib
import ipaddress
import json
import struct
from pathlib import Path

import numpy as np

PCAP_MAGICS = {
    0xD4C3B2A1: ("<", False),  # LE microsecond
    0xA1B2C3D4: (">", False),  # BE microsecond
    0x4D3CB2A1: ("<", True),  # LE nanosecond
    0xA1B23C4D: (">", True),  # BE nanosecond
}


def _ipv4_checksum(header_bytes):
    buf = bytearray(header_bytes)
    buf[10] = 0
    buf[11] = 0
    total = 0
    for i in range(0, len(buf), 2):
        word = (buf[i] << 8) | buf[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _read_pcap(path):
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        raise ValueError("Truncated PCAP global header")
    magic = struct.unpack(">I", raw[:4])[0]
    if magic not in PCAP_MAGICS:
        raise ValueError("Unsupported PCAP magic (classic PCAP only)")
    endian, nano = PCAP_MAGICS[magic]
    v_major, v_minor, thiszone, sigfigs, snaplen, link_type = struct.unpack(
        f"{endian}HHiiii", raw[4:24]
    )
    if v_major != 2 or v_minor != 4 or snaplen <= 0:
        raise ValueError("Unsupported PCAP version or invalid snaplen")
    if link_type != 1:
        raise ValueError("Only Ethernet link type (1) is supported")
    records = []
    offset = 24
    index = 0
    scale = 1 if nano else 1000
    max_frac = 1_000_000_000 if nano else 1_000_000
    while offset < len(raw):
        if offset + 16 > len(raw):
            raise ValueError(f"Truncated PCAP record header at offset {offset}")
        sec, frac, incl_len, orig_len = struct.unpack(
            f"{endian}IIII", raw[offset : offset + 16]
        )
        offset += 16
        if frac >= max_frac or incl_len > orig_len or offset + incl_len > len(raw):
            raise ValueError(f"Invalid PCAP record at index {index}")
        payload = raw[offset : offset + incl_len]
        offset += incl_len
        ts_ns = sec * 1_000_000_000 + frac * scale
        records.append(
            {
                "index": index,
                "ts_ns": ts_ns,
                "orig_len": orig_len,
                "data": payload,
            }
        )
        index += 1
    meta = {
        "raw_header": raw[:24],
        "endian": endian,
        "nano": nano,
        "snaplen": snaplen,
        "link_type": link_type,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    return meta, records


def _write_pcap(path, meta, records):
    endian = meta["endian"]
    nano = meta["nano"]
    scale = 1 if nano else 1000
    max_len = max((len(r["data"]) for r in records), default=0)
    snaplen = max(meta["snaplen"], max_len)
    header = bytearray(meta["raw_header"])
    struct.pack_into(f"{endian}I", header, 16, snaplen)
    chunks = [bytes(header)]
    for rec in records:
        ts_ns = rec["ts_ns"]
        sec = ts_ns // 1_000_000_000
        frac = (ts_ns % 1_000_000_000) // scale
        data = rec["data"]
        incl_len = len(data)
        orig_len = max(rec["orig_len"], incl_len)
        chunks.append(struct.pack(f"{endian}IIII", sec, frac, incl_len, orig_len))
        chunks.append(data)
    out_bytes = b"".join(chunks)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("xb") as stream:
        stream.write(out_bytes)
    return hashlib.sha256(out_bytes).hexdigest()


def _parse_ipv4_endpoints(frame):
    if len(frame) < 34:
        return None
    ether_type = struct.unpack(">H", frame[12:14])[0]
    if ether_type != 0x0800:
        return None
    ver_ihl = frame[14]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(frame) < 14 + ihl:
        return None
    total_len = struct.unpack(">H", frame[16:18])[0]
    if total_len < ihl:
        return None
    frag = struct.unpack(">H", frame[20:22])[0]
    if (frag & 0xBFFF) != 0:
        return None
    proto = frame[23]
    if proto not in (6, 17):
        return None
    src_ip = str(ipaddress.IPv4Address(frame[26:30]))
    dst_ip = str(ipaddress.IPv4Address(frame[30:34]))
    ip_payload = total_len - ihl
    trans_offset = 14 + ihl
    if proto == 6:
        if ip_payload < 20 or len(frame) < trans_offset + 20:
            return None
        tcp_len = (frame[trans_offset + 12] >> 4) * 4
        if tcp_len < 20 or tcp_len > ip_payload or len(frame) < trans_offset + tcp_len:
            return None
    else:
        if ip_payload < 8 or len(frame) < trans_offset + 8:
            return None
        udp_len = struct.unpack(">H", frame[trans_offset + 4 : trans_offset + 6])[0]
        if udp_len < 8 or udp_len > ip_payload:
            return None
    return {
        "ihl": ihl,
        "total_len": total_len,
        "proto": proto,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "payload_truncated": len(frame) - 14 < total_len,
    }


def _pad_ipv4_packet(frame, info, pad_bytes, mtu):
    if pad_bytes <= 0 or info["total_len"] >= mtu:
        return frame, 0
    actual_pad = min(pad_bytes, mtu - info["total_len"])
    new_total = info["total_len"] + actual_pad
    buf = bytearray(frame)
    struct.pack_into(">H", buf, 16, new_total)
    if info["proto"] == 17:
        trans_offset = 14 + info["ihl"]
        old_udp_len = struct.unpack(">H", buf[trans_offset + 4 : trans_offset + 6])[0]
        struct.pack_into(">H", buf, trans_offset + 4, old_udp_len + actual_pad)
        # Zero UDP checksum (allowed by RFC 768 for IPv4) since payload length changed.
        struct.pack_into(">H", buf, trans_offset + 6, 0)
    checksum = _ipv4_checksum(buf[14 : 14 + info["ihl"]])
    struct.pack_into(">H", buf, 24, checksum)
    if not info["payload_truncated"]:
        # Extend packet bytes to cover new IP total length (preserve Ethernet padding if larger).
        needed = 14 + new_total
        if len(buf) < needed:
            buf.extend(bytes(needed - len(buf)))
    return bytes(buf), actual_pad


def perturb_pcap(
    input_path,
    output_path,
    *,
    attacker_ips,
    delay_max_s=0.0,
    pad_max_bytes=0,
    mtu=1500,
    direction="both",
    seed=42,
    manifest_path=None,
):
    if delay_max_s < 0 or pad_max_bytes < 0 or mtu < 68 or not attacker_ips:
        raise ValueError("Invalid perturbation parameters")
    if direction not in ("src", "dst", "both"):
        raise ValueError("direction must be 'src', 'dst', or 'both'")
    target_ips = {str(ipaddress.IPv4Address(ip.strip())) for ip in attacker_ips}
    meta, records = _read_pcap(input_path)
    rng = np.random.default_rng(seed)

    counts = {
        "total_records": len(records),
        "matched_attacker_packets": 0,
        "delayed_packets": 0,
        "padded_packets": 0,
        "total_added_pad_bytes": 0,
        "skipped_non_target_or_unsupported": 0,
    }
    perturbed = []
    for rec in records:
        info = _parse_ipv4_endpoints(rec["data"])
        matched = False
        if info is not None:
            if direction == "src":
                matched = info["src_ip"] in target_ips
            elif direction == "dst":
                matched = info["dst_ip"] in target_ips
            else:
                matched = info["src_ip"] in target_ips or info["dst_ip"] in target_ips
        if not matched:
            counts["skipped_non_target_or_unsupported"] += 1
            perturbed.append(dict(rec))
            continue
        counts["matched_attacker_packets"] += 1
        new_ts = rec["ts_ns"]
        if delay_max_s > 0:
            delta_ns = int(round(float(rng.uniform(0.0, delay_max_s)) * 1_000_000_000))
            if delta_ns > 0:
                new_ts += delta_ns
                counts["delayed_packets"] += 1
        new_data = rec["data"]
        new_orig = rec["orig_len"]
        if pad_max_bytes > 0:
            draw_pad = int(rng.integers(0, pad_max_bytes + 1))
            new_data, added = _pad_ipv4_packet(new_data, info, draw_pad, mtu)
            if added > 0:
                new_orig = max(new_orig + added, len(new_data))
                counts["padded_packets"] += 1
                counts["total_added_pad_bytes"] += added
        perturbed.append(
            {
                "index": rec["index"],
                "ts_ns": new_ts,
                "orig_len": new_orig,
                "data": new_data,
            }
        )
    # Restore non-decreasing timestamps required by strict offline extraction.
    perturbed.sort(key=lambda r: (r["ts_ns"], r["index"]))
    out_sha256 = _write_pcap(output_path, meta, perturbed)

    manifest = {
        "transformation": "e5_netmasquerade_inspired_perturbation",
        "source_pcap": str(input_path),
        "source_sha256": meta["sha256"],
        "output_pcap": str(output_path),
        "output_sha256": out_sha256,
        "attacker_ips": sorted(target_ips),
        "direction": direction,
        "delay_max_s": float(delay_max_s),
        "pad_max_bytes": int(pad_max_bytes),
        "mtu": int(mtu),
        "seed": int(seed),
        "counts": counts,
        "note": "Offline PCAP perturbation measures detector sensitivity; it does not prove protocol liveness.",
    }
    if manifest_path is not None:
        m_path = Path(manifest_path)
        m_path.parent.mkdir(parents=True, exist_ok=True)
        with m_path.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(manifest, indent=2, allow_nan=False) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--attacker-ips", nargs="+", required=True)
    parser.add_argument("--delay-max-s", type=float, default=0.0)
    parser.add_argument("--pad-max-bytes", type=int, default=0)
    parser.add_argument("--mtu", type=int, default=1500)
    parser.add_argument("--direction", choices=["src", "dst", "both"], default="both")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--manifest")
    args = parser.parse_args()
    try:
        manifest = perturb_pcap(
            args.input,
            args.output,
            attacker_ips=args.attacker_ips,
            delay_max_s=args.delay_max_s,
            pad_max_bytes=args.pad_max_bytes,
            mtu=args.mtu,
            direction=args.direction,
            seed=args.seed,
            manifest_path=args.manifest,
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(manifest, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
