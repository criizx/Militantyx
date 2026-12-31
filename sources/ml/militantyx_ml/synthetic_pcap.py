"""Synthetic PCAP generators shared by the E2E test and the dashboard demo (wiring checks only)."""

import ipaddress
import random
import struct


def eth_ipv4(src_ip, dst_ip, proto, src_port, dst_port, total_len, tcp_flags=0x10):
    eth = bytes(12) + b"\x08\x00"
    if proto == 6:
        payload_len = max(0, total_len - 40)
        transport = struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            1,
            0,
            0x50,
            tcp_flags,
            4096,
            0,
            0,
        ) + bytes(payload_len)
    else:
        payload_len = max(0, total_len - 28)
        transport = struct.pack(
            "!HHHH", src_port, dst_port, 8 + payload_len, 0
        ) + bytes(payload_len)
    ip_hdr = struct.pack(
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
    return eth + ip_hdr + transport


def write_pcap(path, records):
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for sec, usec, frame in records:
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def _background(rng, base, w):
    """Seeded benign variation so normal windows are not identical copies."""
    records = []
    for i in range(rng.randint(0, 6)):
        sec, usec = base + rng.randint(11, 55), rng.randrange(1_000_000)
        size = rng.randint(60, 1400)
        if rng.random() < 0.5:
            frame = eth_ipv4("10.0.0.10", "198.51.100.10", 6, 50000 + w, 443, size)
        else:
            frame = eth_ipv4("198.51.100.10", "10.0.0.10", 6, 443, 50000 + w, size)
        records.append((sec, usec, frame))
    for _ in range(rng.randint(0, 2)):
        sec, usec = base + rng.randint(15, 55), rng.randrange(1_000_000)
        port = 54000 + w
        records.append(
            (sec, usec, eth_ipv4("10.0.0.20", "198.51.100.20", 17, port, 53, 72))
        )
        records.append(
            (sec, usec + 1, eth_ipv4("198.51.100.20", "10.0.0.20", 17, 53, port, 96))
        )
    if rng.random() < 0.3:
        sec = base + rng.randint(20, 50)
        size = rng.randint(80, 600)
        records.append(
            (sec, 0, eth_ipv4("10.0.0.20", "198.51.100.30", 6, 52000 + w, 443, size))
        )
    return records


def generate_session_pcap(
    path, n_windows, *, attack_windows=(), beacon_windows=(), background_seed=None
):
    """Write a classic PCAP; ``background_seed`` adds seeded benign variation."""
    rng = random.Random(background_seed) if background_seed is not None else None
    records = []
    for w in range(n_windows):
        base = w * 60
        if rng is not None:
            records.extend(_background(rng, base, w))
        # Normal workstation 10.0.0.10 <-> 198.51.100.10 (TCP HTTPS)
        records.append(
            (
                base + 1,
                0,
                eth_ipv4("10.0.0.10", "198.51.100.10", 6, 50000 + w, 443, 80, 0x02),
            )
        )
        records.append(
            (
                base + 2,
                0,
                eth_ipv4("198.51.100.10", "10.0.0.10", 6, 443, 50000 + w, 120, 0x12),
            )
        )
        records.append(
            (
                base + 10,
                0,
                eth_ipv4("10.0.0.10", "198.51.100.10", 6, 50000 + w, 443, 90, 0x10),
            )
        )
        # Normal workstation 10.0.0.20 <-> 198.51.100.20 (UDP DNS)
        records.append(
            (
                base + 5,
                0,
                eth_ipv4("10.0.0.20", "198.51.100.20", 17, 53000 + w, 53, 72),
            )
        )
        records.append(
            (
                base + 6,
                0,
                eth_ipv4("198.51.100.20", "10.0.0.20", 17, 53, 53000 + w, 96),
            )
        )
        if w in attack_windows:
            # High fan-out + heavy outbound burst from 10.0.0.10 to 8 new destinations
            for idx in range(8):
                dst = f"203.0.113.{idx + 1}"
                for burst in range(4):
                    records.append(
                        (
                            base + 20 + idx,
                            burst * 50000,
                            eth_ipv4("10.0.0.10", dst, 6, 60000 + idx, 8443, 900, 0x10),
                        )
                    )
        if w in beacon_windows:
            # Periodic small-UDP beacon from 10.0.0.20 to one new external IP
            for tick in range(5):
                records.append(
                    (
                        base + 12 + tick * 10,
                        0,
                        eth_ipv4("10.0.0.20", "192.0.2.77", 17, 41000, 4444, 60),
                    )
                )
    records.sort(key=lambda r: (r[0], r[1]))
    write_pcap(path, records)
