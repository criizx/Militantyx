"""CLI integration with generated PCAP bytes; never opens a network interface."""
import hashlib
import ipaddress
import json
import pathlib
import struct
import subprocess
import sys
import tempfile

exe = sys.argv[1]


def run(*args):
    return subprocess.run([exe, *args], capture_output=True, text=True, check=False)


def build_eth_ipv4(src_ip, dst_ip, proto, src_port, dst_port, total_len, tcp_flags=0x10):
    eth = bytes(12) + b'\x08\x00'
    if proto == 6:
        payload_len = total_len - 40
        transport = struct.pack('!HHIIBBHHH', src_port, dst_port, 1, 0, 0x50, tcp_flags, 4096, 0, 0) + bytes(payload_len)
    else:
        payload_len = total_len - 28
        transport = struct.pack('!HHHH', src_port, dst_port, 8 + payload_len, 0) + bytes(payload_len)
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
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


with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    path = root / 'fixture.pcap'
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    path.write_bytes(header)
    result = run('--pcap', str(path))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['source_exhausted'] is True
    assert 'Starting offline decode session' in result.stderr
    assert 'Decode stopped:' in result.stderr
    # One truncated Ethernet header, one out-of-scope ARP frame.
    data = b'abc'
    arp = bytes(12) + b'\x08\x06'
    path.write_bytes(header + struct.pack('<IIII', 1, 0, len(data), len(data)) + data
                     + struct.pack('<IIII', 2, 0, len(arp), len(arp)) + arp)
    result = run('--pcap', str(path))
    report = json.loads(result.stdout)
    assert result.returncode == 0
    assert report['records'] == 2 and report['rejected'] == 1 and report['outside_scope'] == 1
    assert report['records'] == report['accepted'] + report['rejected'] + report['outside_scope']
    # Offline input is not cut by the live-capture defaults.
    many = b''.join(struct.pack('<IIII', 3, i, len(arp), len(arp)) + arp for i in range(100001))
    path.write_bytes(header + many)
    report = json.loads(run('--pcap', str(path)).stdout)
    assert report['source_exhausted'] is True and report['records'] == 100001, report
    report = json.loads(run('--pcap', str(path), '--packets', '1').stdout)
    assert report['stop_reason'] == 'packet_limit' and not report['source_exhausted']
    path.write_bytes(header + b'partial')
    result = run('--pcap', str(path))
    assert result.returncode == 1 and json.loads(result.stdout)['stop_reason'] == 'error'
    assert 'Decode failed:' in result.stderr
    for args in [[], ['--bogus'], ['--pcap'], ['--pcap', str(path), '--seconds', '-1'],
                 ['--pcap', str(path), '--interface', 'never-open']]:
        assert run(*args).returncode == 1
    assert run('--help').returncode == 0
    assert run('extract', '--help').returncode == 0

    # End-to-end T01 extract CLI test + determinism check.
    t01_pcap = root / 't01.pcap'
    t01_records = [
        (0, build_eth_ipv4('10.0.0.10', '198.51.100.10', 6, 50000, 443, 60)),
        (1, build_eth_ipv4('198.51.100.10', '10.0.0.10', 6, 443, 50000, 100)),
        (2, build_eth_ipv4('10.0.0.10', '198.51.100.10', 6, 50000, 443, 80)),
        (59, build_eth_ipv4('198.51.100.10', '10.0.0.10', 6, 443, 50000, 60)),
        (60, build_eth_ipv4('10.0.0.10', '198.51.100.10', 6, 50000, 443, 120)),
        (60, build_eth_ipv4('10.0.0.20', '198.51.100.10', 17, 53000, 53, 70)),
        (61, build_eth_ipv4('198.51.100.10', '10.0.0.20', 17, 53, 53000, 90)),
        (119, build_eth_ipv4('198.51.100.10', '10.0.0.10', 6, 443, 50000, 40)),
        (120, build_eth_ipv4('10.0.0.10', '198.51.100.10', 6, 50000, 443, 60)),
    ]
    t01_bytes = header + b''.join(
        struct.pack('<IIII', sec, 0, len(frame), len(frame)) + frame for sec, frame in t01_records
    )
    t01_pcap.write_bytes(t01_bytes)
    expected_sha = hashlib.sha256(t01_bytes).hexdigest()

    out1 = root / 'run1'
    out2 = root / 'run2'
    for out_dir in (out1, out2):
        res = run('extract', '--pcap', str(t01_pcap), '--targets', '10.0.0.10,10.0.0.20',
                  '--window-ms', '60000', '--origin-ms', '0', '--feature-schema', 'v1', '--out', str(out_dir))
        assert res.returncode == 0, res.stderr
        ext_summary = json.loads(res.stdout)
        assert ext_summary['capture_id'] == expected_sha
        assert ext_summary['records'] == 9 and ext_summary['accepted'] == 9
        assert ext_summary['flows'] == 2 and ext_summary['slices'] == 4 and ext_summary['windows'] == 3

    for fname in ('graphs.json', 'flows.ndjson', 'flow-window-slices.ndjson', 'quality.json'):
        b1 = (out1 / fname).read_bytes()
        b2 = (out2 / fname).read_bytes()
        assert hashlib.sha256(b1).hexdigest() == hashlib.sha256(b2).hexdigest(), fname

    graphs = json.loads((out1 / 'graphs.json').read_text())
    assert graphs['schema_version'] == 1 and graphs['window_ms'] == 60000
    assert len(graphs['feature_names']) == 18 and len(graphs['graphs']) == 3
    assert graphs['graphs'][0]['node_ids'] == ['10.0.0.10', '10.0.0.20', '198.51.100.10']
    assert graphs['graphs'][0]['target_mask'] == [True, True, False]
    # Window quality status and per-edge byte totals (A->C 60+80 B in window 0; C->A 100 B).
    assert all(g['status'] == 'ok' and g['rejected_packets'] == 0 for g in graphs['graphs'])
    assert all('history_complete' not in g for g in graphs['graphs'])
    assert graphs['graphs'][0]['edges'] == [[0, 2], [2, 0]]
    assert graphs['graphs'][0]['edge_ip_bytes'] == [140, 160]

    # v1 gains no v2 quality keys; capture eligibility is reported.
    quality_v1 = json.loads((out1 / 'quality.json').read_text())
    assert 'feature_schema' not in quality_v1 and 'history_windows' not in quality_v1
    assert quality_v1['eligible'] is True and quality_v1['ineligible_reason'] is None
    assert quality_v1['windows_degraded'] == 0 and quality_v1['rejected_outside_windows'] == 0

    # The default schema is host-window-v2 with H=60.
    out_default = root / 'run_default'
    res = run('extract', '--pcap', str(t01_pcap), '--targets', '10.0.0.10,10.0.0.20', '--window-ms', '60000',
              '--origin-ms', '0', '--out', str(out_default))
    assert res.returncode == 0, res.stderr
    quality_default = json.loads((out_default / 'quality.json').read_text())
    assert quality_default['feature_schema'] == 'host-window-v2' and quality_default['history_windows'] == 60
    assert len(json.loads((out_default / 'graphs.json').read_text())['feature_names']) == 21

    # host-window-v2: 21 features, quality keys, deterministic, v1 prefix unchanged.
    v2_dirs = [root / 'run_v2a', root / 'run_v2b']
    for out_dir in v2_dirs:
        res = run('extract', '--pcap', str(t01_pcap), '--targets', '10.0.0.10,10.0.0.20', '--window-ms', '60000',
                  '--origin-ms', '0', '--feature-schema', 'v2', '--history-windows', '5', '--out', str(out_dir))
        assert res.returncode == 0, res.stderr
    for fname in ('graphs.json', 'flows.ndjson', 'flow-window-slices.ndjson', 'quality.json'):
        assert (v2_dirs[0] / fname).read_bytes() == (v2_dirs[1] / fname).read_bytes(), fname
    graphs_v2 = json.loads((v2_dirs[0] / 'graphs.json').read_text())
    assert graphs_v2['feature_names'][:18] == graphs['feature_names']
    assert graphs_v2['feature_names'][18:] == ['new_destination_fraction', 'beacon_regularity', 'beacon_period_log1p']
    assert len(graphs_v2['graphs']) == 3
    for g1, g2 in zip(graphs['graphs'], graphs_v2['graphs']):
        assert all(len(row) == 21 for row in g2['x'])
        assert [row[:18] for row in g2['x']] == g1['x']
    quality_v2 = json.loads((v2_dirs[0] / 'quality.json').read_text())
    assert quality_v2['feature_schema'] == 'host-window-v2' and quality_v2['history_windows'] == 5
    # 3 windows < H=5: every window is still history warm-up.
    assert [g['history_complete'] for g in graphs_v2['graphs']] == [False, False, False]
    assert quality_v2['windows_history_warmup'] == 3
    res = run('extract', '--pcap', str(t01_pcap), '--targets', '10.0.0.10', '--feature-schema', 'v2',
              '--out', str(root / 'run_v2_default'))
    assert res.returncode == 0
    assert json.loads((root / 'run_v2_default' / 'quality.json').read_text())['history_windows'] == 60

    # --history-windows is only valid with v2 and must be a positive integer.
    for extra in (['--feature-schema', 'v1', '--history-windows', '5'],
                  ['--feature-schema', 'v2', '--history-windows', '0'], ['--feature-schema', 'v3']):
        bad_out = root / 'bad_flags'
        res = run('extract', '--pcap', str(t01_pcap), '--targets', '10.0.0.10', *extra, '--out', str(bad_out))
        assert res.returncode == 1, extra
        assert not (bad_out / 'graphs.json').exists()

    # T05: non-monotonic timestamps fail extract cleanly without emitting graphs.json.
    bad_pcap = root / 'non_mono.pcap'
    bad_pcap.write_bytes(
        header
        + struct.pack('<IIII', 59, 0, len(t01_records[0][1]), len(t01_records[0][1])) + t01_records[0][1]
        + struct.pack('<IIII', 58, 0, len(t01_records[0][1]), len(t01_records[0][1])) + t01_records[0][1]
    )
    bad_out = root / 'bad_run'
    res = run('extract', '--pcap', str(bad_pcap), '--targets', '10.0.0.10', '--out', str(bad_out))
    assert res.returncode == 1
    # Streamed outputs are temporary until success: nothing (not even the new directory) is left behind.
    assert not bad_out.exists()

    # A malformed record degrades the window that contains it; a header-only capture is ineligible.
    truncated = t01_records[1][1][:14 + 20 + 10]
    degraded_records = [t01_records[0], (1, truncated)] + t01_records[2:]
    degraded_pcap = root / 'degraded.pcap'
    degraded_pcap.write_bytes(header + b''.join(
        struct.pack('<IIII', sec, 0, len(frame), len(frame)) + frame for sec, frame in degraded_records))
    res = run('extract', '--pcap', str(degraded_pcap), '--targets', '10.0.0.10,10.0.0.20', '--window-ms', '60000',
              '--origin-ms', '0', '--out', str(root / 'degraded'))
    assert res.returncode == 0, res.stderr
    degraded = json.loads((root / 'degraded' / 'graphs.json').read_text())['graphs']
    assert [(g['status'], g['rejected_packets']) for g in degraded] == [('degraded', 1), ('ok', 0), ('ok', 0)]
    quality_degraded = json.loads((root / 'degraded' / 'quality.json').read_text())
    assert quality_degraded['windows_degraded'] == 1 and quality_degraded['rejected'] == 1
    empty_pcap = root / 'empty.pcap'
    empty_pcap.write_bytes(header)
    res = run('extract', '--pcap', str(empty_pcap), '--targets', '10.0.0.10', '--out', str(root / 'empty'))
    assert res.returncode == 0, res.stderr
    quality_empty = json.loads((root / 'empty' / 'quality.json').read_text())
    assert quality_empty['eligible'] is False and quality_empty['ineligible_reason'] == 'no_records'

    # Existing output is never overwritten: any of the four files blocks the run and stays untouched.
    names = ('graphs.json', 'flows.ndjson', 'flow-window-slices.ndjson', 'quality.json')
    before = {name: (out1 / name).read_bytes() for name in names}
    res = run('extract', '--pcap', str(degraded_pcap), '--targets', '10.0.0.10', '--out', str(out1))
    assert res.returncode == 1 and 'Refusing to overwrite' in res.stderr
    assert {name: (out1 / name).read_bytes() for name in names} == before
    for name in names:
        blocked = root / f'blocked-{name}'
        blocked.mkdir()
        (blocked / name).write_text('keep')
        res = run('extract', '--pcap', str(t01_pcap), '--targets', '10.0.0.10', '--out', str(blocked))
        assert res.returncode == 1
        assert [p.name for p in blocked.iterdir()] == [name] and (blocked / name).read_text() == 'keep'

    # An existing directory without extract output is fine; capture ids are escaped in the stdout summary.
    reused = root / 'reused'
    reused.mkdir()
    (reused / 'notes.txt').write_text('mine')
    res = run('extract', '--pcap', str(t01_pcap), '--targets', '10.0.0.10', '--capture-id', 'a"b\\c',
              '--out', str(reused))
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)['capture_id'] == 'a"b\\c'
    assert (reused / 'notes.txt').read_text() == 'mine'

    # T01 records span 0..120 s: windows 0 and 1 are fully covered, the last one is partial.
    assert quality_v1['partial_edge_windows'] == ['2']
    assert quality_empty['partial_edge_windows'] == []

    # flows.ndjson stays ordered by sequence although a later short flow closes before an earlier long one.
    order_pcap = root / 'order.pcap'
    order_records = [
        (0, build_eth_ipv4('10.0.0.10', '198.51.100.10', 6, 50000, 443, 60)),
        (1, build_eth_ipv4('10.0.0.10', '198.51.100.10', 17, 53000, 53, 70)),
        (50, build_eth_ipv4('10.0.0.10', '198.51.100.10', 6, 50000, 443, 60)),
        (51, build_eth_ipv4('10.0.0.10', '198.51.100.10', 17, 53000, 53, 70)),
    ]
    order_pcap.write_bytes(header + b''.join(
        struct.pack('<IIII', sec, 0, len(frame), len(frame)) + frame for sec, frame in order_records))
    res = run('extract', '--pcap', str(order_pcap), '--targets', '10.0.0.10', '--out', str(root / 'order'))
    assert res.returncode == 0 and json.loads(res.stdout)['flows'] == 3
    flows = [json.loads(line) for line in (root / 'order' / 'flows.ndjson').read_text().splitlines()]
    assert [(f['flow_id'], f['protocol'], f['end_reason']) for f in flows] == [
        ('flow-0', 6, 'capture_end'), ('flow-1', 17, 'idle_timeout'), ('flow-2', 17, 'capture_end')]
