#!/usr/bin/env bash
# Convert any capture into a classic, time-ordered PCAP for `militantyx extract`.
# Usage: scripts/prepare-pcap.sh INPUT OUTPUT   (JSON summary goes to stdout)
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 INPUT OUTPUT" >&2
    exit 2
fi

input="$1"
output="$2"

for tool in editcap reordercap capinfos; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' not found." >&2
        echo "install Wireshark CLI tools: 'brew install wireshark' (macOS) or 'apt install tshark' (Debian/Ubuntu)." >&2
        exit 1
    fi
done

if [[ ! -f "$input" ]]; then
    echo "error: input not found: $input" >&2
    exit 1
fi
if [[ -e "$output" ]]; then
    echo "error: refusing to overwrite existing output: $output" >&2
    exit 1
fi

sha256_of() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | cut -d' ' -f1
    else
        shasum -a 256 "$file" | cut -d' ' -f1
    fi
}

packet_count() {
    capinfos -c -M "$1" | sed -n 's/^Number of packets: *//p' | tr -d ' ,' | head -n 1
}

info_field() {
    local file="$1" key="$2"
    capinfos "$file" | sed -n "s/^${key}: *//p" | head -n 1
}

out_dir="$(dirname "$output")"
tmp_dir="$(mktemp -d "$out_dir/.prepare-pcap.XXXXXX")"
cleanup() {
    rm -rf "$tmp_dir"
}
trap cleanup EXIT

tmp_edit="$tmp_dir/edited.pcap"
tmp_sorted="$tmp_dir/sorted.pcap"

count_before="$(packet_count "$input")"
# capinfos prints "File timestamp precision: nanoseconds (9)"; older builds use "Time precision".
precision="$(info_field "$input" 'File timestamp precision')"
if [[ -z "$precision" ]]; then
    precision="$(info_field "$input" 'Time precision')"
fi
link_type="$(info_field "$input" 'Data link type')"
if [[ -z "$link_type" ]]; then
    link_type="$(info_field "$input" 'File encapsulation')"
fi

out_format="pcap"
if [[ "$precision" == *[Nn]anosecond* ]]; then
    out_format="nsecpcap"
fi

editcap -F "$out_format" "$input" "$tmp_edit" >&2
if ! reorder_log="$(reordercap "$tmp_edit" "$tmp_sorted" 2>&1)"; then
    echo "$reorder_log" >&2
    echo "error: reordercap failed" >&2
    exit 1
fi
echo "$reorder_log" >&2

# reordercap prints e.g. "5 frames, 2 out of order"
out_of_order="$(printf '%s\n' "$reorder_log" | sed -n 's/.*frames, \([0-9][0-9]*\) out of order.*/\1/p' | head -n 1)"
if [[ -z "$out_of_order" ]]; then
    echo "error: could not parse reordercap output" >&2
    exit 1
fi

count_after="$(packet_count "$tmp_sorted")"
if [[ -z "$count_before" || "$count_before" != "$count_after" ]]; then
    echo "error: packet count mismatch (before=$count_before after=$count_after)" >&2
    exit 1
fi

mv -n "$tmp_sorted" "$output"
if [[ -e "$tmp_sorted" ]]; then
    echo "error: could not move result to $output" >&2
    exit 1
fi

reordered=false
if [[ "$out_of_order" != "0" ]]; then
    reordered=true
fi

python3 - "$input" "$(sha256_of "$input")" "$output" "$(sha256_of "$output")" \
    "$count_before" "$count_after" "$reordered" "$out_of_order" \
    "$link_type" "$out_format" <<'PY'
import json
import sys

(inp, inp_sha, out, out_sha, before, after, reordered, ooo, link, fmt) = sys.argv[1:]
print(
    json.dumps(
        {
            "input": inp,
            "input_sha256": inp_sha,
            "output": out,
            "output_sha256": out_sha,
            "packets_before": int(before),
            "packets_after": int(after),
            "reordered": reordered == "true",
            "out_of_order_packets": int(ooo),
            "link_type": link,
            "output_format": fmt,
        },
        indent=2,
    )
)
PY
