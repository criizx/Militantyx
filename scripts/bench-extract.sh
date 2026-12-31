#!/usr/bin/env bash
# Build a Release extractor and run the E8 synthetic extractor benchmark.
# Usage: scripts/bench-extract.sh [extra bench_extract args, e.g. --packets N --repeat N]
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

if [[ -d "$repo_root/.venv/bin" ]]; then
    PATH="$repo_root/.venv/bin:$PATH"
fi

cmake -S . -B .build/bench -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF
cmake --build .build/bench --parallel

extractor="$(find .build/bench -maxdepth 2 -type f -name militantyx -perm -u+x | head -n 1)"
if [[ -z "$extractor" ]]; then
    echo "error: militantyx binary not found under .build/bench" >&2
    exit 1
fi

out_dir="artifacts/bench-$(date -u +%Y%m%dT%H%M%SZ)"
python3 -m militantyx_ml.bench_extract \
    --extractor "$extractor" \
    --out "$out_dir" \
    --build-type Release \
    "$@"
