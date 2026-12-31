#!/usr/bin/env bash
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

if [[ -d "$repo_root/.venv/bin" ]]; then
    PATH="$repo_root/.venv/bin:$PATH"
fi

extractor=".build/checks/militantyx"
if [[ ! -f .build/checks/CMakeCache.txt ]]; then
    cmake -S . -B .build/checks -G Ninja \
        -DCMAKE_BUILD_TYPE=Debug \
        -DBUILD_TESTING=ON
fi
# Always build: an existing binary may be older than the sources.
cmake --build .build/checks --parallel --target militantyx

python3 -m militantyx_ml.dashboard_demo \
    --extractor "$extractor" \
    --extracts demo-data \
    --results demo-results \
    "$@"
