#!/usr/bin/env bash
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"

shell_files=()
while IFS= read -r -d '' file; do
    shell_files+=("$file")
done < <(find "$repo_root/.githooks" "$repo_root/scripts" -type f ! -name '.*' -print0)

# `bash -n a b` parses only a, so check the files one by one.
for file in "${shell_files[@]}"; do
    bash -n "$file"
done

if command -v shellcheck >/dev/null 2>&1; then
    shellcheck "${shell_files[@]}"
fi

"$repo_root/scripts/check-format.sh"
"$repo_root/scripts/run-tests.sh"
