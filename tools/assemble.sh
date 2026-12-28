#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

find .parts -type f -name 'part.00' -print0 | sort -z | while IFS= read -r -d '' f; do
  d=$(dirname "$f")
  rel=${d#.parts/}
  mkdir -p "$(dirname "$rel")"
  cat "$d"/part.* | base64 -d > "$rel"
  echo "assembled $rel ($(wc -c < "$rel") bytes)"
done

rm -rf .parts
