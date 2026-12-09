#!/bin/bash
# Build the emberpow C extension and run its tests on several Python versions.
set -e
SRC="$(cd "$(dirname "$0")/.." && pwd)"
for v in 3.10 3.13; do
  echo "== python $v"
  docker run --rm -v "$SRC":/src:ro "python:$v-bookworm" bash -c '
    set -e
    cp -r /src /w && cd /w
    pip install -q --root-user-action=ignore ".[test]" 2>&1 | tail -2
    cd /tmp && cp -r /w/tests . && python -m pytest -q tests 2>&1 | tail -3
    python -c "import emberpow; print(\"implementation:\", emberpow.IMPLEMENTATION)"'
done
