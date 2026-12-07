#!/usr/bin/env bash
#
# Local equivalent of .github/workflows/ontology-pr.yml:
# validate every OKF bundle in the working tree, then impact --base <rev>
# --fail-on-breaking. Bundles that exist only at the base (deletions) are
# included in the impact step.
#
#   ./scripts/pr-check.sh              # vs origin/main
#   ./scripts/pr-check.sh origin/main
#   make pr-check BASE=HEAD

set -euo pipefail

BASE="${1:-${BASE:-origin/main}}"
TMP="${TMPDIR:-/tmp}/okf-pr-check-$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT

{
  for d in demo/bundles/* bundles/*; do
    [ -d "$d" ] || continue
    if find "$d" -type f -name '*.md' -print -quit 2>/dev/null | grep -q .; then
      printf '%s\n' "$d"
    fi
  done
  git ls-tree -d --name-only "$BASE" -- demo/bundles/ bundles/ 2>/dev/null || true
} | sed 's#/$##' | sort -u > "$TMP/bundles.txt"

if [ ! -s "$TMP/bundles.txt" ]; then
  echo "error: no OKF bundles found in the working tree or at $BASE" >&2
  exit 1
fi

rc=0
while IFS= read -r bundle; do
  echo "==> $bundle  (base $BASE)"
  if [ -d "$bundle" ]; then
    python -m sovereign_okf.cli validate --bundle "$bundle" || rc=$?
  else
    echo "skipping validate for removed bundle $bundle"
  fi
  set +e
  python -m sovereign_okf.cli impact \
    --new "$bundle" \
    --base "$BASE" \
    --fail-on-breaking
  ir=$?
  set -e
  if [ "$ir" -ne 0 ]; then
    rc=$ir
  fi
done < "$TMP/bundles.txt"
exit "$rc"
