#!/usr/bin/env bash
#
# Local equivalent of .github/workflows/ontology-pr.yml:
# validate every OKF bundle in the working tree, then impact --base <rev>
# --fail-on-breaking. Bundles that exist only at the base (deletions) are
# included in the impact step.
#
# A breaking change passes only with a migration note, exactly as in CI. Locally there is no pull
# request, so supply the description the PR would carry:
#
#   PR_BODY_FILE=body.md ./scripts/pr-check.sh     # file with a "## Migration note" section
#   PR_BODY="$(cat body.md)" ./scripts/pr-check.sh # or inline
#
# With neither set, a breaking change fails. A non-breaking change passes with an informational report.
#
#   ./scripts/pr-check.sh              # vs origin/main
#   ./scripts/pr-check.sh origin/main
#   make pr-check BASE=HEAD
set -euo pipefail
BASE="${1:-${BASE:-origin/main}}"
HERE="$(cd "$(dirname "$0")" && pwd)"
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
note_args=()
if [ -n "${PR_BODY_FILE:-}" ]; then
  note_args=(--body-file "$PR_BODY_FILE")
fi
rc=0
while IFS= read -r bundle; do
  echo "==> $bundle  (base $BASE)"
  if [ -d "$bundle" ]; then
    python -m sovereign_okf.cli validate --bundle "$bundle" || rc=$?
  else
    echo "skipping validate for removed bundle $bundle"
  fi
  part="$TMP/impact-$(printf '%s' "$bundle" | tr '/ ' '__').md"
  set +e
  python -m sovereign_okf.cli impact \
    --new "$bundle" \
    --base "$BASE" \
    --out "$part" \
    --fail-on-breaking
  ir=$?
  set -e
  if [ -f "$part" ]; then
    cat "$part"
  fi
  if [ "$ir" -ne 0 ]; then
    if [ -f "$part" ] && grep -Eq '\*\*[1-9][0-9]* breaking\*\*' "$part"; then
      # Breaking: allowed only with a migration note (same rule as the CI gate).
      set +e
      python "$HERE/check_migration_note.py" --report "$part" ${note_args[@]+"${note_args[@]}"}
      nr=$?
      set -e
      if [ "$nr" -ne 0 ]; then
        rc=$nr
      fi
    else
      rc=$ir
    fi
  fi
done < "$TMP/bundles.txt"
exit "$rc"
