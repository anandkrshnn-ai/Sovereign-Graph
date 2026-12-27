#!/usr/bin/env bash
#
# Create two throwaway branches that exercise .github/workflows/ontology-pr.yml.
#
#   ./scripts/demo-ontology-pr.sh              # branch from origin/main
#   ./scripts/demo-ontology-pr.sh origin/main
#   ./scripts/demo-ontology-pr.sh --force      # reset the demo branches if they exist
#
#   demo/ontology-add-metric   adds a metric              -> the check should PASS
#   demo/ontology-breaking     deprecates a metric and
#                              drops a classification tag -> FAILS without a migration note,
#                                                            PASSES once the PR body has one
#
# The script runs the same gate as CI (scripts/pr-check.sh: validate + impact + migration-note check)
# on each branch and prints the result before giving you the push / `gh pr create` commands.
# Nothing is pushed. Existing demo branches are left alone unless you pass --force.
set -euo pipefail
FORCE=0
BASE="origin/main"
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    -*) echo "error: unknown option $arg" >&2; exit 2 ;;
    *) BASE="$arg" ;;
  esac
done
BUNDLE="demo/bundles/acme_retail"
# gh pr create wants the branch name (main), not origin/main
PR_BASE="${BASE#origin/}"
STARTING_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
ADD_BRANCH="demo/ontology-add-metric"
BREAK_BRANCH="demo/ontology-breaking"
if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree is dirty; commit or stash first" >&2
  exit 1
fi
if [ -z "$(git config user.email || true)" ]; then
  echo "error: set git user.name and user.email before running this" >&2
  exit 1
fi
for b in "$ADD_BRANCH" "$BREAK_BRANCH"; do
  if git show-ref --verify --quiet "refs/heads/$b"; then
    if [ "$FORCE" -eq 0 ]; then
      echo "error: branch $b already exists; delete it or rerun with --force" >&2
      exit 1
    fi
  fi
done
# The demo branches start from $BASE, which may not contain the gate scripts yet. Keep our copies aside.
WORK="$(mktemp -d)"
cp scripts/pr-check.sh scripts/check_migration_note.py "$WORK/"
printf '## Summary\nDemo pull request body with no migration note.\n' > "$WORK/body-without-note.md"
printf '## Summary\nDeprecates gross-margin.\n\n## Migration note\nDashboards that read metrics/gross-margin move to a successor metric before the next close.\n' \
  > "$WORK/body-with-note.md"
restore() {
  git checkout --quiet "$STARTING_BRANCH"
  rm -rf "$WORK"
}
trap restore EXIT
run_gate() {
  local label="$1" body_file="$2"
  echo "==> gate on $label (validate + impact --base $BASE + migration-note check; PR body: $(basename "$body_file"))"
  local rc=0
  PR_BODY_FILE="$body_file" bash "$WORK/pr-check.sh" "$BASE" || rc=$?
  echo "    gate exit $rc"
  return "$rc"
}
echo "==> building $ADD_BRANCH from $BASE"
git checkout --quiet -B "$ADD_BRANCH" "$BASE"
cat > "$BUNDLE/metrics/refund-rate.md" <<'METRIC'
---
type: Metric
title: Refund Rate
description: Refunded orders as a share of delivered orders, per period.
tags: [finance, refunds, headline-metric]
generated: { by: human:jsmith@acme, at: 2026-12-01T10:00:00Z }
verified:
  - { by: human:jsmith@acme, at: 2026-12-02T09:00:00Z }
status: stable
stale_after: 2027-06-30T00:00:00Z
sources:
  - id: orders
    resource: tables/orders.md
    title: Customer Orders
    author: human:kliu@acme
    last_modified: 2026-07-01T16:00:00Z
---
# Definition
Refund rate for a period is refunded orders divided by delivered orders in the
same period. Status semantics come from [`tables/orders`](../tables/orders.md);
recognition timing follows the
[`policies/revenue-recognition`](../policies/revenue-recognition.md) policy.
METRIC
git add "$BUNDLE/metrics/refund-rate.md"
git commit --quiet -m "feat(bundle): add refund-rate metric

Non-breaking: one new verified metric that links to existing concepts."
ADD_RC=0
run_gate "$ADD_BRANCH" "$WORK/body-without-note.md" || ADD_RC=$?
echo "==> building $BREAK_BRANCH from $BASE"
git checkout --quiet -B "$BREAK_BRANCH" "$BASE"
python3 - <<'PY'
from pathlib import Path
bundle = Path("demo/bundles/acme_retail")
metric = bundle / "metrics" / "gross-margin.md"
metric.write_text(metric.read_text().replace("status: stable", "status: deprecated", 1))
orders = bundle / "tables" / "orders.md"
orders.write_text(orders.read_text().replace(
    "tags: [sales, orders, revenue]", "tags: [sales, orders]", 1))
PY
git add "$BUNDLE/metrics/gross-margin.md" "$BUNDLE/tables/orders.md"
git commit --quiet -m "refactor(bundle)!: deprecate gross-margin and drop the revenue tag

Deliberately breaking, to prove the ontology gate fails a PR that needs a
migration: deprecating a metric affects every concept that depends on it, and
removing a classification tag changes what policy allows."
BREAK_RC=0
run_gate "$BREAK_BRANCH" "$WORK/body-without-note.md" || BREAK_RC=$?
NOTE_RC=0
run_gate "$BREAK_BRANCH" "$WORK/body-with-note.md" || NOTE_RC=$?
echo
if [ "$ADD_RC" -eq 0 ] && [ "$BREAK_RC" -ne 0 ] && [ "$NOTE_RC" -eq 0 ]; then
  echo "Local gate matches the expectation: add-metric passed (exit $ADD_RC); breaking failed without a"
  echo "migration note (exit $BREAK_RC) and passed with one (exit $NOTE_RC)."
else
  echo "warning: expected add-metric=0, breaking-without-note!=0, breaking-with-note=0; got $ADD_RC / $BREAK_RC / $NOTE_RC" >&2
fi
echo
echo "Both branches are ready. Nothing was pushed. To open the pull requests:"
echo
echo "  git push -u origin $ADD_BRANCH"
echo "  gh pr create --base $PR_BASE --head $ADD_BRANCH --title 'Add refund-rate metric' --body 'Should pass: non-breaking.'"
echo
echo "  git push -u origin $BREAK_BRANCH"
echo "  gh pr create --base $PR_BASE --head $BREAK_BRANCH --title 'Deprecate gross-margin' --body 'Should fail: breaking, no migration note.'"
echo "  # then add the note and watch the check go green (the check re-runs when the description is edited):"
echo "  gh pr edit --body-file <file with a '## Migration note' section>"
echo
echo "Expected: the first comment is informational and the job passes; the second names the dependent"
echo "concepts and the job fails with 'Breaking ontology change without a migration note' until the"
echo "description has a '## Migration note' section."
