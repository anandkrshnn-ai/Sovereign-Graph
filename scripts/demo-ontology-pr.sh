#!/usr/bin/env bash
#
# Create two throwaway branches that exercise .github/workflows/ontology-pr.yml.
#
#   ./scripts/demo-ontology-pr.sh            # branch from main
#   ./scripts/demo-ontology-pr.sh origin/main
#
#   demo/ontology-add-metric   adds a metric              -> the check should PASS
#   demo/ontology-breaking     deprecates a metric and
#                              drops a classification tag -> the check should FAIL
#
# Nothing is pushed. The script prints the push and `gh pr create` commands for
# each branch and leaves you back where you started.

set -euo pipefail

BASE="${1:-main}"
BUNDLE="demo/bundles/acme_retail"
STARTING_BRANCH="$(git rev-parse --abbrev-ref HEAD)"

if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree is dirty; commit or stash first" >&2
  exit 1
fi

if [ -z "$(git config user.email || true)" ]; then
  echo "error: set git user.name and user.email before running this" >&2
  exit 1
fi

restore() {
  git checkout --quiet "$STARTING_BRANCH"
}
trap restore EXIT

echo "==> building demo/ontology-add-metric from $BASE"
git checkout --quiet -B demo/ontology-add-metric "$BASE"
cat > "$BUNDLE/metrics/refund-rate.md" <<'EOF'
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
    resource: /tables/orders.md
    title: Customer Orders
    author: human:kliu@acme
    last_modified: 2026-07-01T16:00:00Z
---

# Definition

Refund rate for a period is refunded orders divided by delivered orders in the
same period. Status semantics come from [`tables/orders`](../tables/orders.md);
recognition timing follows the
[`policies/revenue-recognition`](../policies/revenue-recognition.md) policy.
EOF
git add "$BUNDLE/metrics/refund-rate.md"
git commit --quiet -m "feat(bundle): add refund-rate metric

Non-breaking: one new verified metric that links to existing concepts."

echo "==> building demo/ontology-breaking from $BASE"
git checkout --quiet -B demo/ontology-breaking "$BASE"
python3 - <<'PY'
from pathlib import Path

bundle = Path("demo/bundles/acme_retail")

metric = bundle / "metrics" / "gross-margin.md"
metric.write_text(metric.read_text().replace("status: stable", "status: deprecated", 1))

orders = bundle / "tables" / "orders.md"
orders.write_text(orders.read_text().replace(
    "tags: [sales, orders, revenue]", "tags: [sales, orders]", 1))
PY
git add -A
git commit --quiet -m "refactor(bundle)!: deprecate gross-margin and drop the revenue tag

Deliberately breaking, to prove the ontology gate fails a PR that needs a
migration: deprecating a metric affects every concept that depends on it, and
removing a classification tag changes what policy allows."

echo
echo "Both branches are ready. To open the pull requests:"
echo
echo "  git push -u origin demo/ontology-add-metric"
echo "  gh pr create --base $BASE --head demo/ontology-add-metric --title 'Add refund-rate metric' --body 'Should pass: non-breaking.'"
echo
echo "  git push -u origin demo/ontology-breaking"
echo "  gh pr create --base $BASE --head demo/ontology-breaking --title 'Deprecate gross-margin' --body 'Should fail: breaking.'"
echo
echo "Expected: the first comment is informational and the job passes; the second"
echo "names the dependent concepts, and the job fails with 'Breaking ontology change'."
