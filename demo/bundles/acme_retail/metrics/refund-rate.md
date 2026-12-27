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
