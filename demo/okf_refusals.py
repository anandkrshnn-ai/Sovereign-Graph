"""Six refusals on a public OKF bundle -- the demo a stranger can run in a minute.

    python demo/okf_refusals.py

Loads `demo/bundles/acme_retail` (the sample bundle published with the Open
Knowledge Format spec), then shows each OKF field being *enforced* rather than
merely recorded:

    1. inventory + bundle fingerprint
    2. ALLOW     a human-reviewed, fresh metric
    3. REJECT    a request that matches a forbidden definition (`not:`)
    4. REJECT    a deprecated concept (`status: deprecated`)
    5. ESCALATE  a concept past its `stale_after`
    6. ESCALATE  a concept nobody has verified (`verified` absent)
    7. REFUSE    an Attested Computation with no attester receipt
    8. evidence  every decision, with the hash chain verified

Nothing leaves the machine; no model is called.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in [ROOT, *sorted((ROOT / "packages").iterdir())]:
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from sovereign_guardrails import AuditLog  # noqa: E402
from sovereign_okf import Intent, OKFGuard, load_bundle  # noqa: E402

BUNDLE = ROOT / "demo" / "bundles" / "acme_retail"


def _dt(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Enforce an OKF bundle.")
    ap.add_argument("--bundle", default=str(BUNDLE))
    ap.add_argument("--audit", default=str(ROOT / "data" / "okf-demo-audit.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "data" / "okf-evidence.json"))
    ap.add_argument("--actor", default="priya")
    ap.add_argument("--roles", default="analyst")
    args = ap.parse_args()

    bundle = load_bundle(args.bundle)
    audit_path = Path(args.audit)
    if audit_path.exists():
        audit_path.unlink()
    audit = AuditLog(audit_path)
    guard = OKFGuard(bundle, audit=audit)
    roles = [r.strip() for r in args.roles.split(",") if r.strip()]

    today = _dt("2026-12-06T00:00:00Z")
    later = _dt("2027-01-15T00:00:00Z")

    print(f"\nOKF bundle  : {Path(args.bundle).name}")
    print(f"concepts    : {len(bundle)}  types: {bundle.types()}")
    print(f"fingerprint : {bundle.fingerprint()[:16]}...")
    if bundle.skipped:
        print(f"skipped     : {bundle.skipped}")
    print()

    scenes = [
        ("metrics/gross-margin", Intent.READ, None, False, today, "human-reviewed, stable, fresh"),
        ("metrics/gross-margin", Intent.SERVE_VALUE,
         "gross margin computed as revenue minus product cost only", False, today,
         "request matches the concept's forbidden definition"),
        ("metrics/gross-margin-legacy", Intent.SERVE_VALUE, None, False, today,
         "superseded concept, status=deprecated"),
        ("metrics/gross-margin", Intent.SERVE_VALUE, None, False, later,
         "past stale_after 2026-12-31"),
        ("skills/run-on-bq", Intent.READ, None, False, today, "no verified entry"),
        ("computations/gross-margin-period", Intent.SERVE_VALUE, None, False, today,
         "attested computation, no receipt"),
    ]

    verdicts = []
    width = 84
    print("=" * width)
    for i, (cid, intent, query, receipt, now, note) in enumerate(scenes, 1):
        v = guard.check(cid, actor=args.actor, roles=roles, intent=intent,
                        query=query, has_receipt=receipt, now=now)
        verdicts.append(v)
        print(f"{i}. {cid}  [{intent.value}]  at {now.date().isoformat()}")
        print(f"   why      : {note}")
        print(f"   decision : {v.decision.value}   rule: {v.rule}")
        for reason in v.reasons:
            print(f"   reason   : {reason}")
        ev = v.evidence
        print(f"   evidence : trust={ev['trust']} status={ev['status']} "
              f"freshness={ev['freshness_score']} sources={len(ev['sources'])}")
        print(f"   audit    : {v.audit_hash[:16] if v.audit_hash else '-'}...")
        print("-" * width)

    pack = guard.evidence_pack(verdicts)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(pack, indent=2), encoding="utf-8")

    s = pack["summary"]
    print(f"decisions   : ALLOW={s['ALLOW']} ESCALATE={s['ESCALATE']} "
          f"REJECT={s['REJECT']} REFUSE={s['REFUSE']}")
    chain = pack["audit_chain"]
    print(f"audit chain : valid={chain['valid']} entries={chain['entries']} head={chain['head_hash'][:16]}...")
    print(f"evidence    : {out}")
    print(f"audit log   : {audit_path}")
    return 0 if chain["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
