"""Load and enforce Open Knowledge Format (OKF v0.2) bundles.

OKF standardises the *fields* that make an agent-maintained knowledge corpus
trustable -- provenance, trust tier, lifecycle, freshness, attestation -- but it
deliberately fixes only the interface, never the runtime. This package is the
runtime: it parses a bundle and turns each of those fields into an enforceable
decision.

    from sovereign_okf import Bundle, OKFGuard, Intent
    bundle = Bundle("okf/bundles/acme_retail")
    guard = OKFGuard(bundle, audit=AuditLog("data/audit.jsonl"))
    verdict = guard.check("metrics/gross-margin", actor="alice", intent=Intent.SERVE_VALUE)
    verdict.decision   # ALLOW | ESCALATE | REJECT | REFUSE

Spec: https://github.com/GoogleCloudPlatform/open-knowledge-format
"""
from .enforce import Decision, Intent, OKFGuard, TrustTier, Verdict
from .loader import Bundle, Concept, load_bundle

__version__ = "0.1.0"
__all__ = [
    "Bundle", "Concept", "load_bundle",
    "OKFGuard", "Verdict", "Decision", "Intent", "TrustTier",
]
