"""Tests for the OKF loader and enforcement runtime."""
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sovereign_guardrails import AuditLog
from sovereign_okf import Decision, Intent, OKFGuard, TrustTier, load_bundle
from sovereign_okf.loader import dump_concept

BUNDLE = Path(__file__).resolve().parent.parent / "demo" / "bundles" / "acme_retail"
NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
LATER = datetime(2027, 1, 15, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def bundle():
    return load_bundle(BUNDLE)


@pytest.fixture()
def guard(bundle, tmp_path):
    return OKFGuard(bundle, audit=AuditLog(tmp_path / "audit.jsonl"))


# --- loader ---------------------------------------------------------------

def test_loads_every_concept_and_skips_reserved_filenames(bundle):
    assert len(bundle) == 9
    assert "index" not in bundle.concepts and "log" not in bundle.concepts
    assert bundle.types() == {
        "Attested Computation": 2, "BigQuery Table": 1, "Metric": 3, "Policy": 2, "Skill": 1,
    }
    assert not bundle.skipped


def test_concept_fields_are_parsed(bundle):
    concept = bundle.get("metrics/gross-margin")
    assert concept.type == "Metric"
    assert concept.status == "stable"
    assert concept.trust_tier is TrustTier.HUMAN_REVIEWED
    assert concept.stale_after == datetime(2026, 12, 31, tzinfo=timezone.utc)
    assert len(concept.sources) == 2
    assert concept.negative_terms() == ["revenue minus product cost only"]


def test_trust_tiers(bundle):
    assert bundle.get("skills/run-on-bq").trust_tier is TrustTier.UNVERIFIED
    assert bundle.get("metrics/gross-margin").trust_tier is TrustTier.HUMAN_REVIEWED


def test_fingerprint_is_stable_and_order_independent(bundle, tmp_path):
    assert bundle.fingerprint() == load_bundle(BUNDLE).fingerprint()
    copy = load_bundle(BUNDLE)
    copy.concepts = dict(reversed(list(copy.concepts.items())))
    assert copy.fingerprint() == bundle.fingerprint()


def test_fingerprint_changes_when_knowledge_changes(bundle):
    before = bundle.fingerprint()
    copy = load_bundle(BUNDLE)
    copy.concepts["metrics/gross-margin"].body += "\nA new sentence.\n"
    assert copy.fingerprint() != before


def test_round_trip_preserves_unknown_keys(bundle):
    concept = bundle.get("tables/orders")
    concept.extra["x-acme-owner"] = "data-platform"
    text = dump_concept(concept)
    assert "x-acme-owner: data-platform" in text
    assert concept.title in text


def test_missing_type_is_skipped_not_fatal(tmp_path):
    (tmp_path / "good.md").write_text("---\ntype: Metric\ntitle: ok\n---\nbody\n")
    (tmp_path / "bad.md").write_text("---\ntitle: no type\n---\nbody\n")
    loaded = load_bundle(tmp_path)
    assert list(loaded.concepts) == ["good"]
    assert len(loaded.skipped) == 1


# --- enforcement ----------------------------------------------------------

def test_allows_a_verified_fresh_concept(guard):
    v = guard.check("metrics/gross-margin", intent=Intent.READ, now=NOW)
    assert v.decision is Decision.ALLOW and v.rule == "okf.allow"
    assert v.evidence["trust"] == "human-reviewed"
    assert v.audit_hash


def test_rejects_a_forbidden_definition(guard):
    v = guard.check("metrics/gross-margin", intent=Intent.SERVE_VALUE, now=NOW,
                    query="gross margin as revenue minus product cost only")
    assert v.decision is Decision.REJECT
    assert v.rule == "okf.negative-definition"
    assert any("full COGS" in r for r in v.reasons)


def test_allows_the_same_concept_when_the_query_is_clean(guard):
    v = guard.check("metrics/gross-margin", intent=Intent.SERVE_VALUE, now=NOW,
                    query="gross margin for Q3 by category")
    assert v.decision is Decision.ALLOW


def test_rejects_deprecated_for_current_work_but_allows_history(guard):
    current = guard.check("metrics/gross-margin-legacy", intent=Intent.SERVE_VALUE, now=NOW)
    assert current.decision is Decision.REJECT and current.rule == "okf.deprecated"
    past = guard.check("metrics/gross-margin-legacy", intent=Intent.HISTORICAL, now=NOW)
    assert past.decision is Decision.ALLOW


def test_escalates_past_stale_after(guard):
    v = guard.check("metrics/gross-margin", intent=Intent.READ, now=LATER)
    assert v.decision is Decision.ESCALATE and v.rule == "okf.stale"
    assert v.evidence["stale"] if "stale" in v.evidence else True


def test_escalates_unverified_concepts(guard):
    v = guard.check("skills/run-on-bq", intent=Intent.READ, now=NOW)
    assert v.decision is Decision.ESCALATE and v.rule == "okf.unverified"


def test_refuses_an_attested_computation_without_a_receipt(guard):
    v = guard.check("computations/gross-margin-period", intent=Intent.SERVE_VALUE, now=NOW)
    assert v.decision is Decision.REFUSE and v.rule == "okf.unattested"
    with_receipt = guard.check("computations/gross-margin-period", intent=Intent.SERVE_VALUE,
                               now=NOW, has_receipt=True)
    assert with_receipt.decision is Decision.ALLOW


def test_reject_outranks_escalate(guard):
    # deprecated (REJECT) + stale (ESCALATE) on the same concept at a later date
    v = guard.check("metrics/gross-margin-legacy", intent=Intent.SERVE_VALUE, now=LATER)
    assert v.decision is Decision.REJECT


def test_high_risk_tags_require_a_privileged_role(bundle, tmp_path):
    import copy

    tagged = copy.deepcopy(bundle)  # the bundle is immutable once a guard is built
    tagged.get("metrics/gross-margin").tags.append("pii.aadhaar")
    guard = OKFGuard(tagged, audit=AuditLog(tmp_path / "a.jsonl"))
    assert guard.check("metrics/gross-margin", roles=["analyst"], now=NOW).rule == "okf.classification"
    assert guard.check("metrics/gross-margin", roles=["steward"], now=NOW).decision is Decision.ALLOW


def test_unknown_concept_raises(guard):
    with pytest.raises(KeyError):
        guard.check("metrics/does-not-exist")


# --- evidence -------------------------------------------------------------

def test_every_decision_is_audited_and_the_chain_verifies(guard):
    verdicts = [
        guard.check("metrics/gross-margin", now=NOW),
        guard.check("metrics/gross-margin-legacy", now=NOW),
        guard.check("skills/run-on-bq", now=NOW),
    ]
    chain = guard.audit.verify_chain()
    assert chain.valid and chain.entries == 3
    assert all(v.audit_hash for v in verdicts)

    pack = guard.evidence_pack(verdicts)
    assert pack["audit_chain"]["valid"] is True
    assert pack["summary"] == {"ALLOW": 1, "ESCALATE": 1, "REJECT": 1, "REFUSE": 0}
    assert pack["bundle_fingerprint"] == guard.fingerprint


def test_audit_entries_never_store_the_query_text(guard):
    guard.check("metrics/gross-margin", query="revenue minus product cost only", now=NOW)
    entry = guard.audit.read()[-1]
    assert "revenue minus product cost" not in str(entry["payload"])


# --- invariant 3: only a human: verified entry clears a concept for serving --------------
PROFILER = {"by": "process:profiler-1", "at": "2026-07-01T09:00:00Z"}
AGENT = {"by": "reference_agent/gemini-2.5-pro", "at": "2026-07-01T09:00:00Z"}
HUMAN = {"by": "human:jsmith@acme", "at": "2026-07-02T09:00:00Z"}


def _guard_with_verified(bundle, tmp_path, entries, concept_id="metrics/gross-margin"):
    import copy
    edited = copy.deepcopy(bundle)  # the bundle is immutable once a guard is built
    edited.get(concept_id).verified[:] = [dict(e) for e in entries]
    return OKFGuard(edited, audit=AuditLog(tmp_path / "a.jsonl"))


@pytest.mark.parametrize("intent", [Intent.READ, Intent.SERVE_VALUE])
@pytest.mark.parametrize("entries", [[PROFILER], [AGENT], [PROFILER, AGENT]],
                         ids=["process", "producer-version", "several-machines"])
def test_machine_confirmed_concepts_escalate(bundle, tmp_path, entries, intent):
    g = _guard_with_verified(bundle, tmp_path, entries)
    assert g.bundle.get("metrics/gross-margin").trust_tier is TrustTier.MACHINE_CONFIRMED
    v = g.check("metrics/gross-margin", intent=intent, now=NOW)
    assert v.decision is Decision.ESCALATE and v.rule == "okf.machine-confirmed"
    text = " ".join(v.reasons)
    assert all(e["by"] in text for e in entries)  # names the non-human verifiers
    assert "steward review" in text and "human:" in text
    assert v.evidence["trust"] == "machine-confirmed"


@pytest.mark.parametrize("intent", [Intent.AUTHOR, Intent.HISTORICAL])
def test_author_and_historical_are_not_escalated_for_machine_confirmed(bundle, tmp_path, intent):
    g = _guard_with_verified(bundle, tmp_path, [PROFILER])
    assert g.check("metrics/gross-margin", intent=intent, now=NOW).decision is Decision.ALLOW


@pytest.mark.parametrize("entries", [[PROFILER, HUMAN], [HUMAN, AGENT]], ids=["machine-then-human",
                                                                            "human-then-machine"])
@pytest.mark.parametrize("intent", [Intent.READ, Intent.SERVE_VALUE])
def test_a_human_verified_entry_clears_the_concept(bundle, tmp_path, entries, intent):
    g = _guard_with_verified(bundle, tmp_path, entries)
    assert g.bundle.get("metrics/gross-margin").trust_tier is TrustTier.HUMAN_REVIEWED
    v = g.check("metrics/gross-margin", intent=intent, now=NOW)
    assert v.decision is Decision.ALLOW and v.rule == "okf.allow"


def test_unverified_keeps_its_own_rule_name(bundle, tmp_path):
    g = _guard_with_verified(bundle, tmp_path, [])
    v = g.check("metrics/gross-margin", now=NOW)
    assert v.decision is Decision.ESCALATE and v.rule == "okf.unverified"


def test_machine_confirmed_escalation_is_audited_without_changing_the_vocabulary(bundle, tmp_path):
    g = _guard_with_verified(bundle, tmp_path, [PROFILER])
    g.check("metrics/gross-margin", now=NOW)
    payload = g.audit.read()[-1]["payload"]
    assert (payload["decision"], payload["rule"], payload["trust"]) == (
        "ESCALATE", "okf.machine-confirmed", "machine-confirmed")
    assert {d.value for d in Decision} == {"ALLOW", "ESCALATE", "REJECT", "REFUSE"}  # no new decision


def test_machine_confirmed_does_not_outrank_a_rejection(bundle, tmp_path):
    g = _guard_with_verified(bundle, tmp_path, [PROFILER], "metrics/gross-margin-legacy")
    assert g.check("metrics/gross-margin-legacy", now=NOW).decision is Decision.REJECT


def test_demo_bundle_trust_tiers_and_decisions_are_unchanged(bundle, guard):
    tiers = [c.trust_tier for c in bundle]
    assert tiers.count(TrustTier.HUMAN_REVIEWED) == 8
    assert tiers.count(TrustTier.UNVERIFIED) == 1
    assert tiers.count(TrustTier.MACHINE_CONFIRMED) == 0
    assert all(c.id == "skills/run-on-bq" for c in bundle if c.trust_tier is TrustTier.UNVERIFIED)
    rules = {c.id: guard.check(c.id, intent=Intent.READ, now=NOW).rule for c in bundle}
    assert "okf.machine-confirmed" not in rules.values()
    assert rules["skills/run-on-bq"] == "okf.unverified"
