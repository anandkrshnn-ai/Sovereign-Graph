import pytest

from sovereign_guardrails import (
    AccessRequest,
    Decision,
    EvaluationContext,
    PIIType,
    PolicyEngine,
    PolicyRule,
    RuleCondition,
    tag_matches,
)


def ev(roles, tags=(), action="read", ctx=None, engine=None):
    engine = engine or PolicyEngine()
    return engine.evaluate(AccessRequest(subject="u", roles=list(roles), action=action, resource="r",
                                         resource_tags=list(tags)), ctx)


def test_tag_matching():
    assert tag_matches("finance.*", "finance.sensitive")
    assert tag_matches("finance", "finance.sensitive")
    assert tag_matches("*.sensitive", "finance.sensitive")
    assert not tag_matches("fin", "finance.sensitive")
    assert not tag_matches("finance.sensitive", "finance")


def test_allow_standard_read():
    assert ev(["analyst"]).decision == Decision.ALLOW


def test_default_deny_for_no_roles():
    d = ev([])
    assert d.decision == Decision.REJECT and d.deciding_rule is None


def test_public_readable_by_anyone():
    assert ev([], ["public"]).decision == Decision.ALLOW


def test_sensitive_escalates_for_analyst_allows_admin_rejects_unknown():
    assert ev(["analyst"], ["finance.sensitive"]).decision == Decision.ESCALATE
    assert ev(["compliance"], ["finance.sensitive"]).decision == Decision.ALLOW
    assert ev(["guest"], ["finance.sensitive"]).decision == Decision.REJECT


def test_write_requires_privilege():
    assert ev(["analyst"], action="write").decision == Decision.REJECT
    assert ev(["admin"], action="write").decision == Decision.ALLOW


def test_pii_rules():
    high = EvaluationContext(pii_types=[PIIType.SSN])
    low = EvaluationContext(pii_types=[PIIType.EMAIL])
    assert ev(["analyst"], ctx=high).decision == Decision.REJECT
    assert ev(["analyst"], ctx=low).decision == Decision.ESCALATE
    assert ev(["admin"], ctx=high).decision == Decision.ESCALATE  # privileged: not rejected, still reviewed


def test_stale_escalates():
    assert ev(["analyst"], ctx=EvaluationContext(stale=True, freshness_score=0.01)).decision == Decision.ESCALATE
    assert ev(["analyst"], ctx=EvaluationContext(stale=False, freshness_score=0.9)).decision == Decision.ALLOW


def test_most_restrictive_wins_and_reports_rules():
    d = ev(["analyst"], ["finance.sensitive"], ctx=EvaluationContext(pii_types=[PIIType.CREDIT_CARD]))
    assert d.decision == Decision.REJECT
    assert d.deciding_rule == "reject-high-risk-pii"
    assert "escalate-sensitive-standard" in d.matched_rules


def test_custom_policy_from_dict_and_min_freshness():
    eng = PolicyEngine.from_dict({
        "default_decision": "ESCALATE",
        "rules": [{"id": "r1", "effect": "ALLOW", "roles": ["bot"], "when": {"min_freshness_score": 0.5}}],
    })
    assert ev(["bot"], ctx=EvaluationContext(freshness_score=0.2), engine=eng).decision == Decision.ALLOW
    assert ev(["bot"], ctx=EvaluationContext(freshness_score=0.9), engine=eng).decision == Decision.ESCALATE
    assert ev(["other"], engine=eng).decision == Decision.ESCALATE


def test_duplicate_rule_ids_rejected():
    r = PolicyRule(id="x", effect=Decision.ALLOW, when=RuleCondition())
    with pytest.raises(ValueError):
        PolicyEngine([r, r])
