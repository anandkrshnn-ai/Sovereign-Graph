"""Tests for the Turtle compiler and the impact report."""
import shutil
import subprocess
from pathlib import Path

import pytest

from sovereign_okf import ChangeKind, Severity, compile_bundle, diff_bundles, load_bundle
from sovereign_okf.cli import main as cli_main
from sovereign_okf.impact import affected_closure, dependents_of

BUNDLE = Path(__file__).resolve().parent.parent / "demo" / "bundles" / "acme_retail"


@pytest.fixture()
def bundle():
    return load_bundle(BUNDLE)


@pytest.fixture()
def edited(tmp_path):
    """A copy of the bundle that a steward might submit in a PR."""
    dest = tmp_path / "acme_retail"
    shutil.copytree(BUNDLE, dest)

    metric = dest / "metrics" / "gross-margin.md"
    metric.write_text(metric.read_text().replace("status: stable", "status: deprecated", 1))

    orders = dest / "tables" / "orders.md"
    orders.write_text(orders.read_text().replace("tags: [sales, orders, revenue]", "tags: [sales, orders]", 1))

    skill = dest / "skills" / "run-on-bq.md"
    skill.write_text(skill.read_text().replace(
        "status: stable",
        "status: stable\nverified:\n  - { by: human:kliu@acme, at: 2026-12-01T10:00:00Z }", 1))

    (dest / "metrics" / "refund-rate.md").write_text(
        "---\ntype: Metric\ntitle: Refund Rate\nstatus: stable\n---\n\n"
        "Refunds over delivered orders. Uses [orders](../tables/orders.md).\n")
    return load_bundle(dest)


# --- compiler -------------------------------------------------------------

def test_compile_is_deterministic(bundle):
    assert compile_bundle(bundle) == compile_bundle(bundle)


def test_compile_emits_expected_governance_triples(bundle):
    ttl = compile_bundle(bundle)
    assert "<urn:sg:acme_retail:metrics:gross-margin>" in ttl
    assert 'sg:status "stable"' in ttl
    assert 'sg:trustTier "human-reviewed"' in ttl
    assert 'sg:staleAfter "2026-12-31T00:00:00+00:00"^^xsd:dateTime' in ttl
    assert "sg:negativeDefinition" in ttl
    assert 'sg:term "revenue minus product cost only"' in ttl
    assert 'sg:verifiedBy "human:jsmith@acme"' in ttl


def test_compile_resolves_markdown_links_to_concepts(bundle):
    ttl = compile_bundle(bundle)
    assert "sg:relatesTo <urn:sg:acme_retail:tables:orders>" in ttl


def test_compiled_turtle_parses_as_rdf(bundle):
    rdflib = pytest.importorskip("rdflib")
    graph = rdflib.Graph()
    graph.parse(data=compile_bundle(bundle), format="turtle")
    assert len(graph) > 100
    rows = list(graph.query(
        "PREFIX sg: <urn:sg:vocab:> SELECT ?id ?trust WHERE { ?c sg:conceptId ?id ; sg:trustTier ?trust }"))
    assert len(rows) == len(bundle)
    assert ("skills/run-on-bq", "unverified") in [(str(r.id), str(r.trust)) for r in rows]


def test_compiled_output_is_stable_across_loads(bundle):
    assert compile_bundle(load_bundle(BUNDLE)) == compile_bundle(bundle)


# --- impact ---------------------------------------------------------------

def test_identical_bundles_have_no_changes(bundle):
    report = diff_bundles(bundle, load_bundle(BUNDLE))
    assert report.changes == []
    assert "No concept changed" in report.to_markdown()


def test_deprecation_is_breaking_and_lists_dependents(bundle, edited):
    report = diff_bundles(bundle, edited)
    change = next(c for c in report.changes if c.concept_id == "metrics/gross-margin")
    assert change.kind is ChangeKind.MODIFIED
    assert change.severity is Severity.BREAKING
    assert change.dependents, "a deprecation must name what points at it"
    assert "policies/margin-standard" in change.dependents


def test_removed_tag_is_breaking(bundle, edited):
    report = diff_bundles(bundle, edited)
    change = next(c for c in report.changes if c.concept_id == "tables/orders")
    field = next(f for f in change.fields if f.name == "tags")
    assert field.severity is Severity.BREAKING
    assert "revenue" in field.why


def test_trust_upgrade_is_informational(bundle, edited):
    report = diff_bundles(bundle, edited)
    change = next(c for c in report.changes if c.concept_id == "skills/run-on-bq")
    field = next(f for f in change.fields if f.name == "trust")
    assert field.severity is Severity.INFO


def test_added_concept_is_reported(bundle, edited):
    report = diff_bundles(bundle, edited)
    change = next(c for c in report.changes if c.concept_id == "metrics/refund-rate")
    assert change.kind is ChangeKind.ADDED


def test_removed_concept_is_breaking(tmp_path, bundle):
    dest = tmp_path / "acme_retail"
    shutil.copytree(BUNDLE, dest)
    (dest / "tables" / "orders.md").unlink()
    report = diff_bundles(bundle, load_bundle(dest))
    change = next(c for c in report.changes if c.concept_id == "tables/orders")
    assert change.kind is ChangeKind.REMOVED
    assert change.severity is Severity.BREAKING


def test_report_serialises_to_json_and_markdown(bundle, edited):
    report = diff_bundles(bundle, edited)
    data = report.to_dict()
    assert data["summary"]["breaking"] >= 2
    assert all({"concept_id", "kind", "severity", "fields"} <= set(c) for c in data["changes"])
    assert report.to_markdown().startswith("## Ontology impact report")


def test_dependents_are_found_through_links_and_sources(bundle):
    deps = dependents_of(bundle)
    assert "metrics/gross-margin" in deps
    assert deps["tables/orders"], "orders is linked from other concepts"


def test_affected_closure_reaches_transitive_dependents(bundle, edited):
    report = diff_bundles(bundle, edited)
    deps = dependents_of(edited)
    touched = affected_closure(report, deps)
    assert "metrics/gross-margin" in touched
    assert len(touched) >= len(report.changes)


# --- CLI ------------------------------------------------------------------

def test_cli_compile_writes_turtle(tmp_path):
    out = tmp_path / "acme.ttl"
    assert cli_main(["compile", "--bundle", str(BUNDLE), "--out", str(out)]) == 0
    assert out.read_text().startswith("# Generated from an OKF v0.2 bundle")


def test_cli_impact_fails_on_breaking_when_asked(tmp_path, edited):
    out = tmp_path / "impact.md"
    rc = cli_main(["impact", "--old", str(BUNDLE), "--new", str(edited.root),
                   "--out", str(out), "--fail-on-breaking"])
    assert rc == 1
    assert "breaking" in out.read_text()


def _init_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "okf@example.test"], cwd=path, check=True)
    subprocess.run(["git", "config", "user.name", "OKF Test"], cwd=path, check=True)
    # Isolated identity so hooks/templates cannot leak a machine identity into the test.
    subprocess.run(["git", "add", "."], cwd=path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=path, check=True, capture_output=True)


def test_cli_impact_base_unchanged_is_clean(tmp_path):
    repo = tmp_path / "repo"
    bundle = repo / "demo" / "bundles" / "acme_retail"
    shutil.copytree(BUNDLE, bundle)
    _init_repo(repo)
    out = tmp_path / "impact.md"
    rc = cli_main(["impact", "--new", str(bundle), "--base", "HEAD",
                   "--out", str(out), "--fail-on-breaking"])
    assert rc == 0
    text = out.read_text()
    assert "0 breaking" in text
    assert "No concept changed" in text


def test_cli_impact_base_new_bundle_is_informational(tmp_path):
    """A bundle that did not exist at --base is an addition, not a tool failure."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    _init_repo(repo)
    bundle = repo / "demo" / "bundles" / "acme_retail"
    shutil.copytree(BUNDLE, bundle)
    out = tmp_path / "impact.md"
    rc = cli_main(["impact", "--new", str(bundle), "--base", "HEAD",
                   "--out", str(out), "--fail-on-breaking"])
    assert rc == 0
    text = out.read_text()
    assert "0 breaking" in text
    assert "added" in text
    assert "metrics/gross-margin" in text


def test_cli_impact_base_removed_bundle_is_breaking(tmp_path):
    repo = tmp_path / "repo"
    bundle = repo / "demo" / "bundles" / "acme_retail"
    shutil.copytree(BUNDLE, bundle)
    _init_repo(repo)
    shutil.rmtree(bundle)
    out = tmp_path / "impact.md"
    rc = cli_main(["impact", "--new", str(bundle), "--base", "HEAD",
                   "--out", str(out), "--fail-on-breaking"])
    assert rc == 1
    text = out.read_text()
    assert "breaking" in text
    assert "removed" in text
    assert "metrics/gross-margin" in text


def test_cli_impact_base_bad_revision_is_a_clean_error(tmp_path):
    repo = tmp_path / "repo"
    bundle = repo / "demo" / "bundles" / "acme_retail"
    shutil.copytree(BUNDLE, bundle)
    _init_repo(repo)
    out = tmp_path / "impact.md"
    with pytest.raises(SystemExit, match="git .* failed"):
        cli_main(["impact", "--new", str(bundle),
                  "--base", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                  "--out", str(out), "--fail-on-breaking"])
    assert not out.exists()
