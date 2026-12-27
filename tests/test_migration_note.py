"""The ontology PR gate: a breaking change needs a migration note in the PR description.

Policy half of .github/workflows/ontology-pr.yml (the impact report is the mechanism half):
non-breaking PRs pass with an informational report, breaking PRs fail unless the PR body has a
"Migration note" section with real content. Codeowners decide whether the note is good enough.
"""
import importlib.util
import shutil
from pathlib import Path

import pytest
import yaml

from sovereign_okf.cli import main as cli_main

ROOT = Path(__file__).resolve().parent.parent
BUNDLE = ROOT / "demo" / "bundles" / "acme_retail"
SCRIPT = ROOT / "scripts" / "check_migration_note.py"
WORKFLOW = ROOT / ".github" / "workflows" / "ontology-pr.yml"
TEMPLATE = ROOT / ".github" / "pull_request_template.md"
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"

NOTE = "## Migration note\nDashboards that read gross-margin move to gross-margin-v2 before the 1 July freeze.\n"


def _load():
    assert SCRIPT.exists(), "scripts/check_migration_note.py is missing"
    spec = importlib.util.spec_from_file_location("check_migration_note", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def gate():
    return _load()


def _impact(tmp_path: Path, *, breaking: bool) -> Path:
    """Run the real impact CLI so the gate is tested against genuine reports, not hand-written ones."""
    new = tmp_path / "bundle"
    shutil.copytree(BUNDLE, new)
    if breaking:
        metric = new / "metrics" / "gross-margin.md"
        metric.write_text(metric.read_text(encoding="utf-8").replace("status: stable", "status: deprecated", 1),
                          encoding="utf-8")
    out = tmp_path / "impact.md"
    rc = cli_main(["impact", "--old", str(BUNDLE), "--new", str(new), "--out", str(out), "--fail-on-breaking"])
    assert rc == (1 if breaking else 0)
    return out


def _run(gate, report: Path, body: str | None, tmp_path: Path) -> int:
    body_file = tmp_path / "body.md"
    body_file.write_text(body or "", encoding="utf-8")
    return gate.main(["--report", str(report), "--body-file", str(body_file)])


# ---- the decision ------------------------------------------------------------------------
def test_non_breaking_passes_with_an_informational_report_and_no_note(gate, tmp_path, capsys):
    report = _impact(tmp_path, breaking=False)
    assert _run(gate, report, "", tmp_path) == 0
    assert "informational" in capsys.readouterr().out.lower()


def test_breaking_without_a_note_fails_and_says_how_to_fix_it(gate, tmp_path, capsys):
    report = _impact(tmp_path, breaking=True)
    assert _run(gate, report, "Deprecates gross-margin.", tmp_path) == 1
    err = capsys.readouterr().err
    assert "Migration note" in err and "breaking" in err.lower()


def test_breaking_with_a_note_passes(gate, tmp_path):
    report = _impact(tmp_path, breaking=True)
    assert _run(gate, report, "Deprecates gross-margin.\n\n" + NOTE, tmp_path) == 0


def test_a_passing_breaking_change_does_not_claim_an_enforced_review(gate, tmp_path, capsys):
    """CODEOWNERS is advisory while there is a single owner, so the pass message must not say a review happens."""
    report = _impact(tmp_path, breaking=True)
    assert _run(gate, report, NOTE, tmp_path) == 0
    out = capsys.readouterr().out.lower()
    assert "code owners review" not in out
    assert "not checked" in out and "advisory" in out


@pytest.mark.parametrize("body", [
    None,
    "",
    "## Migration note\n",
    "## Migration note\n\n## Testing\nran it",
    "## Migration note\n<!-- Describe who is affected and how they migrate. -->\n",
    "## Migration note\nN/A\n",
    "## Migration note\nnone\n",
    "Migration note: dashboards move to v2 in the next sprint",  # not a heading section
    "## Migration notes for later\nDashboards that read gross-margin move to v2 before the freeze.",
])
def test_notes_that_are_missing_empty_or_placeholder_do_not_count(gate, tmp_path, body):
    report = _impact(tmp_path, breaking=True)
    assert _run(gate, report, body, tmp_path) == 1


@pytest.mark.parametrize("heading", ["## Migration note", "### Migration Note", "## migration note:", "##  MIGRATION NOTE  "])
def test_heading_matching_is_forgiving_about_case_level_and_colon(gate, heading):
    assert gate.migration_note(f"{heading}\nDashboards move to v2 before the freeze.\n")


def test_the_note_ends_at_the_next_heading(gate):
    body = "## Migration note\nDashboards move to v2 before the freeze.\n## Testing\nran the suite and it passed fine\n"
    note = gate.migration_note(body)
    assert "Dashboards" in note and "ran the suite" not in note


def test_a_report_that_cannot_be_read_is_an_error_not_a_pass(gate, tmp_path):
    assert gate.main(["--report", str(tmp_path / "missing.md"), "--body-file", str(tmp_path / "x")]) == 2


def test_an_empty_report_is_an_error_not_a_pass(gate, tmp_path):
    empty = tmp_path / "impact.md"
    empty.write_text("  \n", encoding="utf-8")
    assert gate.main(["--report", str(empty), "--body-file", str(tmp_path / "x")]) == 2


def test_body_can_come_from_the_environment(gate, tmp_path, monkeypatch):
    report = _impact(tmp_path, breaking=True)
    monkeypatch.setenv("PR_BODY", NOTE)
    assert gate.main(["--report", str(report)]) == 0
    monkeypatch.setenv("PR_BODY", "no note here")
    assert gate.main(["--report", str(report)]) == 1


# ---- the template and workflow actually wire it up ----------------------------------------
def test_the_untouched_pr_template_does_not_satisfy_the_gate(gate):
    assert TEMPLATE.exists(), ".github/pull_request_template.md is missing"
    text = TEMPLATE.read_text(encoding="utf-8")
    assert "## Migration note" in text
    assert not gate.has_migration_note(text)


def _workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_workflow_reruns_when_the_pr_description_is_edited():
    wf = _workflow()
    triggers = wf.get("on") or wf.get(True)
    assert "edited" in triggers["pull_request"]["types"]


def test_workflow_passes_the_pr_body_through_env_never_into_the_shell_script():
    steps = _workflow()["jobs"]["impact"]["steps"]
    assert all("pull_request.body" not in (s.get("run") or "") for s in steps)  # script injection
    gating = [s for s in steps if "check_migration_note.py" in (s.get("run") or "")]
    assert gating, "no workflow step runs scripts/check_migration_note.py"
    assert "PR_BODY" in gating[0].get("env", {})


def test_codeowners_names_an_owner_for_every_bundle_location():
    assert CODEOWNERS.exists(), ".github/CODEOWNERS is missing"
    rules = [ln.split() for ln in CODEOWNERS.read_text(encoding="utf-8").splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    assert rules and all(len(r) >= 2 and all(o.startswith("@") for o in r[1:]) for r in rules)
    patterns = {r[0] for r in rules}
    assert "/demo/bundles/" in patterns or "/demo/bundles/**" in patterns
    assert "/bundles/" in patterns or "/bundles/**" in patterns
