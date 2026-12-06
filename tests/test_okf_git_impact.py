"""The impact report's git mode: `--base <rev>` must read the previous bundle from history.

This is the path the `ontology-pr` workflow depends on, so it gets its own test
against a real (throwaway) repository rather than a mock.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

from sovereign_okf import diff_bundles, load_bundle
from sovereign_okf.cli import load_bundle_at_rev
from sovereign_okf.cli import main as cli_main

BUNDLE = Path(__file__).resolve().parent.parent / "demo" / "bundles" / "acme_retail"


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True).stdout


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "demo" / "bundles").mkdir(parents=True)
    shutil.copytree(BUNDLE, root / "demo" / "bundles" / "acme_retail")
    git(root, "init", "-q")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "user.name", "Test")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "base")
    return root


def _bundle(root: Path) -> Path:
    return root / "demo" / "bundles" / "acme_retail"


def _deprecate(root: Path) -> None:
    path = _bundle(root) / "metrics" / "gross-margin.md"
    path.write_text(path.read_text().replace("status: stable", "status: deprecated", 1))


def test_load_bundle_at_rev_reads_the_committed_bundle(repo):
    _deprecate(repo)  # uncommitted change must not leak into the revision read
    at_head = load_bundle_at_rev(_bundle(repo), "HEAD")
    assert len(at_head) == 9
    assert at_head.get("metrics/gross-margin").status == "stable"


def test_impact_detects_an_uncommitted_deprecation_against_head(repo):
    _deprecate(repo)
    report = diff_bundles(load_bundle_at_rev(_bundle(repo), "HEAD"), load_bundle(_bundle(repo)))
    assert [c.concept_id for c in report.changes] == ["metrics/gross-margin"]
    assert report.breaking


def test_cli_impact_base_fails_on_breaking(repo, tmp_path):
    _deprecate(repo)
    out = tmp_path / "impact.md"
    rc = cli_main(["impact", "--new", str(_bundle(repo)), "--base", "HEAD",
                   "--out", str(out), "--fail-on-breaking"])
    assert rc == 1
    body = out.read_text()
    assert "deprecated" in body and "gross-margin" in body


def test_cli_impact_base_passes_when_nothing_changed(repo, tmp_path):
    out = tmp_path / "impact.md"
    rc = cli_main(["impact", "--new", str(_bundle(repo)), "--base", "HEAD",
                   "--out", str(out), "--fail-on-breaking"])
    assert rc == 0
    assert "No concept changed" in out.read_text()


def test_missing_revision_fails_loudly_rather_than_looking_like_an_empty_bundle(repo):
    """A typo'd --base must not silently report every concept as added."""
    with pytest.raises(SystemExit) as exc:
        load_bundle_at_rev(_bundle(repo), "no-such-revision")
    assert "failed" in str(exc.value)
