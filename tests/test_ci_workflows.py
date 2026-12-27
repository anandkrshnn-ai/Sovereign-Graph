"""Structural checks on .github/workflows/ci.yml for the live-OIDC and triple-store proof jobs.

These cannot prove the jobs go green: only a run on GitHub can. They catch the failures that need no run to
see, such as a compose profile that does not exist, a port that differs from the issuer URL, or a store job that
would skip instead of fail when its service is down.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CI = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
ONTOLOGY = yaml.safe_load((ROOT / ".github" / "workflows" / "ontology-pr.yml").read_text(encoding="utf-8"))
REALM = json.loads((ROOT / "deploy" / "keycloak" / "sovereign-realm.json").read_text(encoding="utf-8"))


def _runs(job: dict) -> str:
    return "\n".join(s.get("run", "") for s in job["steps"])


def _env(job: dict) -> dict:
    merged = dict(job.get("env", {}))
    for step in job["steps"]:
        merged.update(step.get("env", {}))
    return merged


# ---- live OIDC ---------------------------------------------------------------------------------
def test_oidc_job_exists_and_runs_the_oidc_marker():
    job = CI["jobs"]["oidc-integration"]
    runs = _runs(job)
    assert "pytest" in runs and "-m oidc" in runs


def test_oidc_job_starts_keycloak_from_the_compose_profile_and_waits_for_health():
    job = CI["jobs"]["oidc-integration"]
    runs = _runs(job)
    assert "docker compose --profile oidc up" in runs and "--wait" in runs
    keycloak = COMPOSE["services"]["keycloak"]
    assert "oidc" in keycloak["profiles"]
    assert keycloak.get("healthcheck"), "compose --wait needs a healthcheck on keycloak"
    assert "--import-realm" in keycloak["command"]


def test_oidc_job_requires_the_provider_so_it_cannot_pass_by_skipping():
    env = _env(CI["jobs"]["oidc-integration"])
    assert env.get("SOVEREIGN_REQUIRE_OIDC") == "1"


def test_oidc_issuer_matches_the_compose_port_and_the_imported_realm():
    env = _env(CI["jobs"]["oidc-integration"])
    issuer = env["SOVEREIGN_OIDC_ISSUER"]
    assert issuer == f"http://localhost:8080/realms/{REALM['realm']}"
    assert any(str(p).startswith("8080:") for p in COMPOSE["services"]["keycloak"]["ports"])


def test_oidc_job_has_a_timeout_and_cleans_up():
    job = CI["jobs"]["oidc-integration"]
    assert job.get("timeout-minutes")
    assert any("down" in s.get("run", "") and s.get("if") == "always()" for s in job["steps"])


# ---- Fuseki and Oxigraph -----------------------------------------------------------------------
def _store_cells() -> list[dict]:
    return CI["jobs"]["store-integration"]["strategy"]["matrix"]["include"]


def test_store_job_is_matrixed_over_fuseki_and_oxigraph_without_fail_fast():
    job = CI["jobs"]["store-integration"]
    assert {c["store"] for c in _store_cells()} == {"fuseki", "oxigraph"}
    assert job["strategy"]["fail-fast"] is False  # one store failing must not hide the other


@pytest.mark.parametrize("store", ["fuseki", "oxigraph"])
def test_each_store_starts_from_a_real_compose_service_and_profile(store):
    service = COMPOSE["services"][store]
    assert f"store-{store}" in service["profiles"]
    assert 'docker compose --profile "store-${{ matrix.store }}" up' in _runs(CI["jobs"]["store-integration"])


def test_store_urls_match_the_compose_ports_and_the_client_derivation():
    cells = {c["store"]: c for c in _store_cells()}
    assert cells["fuseki"]["store_url"] == "http://localhost:3030/ds/data"
    assert cells["fuseki"]["query_url"] == "http://localhost:3030/ds/query"
    assert cells["oxigraph"]["store_url"] == "http://localhost:7878/store"
    assert cells["oxigraph"]["query_url"] == "http://localhost:7878/query"
    ports = {s: " ".join(str(p) for p in COMPOSE["services"][s]["ports"]) for s in ("fuseki", "oxigraph")}
    assert "3030:3030" in ports["fuseki"] and "7878:7878" in ports["oxigraph"]


def test_store_job_fails_instead_of_skipping_when_the_store_is_down():
    env = _env(CI["jobs"]["store-integration"])
    assert env.get("SOVEREIGN_REQUIRE_STORE") == "1"
    assert "-m store" in _runs(CI["jobs"]["store-integration"])


def test_only_fuseki_gets_credentials_and_they_match_the_compose_password_override():
    cells = {c["store"]: c for c in _store_cells()}
    assert cells["fuseki"].get("store_user") == "admin" and cells["fuseki"].get("store_password")
    assert not cells["oxigraph"].get("store_user") and not cells["oxigraph"].get("store_password")
    env = _env(CI["jobs"]["store-integration"])
    assert env["FUSEKI_PASSWORD"] == cells["fuseki"]["store_password"]  # compose maps it to ADMIN_PASSWORD


def test_each_store_cell_records_which_image_actually_ran():
    runs = _runs(CI["jobs"]["store-integration"])
    assert "RepoDigests" in runs, "log the image digest so the unpinned Oxigraph tag can be pinned from evidence"


# ---- Ontology PR: must report on every pull request ----------------------------------------------
# A path-filtered workflow never reports on pull requests that touch no bundle. If branch protection requires
# its check, those pull requests then wait forever on a check that will never run.
def _ontology_job() -> dict:
    return ONTOLOGY["jobs"]["impact"]


def test_ontology_workflow_runs_on_every_pull_request_not_only_bundle_ones():
    pr = (ONTOLOGY.get("on") or ONTOLOGY.get(True))["pull_request"]
    assert "paths" not in pr and "paths-ignore" not in pr
    assert "edited" in pr["types"]  # editing the description must still re-run the gate


def test_the_branch_protection_check_name_is_exact_and_unique():
    assert _ontology_job()["name"] == "Ontology PR"
    ci_names = {job.get("name", key) for key, job in CI["jobs"].items()}
    assert "Ontology PR" not in ci_names


def test_a_detect_step_decides_and_every_bundle_step_waits_for_it():
    steps = _ontology_job()["steps"]
    detect = next(s for s in steps if s.get("id") == "detect")
    assert "git diff --name-only" in detect["run"]
    assert "demo/bundles/" in detect["run"] and " bundles/" in detect["run"]
    for step in steps:
        if step is detect or str(step.get("uses", "")).startswith("actions/checkout"):
            continue
        condition = step.get("if", "")
        if "changed != 'true'" in condition:
            continue  # the "no bundle changes" step
        assert "steps.detect.outputs.changed == 'true'" in condition, f"step runs without bundle changes: {step}"


def test_no_bundle_changes_gives_a_clear_successful_result():
    steps = _ontology_job()["steps"]
    note = [s for s in steps if "changed != 'true'" in s.get("if", "")]
    assert len(note) == 1
    assert "No OKF bundle" in note[0]["run"] and "GITHUB_STEP_SUMMARY" in note[0]["run"]
    assert "exit 1" not in note[0]["run"]


def test_the_migration_note_gate_still_runs_with_the_pr_body_from_env():
    gate = [s for s in _ontology_job()["steps"] if "check_migration_note.py" in s.get("run", "")]
    assert len(gate) == 1 and "PR_BODY" in gate[0]["env"]
    assert "steps.impact.outcome == 'failure'" in gate[0]["if"]


def _bash():
    if sys.platform == "win32":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.exists() else None
    return shutil.which("bash")


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return done.stdout.strip()


@pytest.mark.parametrize("scenario, change, expected", [
    ("only a code file changed", {"packages/x.py": "y"}, False),
    ("only a file under docs/bundles changed (not a bundle dir)", {"docs/bundles/note.md": "y"}, False),
    ("a demo bundle concept changed", {"demo/bundles/acme/a.md": "changed"}, True),
    ("a new top-level bundle was added", {"bundles/finance/new.md": "x"}, True),
    ("a bundle concept was deleted", {"bundles/finance/b.md": None}, True),
    ("nothing changed at all", {}, False),
])
def test_detect_step_reports_bundle_changes_exactly(tmp_path, scenario, change, expected):
    bash = _bash()
    if not bash or not shutil.which("git"):
        pytest.skip("bash and git are required to run the workflow's detect script")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "ci@example.invalid")
    _git(repo, "config", "user.name", "ci")
    _git(repo, "config", "core.autocrlf", "false")
    for name in ("demo/bundles/acme/a.md", "bundles/finance/b.md", "docs/bundles/note.md", "packages/x.py"):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("base\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    for name, content in change.items():
        target = repo / name
        if content is None:
            target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content + "\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "change")

    script = next(s for s in _ontology_job()["steps"] if s.get("id") == "detect")["run"]
    output = tmp_path / "github_output"
    output.write_text("", encoding="utf-8")
    env = {**os.environ, "BASE_SHA": base, "GITHUB_OUTPUT": output.as_posix()}
    done = subprocess.run([bash, "-c", script], cwd=repo, env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert ("changed=true" in output.read_text(encoding="utf-8")) is expected, scenario
    assert ("changed=false" in output.read_text(encoding="utf-8")) is (not expected), scenario


def test_oxigraph_image_is_pinned_by_digest_and_keeps_a_readable_tag():
    """The first CI run logged the digest of `latest`; the compose file now pins it so a later push of
    `latest` cannot change what CI proves. The tag stays for readability (Docker resolves the digest)."""
    image = COMPOSE["services"]["oxigraph"]["image"]
    assert re.fullmatch(r"ghcr\.io/oxigraph/oxigraph:[\w.-]+@sha256:[0-9a-f]{64}", image), image
