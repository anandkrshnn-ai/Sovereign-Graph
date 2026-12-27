"""Structural checks on .github/workflows/ci.yml for the live-OIDC and triple-store proof jobs.

These cannot prove the jobs go green: only a run on GitHub can. They catch the failures that need no run to
see, such as a compose profile that does not exist, a port that differs from the issuer URL, or a store job that
would skip instead of fail when its service is down.
"""
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CI = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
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
