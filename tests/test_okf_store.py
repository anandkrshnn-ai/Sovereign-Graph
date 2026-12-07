"""Tests for SHACL validation and the publish (sync) step."""
import shutil
from pathlib import Path

import pytest

from sovereign_okf import compile_bundle, load_bundle, sync
from sovereign_okf.cli import main as cli_main
from sovereign_okf.shapes import validate
from sovereign_okf.store import GraphStoreClient, RdfLibStore, graph_store_auth, stored_fingerprint

BUNDLE = Path(__file__).resolve().parent.parent / "demo" / "bundles" / "acme_retail"


@pytest.fixture()
def bundle():
    return load_bundle(BUNDLE)


def _mutate(tmp_path, concept, old, new):
    dest = tmp_path / "acme_retail"
    if not dest.exists():
        shutil.copytree(BUNDLE, dest)
    path = dest / f"{concept}.md"
    text = path.read_text()
    assert old in text, f"{old!r} not in {concept}"
    path.write_text(text.replace(old, new, 1))
    return dest


# --- SHACL ----------------------------------------------------------------

def test_sample_bundle_conforms(bundle):
    result = validate(compile_bundle(bundle))
    assert result.conforms, result.report_text
    assert result.violations == 0


def test_bad_status_is_a_violation(tmp_path):
    dest = _mutate(tmp_path, "metrics/revenue", "status: stable", "status: live")
    result = validate(compile_bundle(load_bundle(dest)))
    assert not result.conforms
    assert "status must be draft, stable or deprecated" in result.report_text


def test_bad_trust_tier_is_a_violation(tmp_path):
    dest = _mutate(tmp_path, "skills/run-on-bq", "status: stable",
                   "status: stable\nverified:\n  - { by: robot, at: 2026-12-01T10:00:00Z }")
    result = validate(compile_bundle(load_bundle(dest)))
    # 'robot' is not human:/process:/producer-version, so the actor pattern fails
    assert not result.conforms
    assert "verifiedBy" in result.report_text or "verified" in result.report_text


def test_validator_raises_without_pyshacl(bundle, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "pyshacl":
            raise ImportError("no pyshacl")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="pyshacl"):
        validate(compile_bundle(bundle))


# --- store ----------------------------------------------------------------

def test_store_round_trip(bundle):
    store = RdfLibStore()
    store.put_graph("urn:sg:test", compile_bundle(bundle))
    assert store.triples("urn:sg:test") > 100
    assert "gross-margin" in store.get_graph("urn:sg:test")
    store.delete_graph("urn:sg:test")
    assert store.get_graph("urn:sg:test") is None


def test_store_persists_to_disk(tmp_path, bundle):
    path = tmp_path / "store.trig"
    RdfLibStore(str(path)).put_graph("urn:sg:test", compile_bundle(bundle))
    assert path.exists()
    reopened = RdfLibStore(str(path))
    assert stored_fingerprint(reopened, "urn:sg:test") == bundle.fingerprint()


# --- sync -----------------------------------------------------------------

def test_sync_publishes_then_no_ops(bundle):
    store = RdfLibStore()
    first = sync(bundle, store)
    assert first.published and first.reason == "published" and first.validated is True

    second = sync(bundle, store)
    assert not second.published
    assert "already holds this fingerprint" in second.reason

    forced = sync(bundle, store, force=True)
    assert forced.published and forced.reason == "forced republish"


def test_sync_replaces_a_changed_bundle(bundle, tmp_path):
    store = RdfLibStore()
    sync(bundle, store)
    dest = _mutate(tmp_path, "metrics/revenue", "status: stable", "status: draft")
    changed = load_bundle(dest)
    result = sync(changed, store)
    assert result.published
    assert "fingerprint changed" in result.reason
    assert stored_fingerprint(store, result.graph) == changed.fingerprint()


def test_sync_refuses_a_malformed_bundle(tmp_path):
    dest = _mutate(tmp_path, "metrics/revenue", "status: stable", "status: live")
    with pytest.raises(ValueError, match="does not conform"):
        sync(load_bundle(dest), RdfLibStore())
    assert RdfLibStore().get_graph("urn:sg:acme_retail") is None


def test_sync_can_skip_validation(tmp_path, bundle):
    dest = _mutate(tmp_path, "metrics/revenue", "status: stable", "status: live")
    result = sync(load_bundle(dest), RdfLibStore(), validate=False)
    assert result.published and result.validated is None


# --- HTTP Graph Store Protocol --------------------------------------------

def test_graph_store_client_speaks_the_graph_store_protocol():
    import httpx

    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["graph"] = request.url.params.get("graph")
        seen["content_type"] = request.headers.get("content-type")
        if request.method == "GET":
            return httpx.Response(200, text="@prefix sg: <urn:sg:vocab:> .\n")
        return httpx.Response(204)

    client = GraphStoreClient("http://fuseki.test/ds/data")
    client._client = httpx.Client(transport=httpx.MockTransport(handler))
    client.put_graph("urn:sg:test", "@prefix sg: <urn:sg:vocab:> .\n")
    assert seen == {"method": "PUT", "graph": "urn:sg:test", "content_type": "text/turtle; charset=utf-8"}
    assert client.get_graph("urn:sg:test") is not None


def test_graph_store_client_treats_404_as_no_graph():
    import httpx

    client = GraphStoreClient("http://fuseki.test/ds/data")
    client._client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    assert client.get_graph("urn:sg:missing") is None


# --- CLI ------------------------------------------------------------------

def test_cli_validate_passes_and_fails(tmp_path, capsys):
    assert cli_main(["validate", "--bundle", str(BUNDLE)]) == 0
    dest = _mutate(tmp_path, "metrics/revenue", "status: stable", "status: live")
    assert cli_main(["validate", "--bundle", str(dest)]) == 1


def test_cli_sync_writes_a_persistent_store(tmp_path, capsys):
    store = tmp_path / "store.trig"
    assert cli_main(["sync", "--bundle", str(BUNDLE), "--path", str(store)]) == 0
    assert store.exists()
    assert "published  : True" in capsys.readouterr().out
    cli_main(["sync", "--bundle", str(BUNDLE), "--path", str(store)])
    assert "already holds this fingerprint" in capsys.readouterr().out


def test_cli_sync_refuses_invalid_bundle_cleanly(tmp_path, capsys):
    import shutil

    from sovereign_okf.cli import main

    bundle = tmp_path / "bad_bundle"
    shutil.copytree(Path(__file__).resolve().parents[1] / "demo" / "bundles" / "acme_retail", bundle)
    concept = bundle / "metrics" / "revenue.md"
    concept.write_text(concept.read_text().replace("status: stable", "status: shipped", 1))
    store_path = tmp_path / "store.trig"

    code = main(["sync", "--bundle", str(bundle), "--path", str(store_path)])

    err = capsys.readouterr().err
    assert code == 1
    assert "nothing was published" in err
    assert "Traceback" not in err
    assert not store_path.exists()


def test_store_roundtrip_emits_no_deprecation_warnings(tmp_path):
    import warnings

    store_path = tmp_path / "s.trig"
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        store = RdfLibStore(str(store_path))
        store.put_graph("urn:sg:t", "<urn:a> <urn:b> <urn:c> .")
        RdfLibStore(str(store_path))


def test_graph_store_auth_reads_env_and_requires_both(monkeypatch):
    monkeypatch.delenv("SOVEREIGN_STORE_USER", raising=False)
    monkeypatch.delenv("SOVEREIGN_STORE_PASSWORD", raising=False)
    assert graph_store_auth() is None
    monkeypatch.setenv("SOVEREIGN_STORE_USER", "admin")
    with pytest.raises(ValueError, match="both a user and a password"):
        graph_store_auth()
    monkeypatch.setenv("SOVEREIGN_STORE_PASSWORD", "s3cret")
    assert graph_store_auth() == ("admin", "s3cret")
    assert graph_store_auth("cli-user", "cli-pass") == ("cli-user", "cli-pass")


def test_cli_sync_passes_store_auth_from_env(monkeypatch, capsys):
    monkeypatch.setenv("SOVEREIGN_STORE_USER", "admin")
    monkeypatch.setenv("SOVEREIGN_STORE_PASSWORD", "s3cret")
    seen = {}

    class DummyStore:
        def __init__(self, url, *, auth=None, timeout=30.0):
            seen["url"] = url
            seen["auth"] = auth

    def fake_sync(bundle, store, **kwargs):
        from types import SimpleNamespace
        return SimpleNamespace(
            graph="urn:sg:test", fingerprint="abcd" * 8,
            published=True, reason="published", validated=True,
        )

    monkeypatch.setattr("sovereign_okf.cli.GraphStoreClient", DummyStore)
    monkeypatch.setattr("sovereign_okf.cli.sync", fake_sync)
    rc = cli_main(["sync", "--bundle", str(BUNDLE), "--store", "fuseki",
                   "--url", "http://fuseki.test/ds/data"])
    assert rc == 0
    assert seen["url"] == "http://fuseki.test/ds/data"
    assert seen["auth"] == ("admin", "s3cret")
    out = capsys.readouterr()
    assert "s3cret" not in out.out and "s3cret" not in out.err
