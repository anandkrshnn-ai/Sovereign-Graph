"""The publish path against a real HTTP Graph Store, not a mock.

Two backends, one test:

* ``SOVEREIGN_STORE_URL`` set -> the test runs against that store. CI's
  ``store-integration`` job points it at Fuseki; point it at
  ``http://localhost:7878/store`` for Oxigraph and the same tests run.
* not set -> the test starts a minimal in-process Graph Store server (rdflib
  behind ``http.server``) on a random port, so the HTTP path -- PUT, GET, DELETE,
  ``?graph=``, 404 -- is exercised on every run, including a
  laptop with no Docker.

``SOVEREIGN_REQUIRE_STORE=1`` turns "the store is unreachable" into a failure
instead of a skip, so the integration job can never pass by silently skipping.
"""
from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from sovereign_okf import load_bundle, sync
from sovereign_okf.store import GraphStoreClient, graph_store_auth, stored_fingerprint

BUNDLE = Path(__file__).resolve().parents[2] / "demo" / "bundles" / "acme_retail"

pytestmark = pytest.mark.store


# --- a minimal Graph Store Protocol server, for when no store is configured ---


def _make_handler():
    import rdflib

    dataset = rdflib.Dataset()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):  # keep pytest output clean
            pass

        def _graph_name(self):
            query = parse_qs(urlparse(self.path).query)
            return (query.get("graph") or [None])[0]

        def _graph(self, name):
            return dataset.graph(rdflib.URIRef(name)) if name else dataset.default_graph

        def _reply(self, status, body: bytes = b"", content_type="text/turtle"):
            self.send_response(status)
            if body:
                self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length") or 0)
            payload = self.rfile.read(length).decode("utf-8")
            try:
                parsed = rdflib.Graph().parse(data=payload, format="turtle")
            except Exception as exc:  # noqa: BLE001 - surface a 400 like a real store
                self._reply(400, str(exc).encode())
                return
            target = self._graph(self._graph_name())
            target.remove((None, None, None))
            for triple in parsed:
                target.add(triple)
            self._reply(204)

        def do_GET(self):
            target = self._graph(self._graph_name())
            if len(target) == 0:
                self._reply(404)
                return
            self._reply(200, target.serialize(format="turtle").encode("utf-8"))

        def do_DELETE(self):
            self._graph(self._graph_name()).remove((None, None, None))
            self._reply(204)

    return Handler


@contextmanager
def _local_graph_store():
    server = HTTPServer(("127.0.0.1", 0), _make_handler())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/store"
    finally:
        server.shutdown()
        server.server_close()


# --- fixtures --------------------------------------------------------------


def _unavailable(reason: str):
    if os.getenv("SOVEREIGN_REQUIRE_STORE") == "1":
        pytest.fail(f"triple store required but unavailable: {reason}")
    pytest.skip(f"triple store not available: {reason}")


def _wait_for(url: str, timeout: float = 60.0) -> None:
    """Poll until the endpoint answers anything at all (a fresh container is slow)."""
    import httpx

    deadline = time.monotonic() + timeout
    last: Exception | None = None
    while time.monotonic() < deadline:
        try:
            httpx.get(url, timeout=2.0)
            return
        except Exception as exc:  # noqa: BLE001 - any connection error means "not yet"
            last = exc
            time.sleep(0.5)
    _unavailable(f"{url} did not answer within {timeout:.0f}s ({last})")


@pytest.fixture()
def store_url():
    url = os.getenv("SOVEREIGN_STORE_URL")
    if url:
        _wait_for(url)
        yield url
        return
    with _local_graph_store() as local:
        yield local


@pytest.fixture()
def client(store_url):
    # In-process server has no login. A live Fuseki (CI or compose) sets
    # SOVEREIGN_STORE_USER / SOVEREIGN_STORE_PASSWORD; graph_store_auth() is then a tuple.
    with GraphStoreClient(store_url, auth=graph_store_auth()) as c:
        yield c


# --- tests -----------------------------------------------------------------


def test_put_and_get_round_trip(client, store_url):
    from sovereign_okf import compile_bundle

    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:round-trip"
    client.put_graph(graph, compile_bundle(bundle))

    fetched = client.get_graph(graph)
    assert fetched and "gross-margin" in fetched
    assert stored_fingerprint(client, graph) == bundle.fingerprint()
    client.delete_graph(graph)
    assert client.get_graph(graph) is None


def test_sync_publishes_once_then_no_ops(client):
    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:idempotent"
    client.delete_graph(graph)

    first = sync(bundle, client, graph=graph)
    assert first.published and first.validated is True

    second = sync(bundle, client, graph=graph)
    assert not second.published
    assert "already holds this fingerprint" in second.reason


def test_sync_replaces_a_changed_bundle(client, tmp_path):
    import shutil

    bundle = load_bundle(BUNDLE)
    graph = "urn:sg:test:changed"
    client.delete_graph(graph)
    sync(bundle, client, graph=graph)

    dest = tmp_path / "acme_retail"
    shutil.copytree(BUNDLE, dest)
    metric = dest / "metrics" / "revenue.md"
    metric.write_text(metric.read_text().replace("status: stable", "status: draft", 1))

    changed = load_bundle(dest)
    result = sync(changed, client, graph=graph)
    assert result.published and "fingerprint changed" in result.reason
    assert stored_fingerprint(client, graph) == changed.fingerprint()


def test_deleting_an_absent_graph_is_not_an_error(client):
    client.delete_graph("urn:sg:test:never-existed")
    assert client.get_graph("urn:sg:test:never-existed") is None
