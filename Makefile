.PHONY: help test lint bench bench-update demo compile impact validate sync pr-check store-check install

help:
	@echo "make test    run the pytest suite"
	@echo "make lint    ruff check"
	@echo "make bench   reproduce every number in the README (~10s, CPU only; prints, writes nothing)"
	@echo "make bench-update   rerun and overwrite bench/results.md and bench/results.json"
	@echo "make demo    enforce the OKF sample bundle: six refusals"
	@echo "make compile render the OKF bundle as Turtle (build/acme.ttl)"
	@echo "make impact  show what a sample ontology change breaks"
	@echo "make validate check the bundle against the OKF SHACL shapes"
	@echo "make sync    publish the bundle to a local store (idempotent)"
	@echo "make pr-check  ontology PR gate: validate + impact every bundle vs $(BASE)"
	@echo "make store-check  publish + SPARQL-assertion tests against a store (in-process, or SOVEREIGN_STORE_URL / SOVEREIGN_STORE_QUERY_URL)"

test:
	python -m pytest -q

lint:
	python -m ruff check .

bench:
	python bench/run.py

bench-update:
	python bench/run.py --write

demo:
	python demo/okf_refusals.py

compile:
	python -m sovereign_okf.cli compile --bundle demo/bundles/acme_retail --out build/acme.ttl

impact:
	python -m sovereign_okf.cli impact --old demo/bundles/acme_retail --new demo/bundles/acme_retail

validate:
	python -m sovereign_okf.cli validate --bundle demo/bundles/acme_retail

sync:
	python -m sovereign_okf.cli sync --bundle demo/bundles/acme_retail --path build/store.trig

BASE ?= origin/main

pr-check:
	./scripts/pr-check.sh $(BASE)

store-check:
	python -m pytest -q -m store -rs
