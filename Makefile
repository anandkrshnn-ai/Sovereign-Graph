.PHONY: help test lint bench demo install

help:
	@echo "make test    run the pytest suite"
	@echo "make lint    ruff check"
	@echo "make bench   reproduce every number in the README (~10s, CPU only)"
	@echo "make demo    enforce the OKF sample bundle: six refusals"

test:
	python -m pytest -q

lint:
	python -m ruff check .

bench:
	python bench/run.py

demo:
	python demo/okf_refusals.py
