.PHONY: help test lint bench bench-update demo install

help:
	@echo "make test    run the pytest suite"
	@echo "make lint    ruff check"
	@echo "make bench   reproduce every number in the README (~10s, CPU only; prints, writes nothing)"
	@echo "make bench-update   rerun and overwrite bench/results.md and bench/results.json"
	@echo "make demo    enforce the OKF sample bundle: six refusals"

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
