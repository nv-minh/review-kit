PYTHON ?= python3
RK := $(PYTHON) bin/rk

.PHONY: help test eval eval-core eval-example lint check static coverage doctor install-dry install clean-pyc

help:
	@echo "Review Kit v3 — Development & Verification Targets"
	@echo "  make test          Run unit & integration test suite"
	@echo "  make eval          Run BOTH strict golden regression suites (default + example-microservices)"
	@echo "  make eval-core     Run zero-config core golden evals (--strict)"
	@echo "  make eval-example  Run multi-repo example profile golden evals (--strict)"
	@echo "  make lint          Verify Python syntax & profile schemas"
	@echo "  make check         Run lint + test + eval (needs only Python)"
	@echo "  make static        Run ruff and mypy (pip install -r requirements-dev.txt)"
	@echo "  make coverage      Run the tests with branch coverage and check the minimum (same requirements)"
	@echo "  make doctor        Inspect environment, transports & active profiles"
	@echo "  make install-dry   Preview CLI, Claude Code & Antigravity plugin install"
	@echo "  make install       Apply CLI, Claude Code & Antigravity plugin install"

lint:
	$(PYTHON) -m compileall -q core packs tests install.py
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -W error::SyntaxWarning -W error::DeprecationWarning -c 'import importlib, pkgutil, core, packs; [importlib.import_module(m.name) for pkg in (core, packs) for m in pkgutil.walk_packages(pkg.__path__, pkg.__name__ + ".")]'
	$(RK) profile validate --profile default
	$(RK) profile validate --profile example-microservices

test:
	REVIEW_KIT_AUDIT_LOG=0 $(PYTHON) -m unittest discover -s tests -v

eval-core:
	$(RK) eval --profile default --cases evals/core-cases --strict

eval-example:
	$(RK) eval --profile example-microservices --cases evals/example-cases --strict

eval: eval-core eval-example

check: lint test eval

static:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m mypy

coverage:
	REVIEW_KIT_AUDIT_LOG=0 $(PYTHON) -m coverage run -m unittest discover -s tests
	$(PYTHON) -m coverage report --skip-covered

doctor:
	$(RK) doctor

install-dry:
	$(PYTHON) install.py link --target all

install:
	$(PYTHON) install.py link --target all --apply

clean-pyc:
	find . -type d -name '__pycache__' -exec rm -rf {} +
