# Convenience shortcuts for the checks CI runs (.github/workflows/validate.yml).
#
# Targets:
#   make validate     - structural fixture validation (tools/validate/validate.py)
#   make test         - repository test suite (unittest discover tests)
#   make check-changelog - require a new changelog fragment for governed changes
#                         (tools/validate/check_changelog.py)
#   make check-links  - check fixture source reference links (tools/validate/check_source_links.py)
#   make coverage     - test suite under branch coverage of tools/, failing below
#                       .coveragerc's fail_under (what CI's coverage job runs);
#                       needs the dev dependency `pip install coverage==7.16.2`
#   make registry     - print PACK's canonical registry, or write it outside
#                       the pack with OUTPUT=PATH (tools/registry/generate.py).
#                       PACK defaults to protocol-28.
#   make registry-check - generate twice outside the packs and validate the
#                         resulting registries (what CI runs)
#   make records      - write PACK/evidence/records/*.json, the CF-04 structural
#                       verification records (tools/evidence/record_structural.py);
#                       PACK defaults to protocol-28 (set PACK=protocol-30 for
#                       Protocol 30). Run it after a fixture changes: a record
#                       holds the hash of the file it checked.
#   make records-all  - write CF-04 structural verification records for both
#                       protocol-28 and protocol-30
#   make registry-diff- compare two registries and report what changed
#                       (tools/registry/diff.py); OLD and NEW are the registry
#                       files, FORMAT is text (default), json or markdown.
#   make pack         - build dist/protocolcanary-fixtures-VERSION.tar.gz for PACK
#                       (tools/pack/pack.py); VERSION is required, e.g. VERSION=1.0.0
#   make lint         - run Ruff linter (ruff check .) matching ruff.toml
#   make format-check - check formatting (ruff format --check .) matching ruff.toml
#   make ml-dsa-verify - verify CAP-87 ML-DSA vectors via tools/ml-dsa-vectors/
#   make ml-dsa-test  - run Rust verifier tests and Python CAP-87 vector tests
#   make check        - all of the above, in CI's order; stops at the first failure
#
# Run from the repository root (make defaults to this file's directory).
# Requires Python 3.11+ (the validator uses the stdlib `tomllib` module).

# PACK selects the pack for pack-scoped targets (`protocol-28` or `protocol-30`).
# Use `make records-all` to refresh evidence records for both packs at once.
PACK ?= protocol-28
OLD ?=
NEW ?=
FORMAT ?= text

.PHONY: validate lint format-check test check-changelog check-links coverage registry registry-check records records-all registry-diff pack ml-dsa-verify ml-dsa-test check

validate:
	python3 tools/validate/validate.py

check-changelog:
	python3 tools/validate/check_changelog.py

check-links:
	python3 tools/validate/check_source_links.py

test:
	python3 -m unittest discover tests -v

coverage:
	coverage run -m unittest discover tests
	coverage report -m

registry:
	python3 tools/registry/generate.py $(PACK) $(if $(OUTPUT),--output "$(OUTPUT)",--stdout)

registry-check:
	python3 tools/registry/check_all.py

records:
	python3 tools/evidence/record_structural.py $(PACK)

records-all:
	python3 tools/evidence/record_structural.py protocol-28
	python3 tools/evidence/record_structural.py protocol-30

registry-diff:
	@test -n "$(OLD)" && test -n "$(NEW)" || { echo "usage: make registry-diff OLD=REGISTRY NEW=REGISTRY [FORMAT=text|json|markdown]" >&2; exit 2; }
	python3 tools/registry/diff.py "$(OLD)" "$(NEW)" --format "$(FORMAT)"

pack:
	@test -n "$(VERSION)" || { echo "usage: make pack VERSION=1.0.0 [PACK=protocol-28]" >&2; exit 2; }
	python3 tools/pack/pack.py $(PACK) --version $(VERSION) --output-dir dist

lint:
	ruff check .

format-check:
	ruff format --check .

ml-dsa-verify:
	cargo run --manifest-path tools/ml-dsa-vectors/Cargo.toml --bin verify -- tests/vectors/cap-0087

ml-dsa-test:
	cargo test --manifest-path tools/ml-dsa-vectors/Cargo.toml --bin verify
	python3 -m unittest tests/test_cap87_ml_dsa_vectors.py -v

check: lint format-check validate registry-check test
