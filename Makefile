.DEFAULT_GOAL := help

# The same tox environments as CI.
TOX = uvx --with tox-uv tox
# Arguments for the test runner, for example ARGS="-t test_totp".
ARGS ?=
# Python of make test and make coverage: a supported one, not tox's own.
PYTHON ?= 3.13
# The test matrix of .github/workflows/test-matrix.yml.
CI_TESTS = py313-plone62,py312-plone62,py311-plone61,py310-plone60

.PHONY: help
help: ## Show the make targets
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*## "} {printf "  %-10s %s\n", $$1, $$2}'

.PHONY: format
format: ## Format the code
	$(TOX) -e format

.PHONY: lint
lint: ## Run the linters, as CI does
	$(TOX) -e lint

.PHONY: test
test: ## Run the tests on Plone 6.2; ARGS="-t test_totp" for one module
	$(TOX) -e test -x testenv:test.base_python=python$(PYTHON) -- $(ARGS)

.PHONY: coverage
coverage: ## Run the tests with a coverage report in htmlcov/
	$(TOX) -e coverage -x testenv:coverage.base_python=python$(PYTHON) -- $(ARGS)

.PHONY: ci
ci: ## Run all CI checks: lint, dependencies, release check, tests on each Plone
	$(TOX) -e lint,dependencies,circular,release-check,$(CI_TESTS)

.PHONY: build-js
build-js: ## Minify the JavaScript of the Classic UI pages
	npx minify src/pas/plugins/tfa/browser/static/js/main.js > src/pas/plugins/tfa/browser/static/js/main.min.js

.PHONY: i18n
i18n: ## Rebuild the .pot file and update the .po files of all languages
	python3 src/pas/plugins/tfa/locales/update.py

ZEST_RELEASER = uvx --from zest.releaser --with 'zestreleaser.towncrier>=2.0.0' --with zest.pocompile
# For example RELEASE_ARGS=--no-input: the default answers.
RELEASE_ARGS ?=

.PHONY: release
release: ## Release to PyPI, with one CI run: on the tag
	$(ZEST_RELEASER) prerelease $(RELEASE_ARGS)
	$(ZEST_RELEASER) release $(RELEASE_ARGS)
	$(ZEST_RELEASER) postrelease $(RELEASE_ARGS)
	@# Push only after the postrelease commit: amending another commit would
	@# change the release.
	@git log -1 --format=%s | grep -q '^Back to development' \
		|| { echo "No postrelease commit: nothing pushed."; exit 1; }
	@# One push, and only the tag starts CI: main is the same code with a new
	@# version number.
	git commit --amend -m "$$(git log -1 --format=%B)" -m "[skip ci]"
	git push --follow-tags
