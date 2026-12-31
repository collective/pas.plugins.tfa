build-js:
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
