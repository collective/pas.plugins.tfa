# Develop pas.plugins.tfa

## Tests and checks

The checks run with [tox](https://tox.wiki), in the same environments as CI.
The make targets start them with uv:

| Command | What it does |
| --- | --- |
| `make test` | Run the tests on Plone 6.2 and Python 3.13 |
| `make test ARGS="-t test_totp"` | Run the tests of one module |
| `make coverage` | Run the tests with a coverage report in `htmlcov/` |
| `make format` | Format the code |
| `make lint` | Lint the code |
| `make ci` | Run all CI checks: lint, dependencies, circular dependencies, release check, and the tests on Plone 6.0, 6.1 and 6.2 |
| `make` | List all targets |

For another Python version, add `PYTHON=3.12`. Other tox environments run
with `uvx --with tox-uv tox -e <name>`; `uvx tox list` lists them.

## Try it in an instance

To try the add-on in a Plone 6.0 instance:

```shell
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -e . Plone cookiecutter
.venv/bin/cookiecutter -f --no-input --config-file instance.yaml https://github.com/plone/cookiecutter-zope-instance
.venv/bin/runwsgi -v instance/etc/zope.ini
```

Then open http://localhost:8080, log in as `admin` with password `admin`,
create a Plone site, and install pas.plugins.tfa in *Site Setup* > *Add-ons*.

## Changelog

Every change gets a news fragment in `news/`, named after its issue, such as
`57.bugfix`, with a short description and your GitHub handle:

```
Describe your change shortly. @username
```

The types are `breaking`, `feature`, `bugfix`, `internal`, `documentation` and
`tests`. towncrier collects them into `CHANGES.md` at the release.

## Translations

The messages are in `src/pas/plugins/tfa/locales`. After changing messages in
the code or templates, run:

```shell
make i18n
```

This rebuilds `pas.plugins.tfa.pot` and updates the `.po` file of every
language; then fill in the new `msgstr` lines. To add a language, create its
folder first, for example `mkdir src/pas/plugins/tfa/locales/sv`. Releases
include the compiled `.mo` files. To see the translations in a development
instance, set the environment variable `zope_i18n_compile_mo_files=true`.

## Make a release

On an up-to-date `main`:

```shell
make release
```

This runs prerelease, release (with the upload to PyPI) and postrelease of zest.releaser, with towncrier for `CHANGES.md`, and then pushes `main` and the tag at once. The last commit on `main` has `[skip ci]`, so CI runs once, for the tag. Add `RELEASE_ARGS=--no-input` to take the default answers.
