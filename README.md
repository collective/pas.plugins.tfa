# pas.plugins.tfa

<img align="right" width="112" src="https://raw.githubusercontent.com/collective/pas.plugins.tfa/main/docs/images/shield.svg" alt=""> [![PyPI](https://img.shields.io/pypi/v/pas.plugins.tfa)](https://pypi.org/project/pas.plugins.tfa/) [![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](https://github.com/collective/pas.plugins.tfa/blob/main/setup.py) [![Plone](https://img.shields.io/badge/Plone-6.0%20%7C%206.1%20%7C%206.2-0083BE)](https://plone.org) [![Classic UI and Volto](https://img.shields.io/badge/Classic%20UI-Volto-0083BE)](https://github.com/collective/volto-mfa) [![Tests](https://github.com/collective/pas.plugins.tfa/actions/workflows/test-matrix.yml/badge.svg)](https://github.com/collective/pas.plugins.tfa/actions/workflows/test-matrix.yml) [![codecov](https://codecov.io/gh/collective/pas.plugins.tfa/graph/badge.svg?token=zlHC8DqCsG)](https://codecov.io/gh/collective/pas.plugins.tfa) [![License](https://img.shields.io/badge/license-GPLv2-green)](https://github.com/collective/pas.plugins.tfa/blob/main/LICENSE.md)

**Two-factor authentication for Plone 6, in Classic UI and Volto.**

A password alone is one leaked database or one phishing mail away from an
account takeover. pas.plugins.tfa adds a second step to the Plone login: a
code from an authenticator app on the user's phone, or a passkey. It plugs
into Plone's own login machinery (PAS), so it works with the login form of
Classic UI, with Volto through
[volto-mfa](https://github.com/collective/volto-mfa), and with the REST API.

## Key features

- **Authenticator apps**: any app that supports time-based one-time codes
  (TOTP), such as Google Authenticator, Microsoft Authenticator, Aegis,
  1Password or Bitwarden. Users scan a QR code and confirm it with a code.
- **Passkeys**: log in with Touch ID, Windows Hello or a security key, without
  password and code (Volto and REST API).
- **Recovery codes**: 10 single-use codes for a lost phone.
- **Remember this device for 30 days**: an option for sites that want fewer
  code prompts on trusted devices.
- **Optional or required**: let users choose, nudge them with a warning after
  login, or require 2FA for everybody.
- **Built to resist attacks**: each code works once, after 5 wrong codes all
  codes are refused for 15 minutes, and keys never leave the server once
  confirmed.

| Setting up 2FA | Logging in |
| --- | --- |
| ![The Two-factor authentication page: a QR code, the steps to scan it, and a field for the code from the app](https://raw.githubusercontent.com/collective/pas.plugins.tfa/main/docs/images/setup.png) | ![The two-step verification page after the password: a code field and "Remember this device for 30 days"](https://raw.githubusercontent.com/collective/pas.plugins.tfa/main/docs/images/code-step.png) |
| Users scan the QR code and confirm it with a code from the app. | After the password, the code from the app, or a recovery code. |

## Contents

- [Installation](#installation)
- [Settings](#settings)
- [User adoption strategy](#user-adoption-strategy)
- [Features](#features)
- [Security](#security)
- [REST API](#rest-api)
- [Development](#development)
- [Credits](#credits)
- [License](#license)

## Installation

| Plone | Python |
| --- | --- |
| 6.2 | 3.12, 3.13 |
| 6.1 | 3.11 |
| 6.0 | 3.10 |

Add `pas.plugins.tfa` to the dependencies of your project, for example in
`pyproject.toml`:

```toml
dependencies = [
    "pas.plugins.tfa",
]
```

or install it directly:

```shell
pip install pas.plugins.tfa
```

With buildout, add it to the eggs:

```ini
[instance]
eggs =
    pas.plugins.tfa
```

Restart Plone, go to *Site Setup* > *Add-ons* and install
**pas.plugins.tfa**. This adds the PAS plugin, the "Two-factor
authentication" control panel and the "Two-factor authentication" item in the
personal menu.

**Upgrading**: after installing a new version, *Site Setup* > *Add-ons* shows
an *Upgrade* button for pas.plugins.tfa. The upgrade steps keep the 2FA setup
of all users.

**Volto**: install [volto-mfa](https://github.com/collective/volto-mfa) in the
frontend. It adds the code step to the Volto login form, the "Log in with a
passkey" button and the `/two-factor-authentication` page.

**Uninstalling**: *Site Setup* > *Add-ons* > *Uninstall* removes the plugin,
the settings and the 2FA data of all users: keys, recovery codes and
passkeys. After a reinstall, nobody has 2FA on without recovery codes.

## Settings

*Site Setup* > *Users* > *Two-factor authentication*:

| Setting | Default | What it does |
| --- | --- | --- |
| Two-factor authentication | Optional | *Optional*: each user decides. *Required*: users without 2FA set it up at their next login, and nobody can turn it off. |
| Allow users to remember a device for 30 days | Off | Shows "Remember this device for 30 days" in the code step. On a remembered device, the password is enough. |
| Warn users to enable 2FA to improve security after login, if not enabled | Off | With 2FA *Optional*, users without 2FA see a warning after login with a link to set it up. |

## User adoption strategy

Making 2FA *Required* on the day the add-on is installed locks every user out
until they have an authenticator app at hand. Moving to *Required* in steps
works best:

1. Install the add-on with 2FA *Optional* and the warning after login off.
   Early adopters find "Two-factor authentication" in the personal menu, set it
   up and tell others about it.
2. After 2 weeks, turn on "Warn users to enable 2FA to improve security after
   login, if not enabled". Every user without 2FA is reminded at each login.
3. After 2 months, set 2FA to *Required*. Users who still haven't set it up do
   so at their next login.

## Features

### Setting up 2FA

"Two-factor authentication" in the personal menu opens the page where users
manage their 2FA. *Set up 2FA* shows a QR code for the authenticator app, and
under "Can't scan the QR code?" the key to type in by hand. 2FA is on after
the user enters a valid code from the app: a key that was never confirmed
can't lock anybody out.

With 2FA *Required*, a user without 2FA gets the same QR code right after the
password, and can only continue after entering a valid code.

### Logging in

After a correct password, users with 2FA get the code step instead of being
logged in. They enter the 6-digit code from the app, or one of their recovery
codes. The code step belongs to that password step: it works for 10 minutes,
for that user only.

### Recovery codes

After setting up 2FA, users get 10 recovery codes, with *Download* and *Copy*
buttons. They continue after ticking "I have stored my recovery codes". Each
recovery code works once, instead of a code from the app. On the same page,
users see how many codes are left and make a new set, after entering a code.

### Remember this device

When the site allows it, the code step has "Remember this device for 30
days". On that device, logging in needs only the password for 30 days. The
device gets a signed cookie, which stops working when 2FA is turned off,
reset or set up again, or when the setting is turned off.

### Reset and turning off

With 2FA *Optional*, users turn 2FA off on the same page, with a valid code.

With 2FA *Required*, users can't turn it off, but can reset it for a new
phone: *Reset 2FA*, after a code from the current app or a recovery code for
a lost phone, shows a QR code with a new key. The current key keeps working
until a valid code from the new one is entered.

### Passkeys

A passkey replaces both password and code: the device checks the user with a
fingerprint, face or PIN, and the passkey only works on the site's own domain.
So a login with a passkey also passes 2FA, required or not. With volto-mfa,
users add and remove passkeys on the Two-factor authentication page, after
entering their password, and log in with *Log in with a passkey*. Classic UI
has no passkey pages yet; the [REST API](#passkeys-1) has everything.

### For administrators

- **Reset 2FA for a user** who lost both phone and recovery codes: *Site
  Setup* > *Users*, select the user and uncheck *Two Factor Authentication*.
  This removes the key, the recovery codes and the passkeys. With 2FA
  *Required*, the user sets 2FA up again at the next login.
- **Deleted users**: their recovery codes and passkeys are removed too, so a
  new user with the same id doesn't get them.
- **Translations**: Dutch, French, German, Italian, Portuguese and Spanish.
  Plone shows them in the language of the site or the browser. To add a
  language, see [Translations](#translations).

## Security

- Each code from the app works once: a code seen over someone's shoulder or
  caught in transit can't be used again.
- After 5 wrong codes or recovery codes in a row, all codes of that user are
  refused for 15 minutes, in Classic UI, Volto and the REST API.
- Recovery codes are stored as salted PBKDF2 hashes. Passkeys are stored as
  public keys only.
- The key of the authenticator app is never in a REST response once 2FA is
  on, and the QR code is only shown during a setup, right after the password
  step or on the user's own page.
- The code step is tied to its password step by a signature that expires
  after 10 minutes. A valid code alone, without the password step, logs
  nobody in.
- Passkey challenges work once, for 5 minutes.
- `tests/test_attacks.py` tests these attacks, and runs on every change.

## REST API

For the logged-in user (permission "Set own properties"):

| Request | Body | Response |
| --- | --- | --- |
| `GET @tfa` | | `enabled`, `required`, `can_turn_off`, `recovery_codes_left`, `remember_device` |
| `POST @tfa/setup` | `code` (reset only) | `qr_code` (`otpauth://` URI) and `secret`; 2FA stays off. With 2FA on and required: a reset, which needs a current or recovery `code`; the current key works until `@tfa/verify` |
| `POST @tfa/verify` | `code` | switches 2FA on, or to the new key; `recovery_codes` |
| `POST @tfa/disable` | `code` | switches 2FA off (204); 403 when 2FA is required |
| `POST @tfa/recovery-codes` | `code` (current or recovery) | a new set of `recovery_codes` |

An invalid code gives 400. After 5 wrong codes or recovery codes in a row, all
codes of the user are refused for 15 minutes, with 429, at `@tfa` and `@login`.

At `@login`, the password step returns `signature` and `remember_device` (whether
the control panel allows remembering a device). The code step sends `login`,
`otp` and that `signature`, and also accepts `"remember": true`, which sets the
"remember this device" cookie when the control panel allows it. A wrong code
gives 401. When the code step completes a setup, the response has
`recovery_codes` next to the `token`.

The control panel settings are at `@controlpanels/tfa-settings`.

### Passkeys

Only the public keys are stored, on the PAS plugin. Passkeys are bound to the
host name of the site URL; with Volto, reach the API through `++api++` on the
frontend host, so that the site URL is the frontend URL.

| Request | Body | Response |
| --- | --- | --- |
| `GET @passkeys` | | `items`: `id`, `name`, `created`, `last_used` (Unix times) |
| `POST @passkeys/options` | `password` | `options` for `navigator.credentials.create()` (JSON, base64url) and a signed `challenge`; 401 for a wrong password |
| `POST @passkeys` | `credential` (the browser's response as JSON), `challenge`, `name` | the new passkey (201); 400 when not valid |
| `DELETE @passkeys/<id>` | | 204 |
| `POST @passkey-login/options` | | `options` for `navigator.credentials.get()` and a signed `challenge`, for anonymous users |
| `POST @passkey-login` | `credential`, `challenge` | `token`, as from `@login`; 401 when not valid |

A challenge works once, for 5 minutes. The options ask for a passkey that
checks the user and is stored on the device (`residentKey` and
`userVerification` required), so the login needs no login name. With the
`client-device` hint, Chrome goes straight to Touch ID or Windows Hello instead
of asking for a security key first.

### Users

The authenticator key is never in `@users` or `@userschema`. `@userschema`
lists the 2FA checkbox only for users who can manage users. On their own
account, `PATCH @users` refuses changes to the 2FA fields (400): users turn 2FA
on and off with `@tfa`. When an administrator turns 2FA off for a user, the
key, the recovery codes and the passkeys are removed.

For Volto (plone.volto), the `personal_tools` actions get "Two-factor
authentication", linking to `/two-factor-authentication`, the page of
[volto-mfa](https://github.com/collective/volto-mfa).

## Development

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

To try the add-on in a Plone 6.0 instance:

```shell
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -e . Plone cookiecutter
.venv/bin/cookiecutter -f --no-input --config-file instance.yaml https://github.com/plone/cookiecutter-zope-instance
.venv/bin/runwsgi -v instance/etc/zope.ini
```

Then open http://localhost:8080, log in as `admin` with password `admin`,
create a Plone site, and install pas.plugins.tfa in *Site Setup* > *Add-ons*.

### Changelog

Every change gets a news fragment in `news/`, named after its issue, such as
`57.bugfix`, with a short description and your GitHub handle:

```
Describe your change shortly. @username
```

The types are `breaking`, `feature`, `bugfix`, `internal`, `documentation` and
`tests`. towncrier collects them into `CHANGES.md` at the release.

### Translations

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

### Make a release

On an up-to-date `main`:

```shell
make release
```

This runs prerelease, release (with the upload to PyPI) and postrelease of zest.releaser, with towncrier for `CHANGES.md`, and then pushes `main` and the tag at once. The last commit on `main` has `[skip ci]`, so CI runs once, for the tag. Add `RELEASE_ARGS=--no-input` to take the default answers.

## Credits

pas.plugins.tfa is heavily inspired by and built upon
[collective.googleauthenticator](https://github.com/collective/collective.googleauthenticator);
major credit goes to its contributors.

Initial plugin development by [Mauro Amico](https://github.com/mamico).
Everyone who worked on it is listed in
[CONTRIBUTORS.md](https://github.com/collective/pas.plugins.tfa/blob/main/CONTRIBUTORS.md).
Put your name there, you deserve it!

Questions, bugs and ideas are welcome in the
[issue tracker](https://github.com/collective/pas.plugins.tfa/issues).

## License

The project is licensed under the
[GNU General Public License, version 2](https://github.com/collective/pas.plugins.tfa/blob/main/LICENSE.md).
