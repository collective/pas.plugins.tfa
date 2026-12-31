[![Plone](https://img.shields.io/badge/Plone-6.0%20%7C%206.1-blue)](https://github.com/collective/pas.plugins.tfa/actions/workflows/meta.yml)
[![Meta](https://github.com/collective/pas.plugins.tfa/actions/workflows/meta.yml/badge.svg)](https://github.com/collective/pas.plugins.tfa/actions/workflows/meta.yml)
[![codecov](https://codecov.io/gh/collective/pas.plugins.tfa/graph/badge.svg?token=zlHC8DqCsG)](https://codecov.io/gh/collective/pas.plugins.tfa)
![Code Style](https://img.shields.io/badge/Code%20Style-Black-000000)
[![GitHub contributors](https://img.shields.io/github/contributors/collective/pas.plugins.tfa)](https://github.com/collective/pas.plugins.tfa)

- [pas.plugins.tfa](#paspluginstfa)
  - [Features](#features)
  - [Installation](#installation)
    - [via buildout](#via-buildout)
    - [via pip](#via-pip)
  - [Setting up 2FA in ClassicUI](#setting-up-2fa-in-classicui)
  - [REST API](#rest-api)
  - [Test the package in a Testenvironment](#test-the-package-in-a-testenvironment)
  - [Development](#development)
    - [Documentation of changes](#documentation-of-changes)
  - [Authors](#authors)
  - [Contributors](#contributors)
  - [Contribute](#contribute)
  - [Support](#support)
  - [License](#license)

# pas.plugins.tfa

This is a requirement for the https://github.com/collective/volto-tfa Volto plugin.

## Features

- Provides a PAS plugin to add 2FA authentication to the normal login machinery.
- Provides additional UI components & javascript for Plone ClassicUI

## Installation

### via buildout 

Install pas.plugins.tfa by adding it to your buildout

```
[buildout]
    ...
    eggs =
        pas.plugins.tfa
```

and then running `bin/buildout`

If you are only using this plugin for `volto-tfa` then you do not need to
anything further. Continue with the [installation instructions for volto-tfa](https://github.com/collective/volto-tfa/blob/main/README.md)

### via pip

checkout the package and install it via

`pip install -e .`

## Setting up 2FA in ClassicUI

In order to enable 2FA on your classic site, start by enabling the addon.

Go the Plone control panel and install "pas.plugins.tfa"

Users set up 2FA themselves: "Two-factor authentication" in the personal menu
opens a page with a QR code for an authenticator app. 2FA is switched on after
the user enters a valid code from the app. On the same page, users turn 2FA off
again with a valid code.

After setting up 2FA, users get 10 recovery codes, to download or copy, and
have to confirm they stored them before they continue. At the code step of the
login, a recovery code works instead of a code from the app, once. Only hashes
of the codes are stored; users can make a new set on the same page.

In the control panel, "Two-factor authentication" (in the Users section) sets
whether 2FA is:

- *Optional* (default): each user decides.
- *Required*: a user without 2FA who logs in with a correct password gets the
  QR code and can't continue until a valid code is entered. Users can't turn
  2FA off; "Reset 2FA" sets it up again with a new key, for a new phone or
  authenticator app. It needs a code from the current app, or a recovery code
  for a lost phone. The current key keeps working until a valid code from the
  new one is entered.

The control panel also has "Allow users to remember a device for 30 days"
(off by default). When it is on, the code step shows a checkbox "Remember this
device for 30 days". On a remembered device, logging in needs only the
password. The device gets a signed cookie (HttpOnly, and Secure when the site
is served over HTTPS); it stops working when 2FA is turned off, reset or set
up again, or when the setting is turned off.

With "Warn users to enable 2FA to improve security after login, if not
enabled" (off by default) and 2FA *Optional*, a user without 2FA sees a warning
below "Welcome! You are now logged in.": "Two-factor authentication is not
enabled yet. Set up 2FA now", with a link to the setup page. It is shown once
per login.

To reset 2FA for a user, go to the Users control panel, select the user and
uncheck 'Two Factor Authentication'. This also removes the user's secret and
recovery codes, so the old authenticator app and codes no longer work. With 2FA *Required*, the user sets
it up again at the next login.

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

A passkey replaces both password and code: the device checks the user
(fingerprint, face or PIN), and the passkey only works on this site's domain.
So logging in with a passkey also passes 2FA, required or not. Only the public
keys are stored, on the PAS plugin. Passkeys are bound to the host name of the
site URL; with Volto, reach the API through `++api++` on the frontend host, so
that the site URL is the frontend URL.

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

The authenticator key is never in `@users` or `@userschema`. `@userschema`
lists the 2FA checkbox only for users who can manage users. On their own
account, `PATCH @users` refuses changes to the 2FA fields (400): users turn 2FA
on and off with `@tfa`. When an administrator turns 2FA off for a user, the
key and the recovery codes are removed.

For Volto (plone.volto), the `personal_tools` actions get "Two-factor
authentication", linking to `/two-factor-authentication`, the page of
[volto-mfa](https://github.com/collective/volto-mfa).

## Test the package in a Testenvironment

```
python3 -m venv ./venv
source venv/bin/activate
pip install cookiecutter
pip install mxdev
mxdev -c mx.ini
pip install -r requirements-mxdev.txt
cookiecutter -f --no-input --config-file instance.yaml https://github.com/plone/cookiecutter-zope-instance
runwsgi -v instance/etc/zope.ini
deactivate 
```

## Development

we use tox

```
python3 -m venv ./venv
source venv/bin/activate
tox -e init
```

Format the code run 

```
tox -e format
```

Lint the code run 

```
tox -e lint
```

Run tests

```
tox -e test
```

Run code coverage

```
tox -e coverage
```

check dependencies

```
tox -e dependencies
```

check circular dependencies

```
tox -e circular
```

check release   

```
tox -e release-check
```

run all together

```
tox
```

### Documentation of changes

we use towncrier

add a news snippet like `xx.bugfix` in `news/`

the content of the file should be a short description of your work

```
describe your work shortly @username 

```

### Make a release

On an up-to-date `main`:

```
make release
```

This runs prerelease, release (with the upload to PyPI) and postrelease of zest.releaser, with towncrier for `CHANGES.md`, and then pushes `main` and the tag at once. The last commit on `main` has `[skip ci]`, so CI runs once, for the tag. Add `RELEASE_ARGS=--no-input` to take the default answers.

## Authors

This add-on is heavily inspired by and built upon collective.googleauthenticator (major credit goes to its contributors).

Initial plugin development by:

Mauro Amico (https://github.com/mamico)


## Contributors

Put your name here, you deserve it!

- Jon Pentland (https://github.com/instification)
- 1letter


## Contribute

- Issue Tracker: https://github.com/collective/pas.plugins.tfa/issues
- Source Code: https://github.com/collective/pas.plugins.tfa


## Support

If you are having issues, please create an issue at https://github.com/collective/pas.plugins.tfa/issues


## License

The project is licensed under the GPLv2.