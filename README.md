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
  2FA off.

The control panel also has "Allow users to remember a device for 30 days"
(off by default). When it is on, the code step shows a checkbox "Remember this
device for 30 days". On a remembered device, logging in needs only the
password. The device gets a signed cookie (HttpOnly, and Secure when the site
is served over HTTPS); it stops working when 2FA is turned off, reset or set
up again, or when the setting is turned off.

To reset 2FA for a user, go to the Users control panel, select the user and
uncheck 'Two Factor Authentication'. This also removes the user's secret and
recovery codes, so the old authenticator app and codes no longer work. With 2FA *Required*, the user sets
it up again at the next login.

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