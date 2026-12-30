"""Setting up, resetting and turning off 2FA for a user; used by the setup
page and the REST API."""

from .helpers import get_or_create_secret
from .helpers import has_tfa
from .helpers import is_tfa_required
from .helpers import validate_token
from .recovery import remove_recovery_codes

import pyotp

# During a reset, the new secret waits here; the current one keeps working.
NEW_SECRET = "two_factor_authentication_new_secret"


def can_turn_off(user):
    return has_tfa(user) and not is_tfa_required()


def can_reset(user):
    """With 2FA required, users can't turn it off, but can set it up again
    with a new key."""
    return has_tfa(user) and is_tfa_required()


def start_setup(user):
    """Store a new secret and return it; None when 2FA is on and can't be reset.

    The secret is used to log in only after ``confirm_setup``. Until then,
    a user without 2FA has a temporary secret, and a user who resets 2FA
    keeps logging in with the current one.
    """
    if can_reset(user):
        secret = pyotp.random_base32()
        user.setMemberProperties(mapping={NEW_SECRET: secret})
        return secret
    if has_tfa(user):
        return None
    return get_or_create_secret(user, overwrite=True, prefix="temp-")


def pending_secret(user):
    """The new secret of a setup or reset that is not confirmed yet."""
    if has_tfa(user):
        if not can_reset(user):
            return None
        return user.getProperty(NEW_SECRET, "") or None
    stored = user.getProperty("two_factor_authentication_secret", "") or ""
    if not stored.startswith("temp-"):
        return None
    return stored.removeprefix("temp-")


def confirm_setup(user, code):
    """Switch 2FA on, or to the new secret, when the code is valid for it."""
    secret = pending_secret(user)
    if not secret or not validate_token(code.strip(), user=user, user_secret=secret):
        return False
    user.setMemberProperties(
        mapping={
            "two_factor_authentication_secret": secret,
            "two_factor_authentication_enabled": True,
            NEW_SECRET: "",
        }
    )
    return True


def turn_off(user, code):
    """Switch 2FA off when allowed and the code is valid."""
    if not can_turn_off(user):
        return False
    stored = user.getProperty("two_factor_authentication_secret")
    if not validate_token(code.strip(), user=user, user_secret=stored):
        return False
    user.setMemberProperties(
        mapping={
            "two_factor_authentication_secret": "",
            "two_factor_authentication_enabled": False,
            NEW_SECRET: "",
        }
    )
    remove_recovery_codes(user.getId())
    return True
