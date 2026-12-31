"""Setting up, resetting and turning off 2FA for a user; used by the setup
page and the REST API."""

from .helpers import forget_used_code
from .helpers import get_or_create_secret
from .helpers import has_tfa
from .helpers import is_tfa_required
from .helpers import validate_token
from .passkeys import remove_passkeys
from .recovery import generate_recovery_codes
from .recovery import remove_recovery_codes
from .recovery import use_recovery_code
from .throttle import reset_failures

import pyotp

# During a reset, the new secret waits here; the current one keeps working.
NEW_SECRET = "two_factor_authentication_new_secret"


def can_turn_off(user):
    return has_tfa(user) and not is_tfa_required()


def can_reset(user):
    """With 2FA required, users can't turn it off, but can set it up again
    with a new key."""
    return has_tfa(user) and is_tfa_required()


def clean_code(code):
    """The code as text without spaces around it; "" for anything that is
    not text, such as a number or a list from a form or JSON."""
    return code.strip() if isinstance(code, str) else ""


def valid_current_code(user, code):
    """A code from the current authenticator app, or a recovery code (used up)."""
    code = clean_code(code)
    if not code:
        return False
    stored = user.getProperty("two_factor_authentication_secret")
    return validate_token(code, user=user, user_secret=stored) or use_recovery_code(
        user.getId(), code
    )


def start_setup(user, code=""):
    """Store a new secret and return it; None when 2FA is on and can't be reset,
    or the code for a reset is not valid.

    The secret is used to log in only after ``confirm_setup``. Until then,
    a user without 2FA has a temporary secret, and a user who resets 2FA
    keeps logging in with the current one. A reset needs a valid code from
    the current app, or a recovery code for a lost phone.
    """
    if can_reset(user):
        if not valid_current_code(user, code):
            return None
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
    if not secret or not validate_token(
        clean_code(code), user=user, user_secret=secret
    ):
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
    if not validate_token(clean_code(code), user=user, user_secret=stored):
        return False
    # The user's passkeys stay: they are managed on their own.
    remove_tfa(user, passkeys=False)
    return True


def remove_tfa(user, passkeys=True):
    """Turn 2FA off for the user, and remove the secrets and everything
    else kept for it (see ``forget_user``). Without ``passkeys``, the
    passkeys stay.

    An administrator who turns 2FA off for a user removes the passkeys too,
    so they don't work when 2FA is turned on again (a lost or stolen phone).
    """
    user.setMemberProperties(
        mapping={
            "two_factor_authentication_secret": "",
            "two_factor_authentication_enabled": False,
            NEW_SECRET: "",
        }
    )
    forget_user(user.getId(), passkeys=passkeys)


def new_recovery_codes(user, code):
    """A new set of recovery codes, after a code from the current app or a
    recovery code: a session alone is not enough to make codes that log in.

    :return list: the codes, or None.
    """
    if not has_tfa(user) or not valid_current_code(user, code):
        return None
    return generate_recovery_codes(user.getId())


def forget_user(user_id, passkeys=True):
    """Remove everything kept for the user outside the member properties:
    recovery codes, passkeys (unless ``passkeys`` is false), the last used
    code and the wrong-code count. For a deleted user, a new user with the
    same id must not get them."""
    remove_recovery_codes(user_id)
    if passkeys:
        remove_passkeys(user_id)
    forget_used_code(user_id)
    reset_failures(user_id)


def principal_deleted(event):
    """Subscriber for IPrincipalDeletedEvent: forget the deleted user."""
    from plone.api.exc import CannotGetPortalError

    principal = event.principal
    user_id = principal if isinstance(principal, str) else principal.getId()
    try:
        forget_user(user_id)
    except CannotGetPortalError:
        # A user deleted outside a Plone site, such as in the Zope root.
        pass
