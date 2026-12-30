"""Setting up and turning off 2FA for a user; used by the setup page and the
REST API."""

from .helpers import get_or_create_secret
from .helpers import has_tfa
from .helpers import is_tfa_required
from .helpers import validate_token
from .recovery import remove_recovery_codes


def can_turn_off(user):
    return has_tfa(user) and not is_tfa_required()


def start_setup(user):
    """Store a new temporary secret and return it; None when 2FA is on.

    The secret is used to log in only after ``confirm_setup``.
    """
    if has_tfa(user):
        return None
    return get_or_create_secret(user, overwrite=True, prefix="temp-")


def pending_secret(user):
    """The temporary secret of a setup that is not confirmed yet."""
    stored = user.getProperty("two_factor_authentication_secret", "") or ""
    if has_tfa(user) or not stored.startswith("temp-"):
        return None
    return stored.removeprefix("temp-")


def confirm_setup(user, code):
    """Switch 2FA on when the code is valid for the temporary secret."""
    secret = pending_secret(user)
    if not secret or not validate_token(code.strip(), user=user, user_secret=secret):
        return False
    user.setMemberProperties(
        mapping={
            "two_factor_authentication_secret": secret,
            "two_factor_authentication_enabled": True,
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
        }
    )
    remove_recovery_codes(user.getId())
    return True
