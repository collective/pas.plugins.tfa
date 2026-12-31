"""The second factor of a login, for each transport: the PAS plugin (with
``@login`` for REST) and the code pages of Classic UI.

``begin_second_factor`` runs after the password step and says what comes
next; ``complete_second_factor`` checks the code step. The transports only
turn the ``Challenge`` and ``Outcome`` into a response.
"""

from .account import confirm_setup
from .account import start_setup
from .helpers import has_tfa
from .helpers import validate_token
from .helpers import validate_user_data
from .recovery import generate_recovery_codes
from .recovery import use_recovery_code
from .remember import is_remember_enabled
from .remember import remember_device
from .throttle import is_locked
from dataclasses import dataclass

CODE = "code"
SETUP = "setup"

# Why the code step failed.
INVALID_LINK = "link"
LOCKED = "locked"
INVALID_CODE = "code"


@dataclass(frozen=True)
class Challenge:
    """What the user does after the password: enter a code (``CODE``), or
    set up 2FA with the new ``secret`` first (``SETUP``)."""

    kind: str
    secret: str | None = None


@dataclass(frozen=True)
class Outcome:
    """The result of the code step. ``error`` is one of ``INVALID_LINK``,
    ``LOCKED`` and ``INVALID_CODE`` when ``ok`` is false."""

    ok: bool
    error: str | None = None
    setup_completed: bool = False
    used_recovery: bool = False
    recovery_codes: list | None = None


def begin_second_factor(user):
    """After the password step: a challenge for a code, or for a setup with
    a new secret. A secret shown at an earlier password step is not trusted,
    so a setup always gets a new one."""
    if has_tfa(user):
        return Challenge(CODE)
    return Challenge(SETUP, start_setup(user))


def complete_second_factor(user, signed, code, remember=False, request=None):
    """Check the code step and finish a setup.

    :param signed: a mapping with ``login``, ``valid_until`` and
        ``signature`` from the password step. It proves that the password
        was entered shortly before: a code alone is not enough.
    :param code: a code from the authenticator app, or a recovery code when
        2FA is set up. During a setup, a code from the new secret.
    :param remember: True to remember this device, when the site allows it.
    """
    user_id = user.getId()
    if signed.get("login") != user_id or not validate_user_data(signed, user).result:
        return Outcome(False, INVALID_LINK)
    if is_locked(user_id):
        return Outcome(False, LOCKED)
    setup = not has_tfa(user)
    used_recovery = False
    if setup:
        # The first valid code from the new secret completes the setup.
        valid = confirm_setup(user, code)
    else:
        valid = validate_token(code, user=user)
        if not valid:
            valid = used_recovery = use_recovery_code(user_id, code)
    if not valid:
        return Outcome(False, LOCKED if is_locked(user_id) else INVALID_CODE)
    if remember is True and is_remember_enabled():
        remember_device(request, user)
    return Outcome(
        True,
        setup_completed=setup,
        used_recovery=used_recovery,
        recovery_codes=generate_recovery_codes(user_id) if setup else None,
    )
