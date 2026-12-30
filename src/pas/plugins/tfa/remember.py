"""Remember a device for 30 days: on that device the code step is skipped.

The device gets a cookie with the user id and an expiry date, signed with
the site's keyring secret and the user's 2FA secret. The keyring is rotated
weekly; the last 5 keys are accepted. A new or removed secret
(2FA set up again, turned off or reset) makes old cookies invalid.
"""

from .helpers import has_tfa
from .interfaces import ITFASettings
from email.utils import formatdate
from plone import api
from plone.keyring.interfaces import IKeyManager
from zope.component import getUtility

import base64
import hashlib
import hmac
import time

COOKIE_NAME = "__tfa_remember"
LIFETIME = 30 * 24 * 60 * 60


def is_remember_enabled():
    return bool(
        api.portal.get_registry_record(
            "remember_device", interface=ITFASettings, default=False
        )
    )


def _signature(user, user_id_b64, expires, system_secret=None):
    if system_secret is None:
        system_secret = getUtility(IKeyManager).secret()
    key = system_secret + user.getProperty("two_factor_authentication_secret")
    return hmac.new(
        key.encode(), f"{user_id_b64}.{expires}".encode(), hashlib.sha256
    ).hexdigest()


def _valid_signature(user, user_id_b64, expires, signature):
    """Check against all keys of the keyring, not only the current one:
    plone.protect rotates it weekly, at a login, and keeps the last 5 keys,
    so a cookie keeps working for its 30 days."""
    for system_secret in getUtility(IKeyManager)["_system"]:
        if system_secret and hmac.compare_digest(
            signature, _signature(user, user_id_b64, expires, system_secret)
        ):
            return True
    return False


def remember_device(request, user):
    """Set the cookie that remembers this device for the user."""
    expires = int(time.time()) + LIFETIME
    user_id_b64 = base64.urlsafe_b64encode(user.getId().encode()).decode()
    value = f"{user_id_b64}.{expires}.{_signature(user, user_id_b64, expires)}"
    request.response.setCookie(
        COOKIE_NAME,
        value,
        path="/",
        expires=formatdate(expires, usegmt=True),
        http_only=True,
        same_site="Lax",
        secure=request.get("SERVER_URL", "").startswith("https://"),
    )


def is_remembered_device(request, user):
    """Whether this device was remembered for the user, and still may be."""
    value = request.cookies.get(COOKIE_NAME, "")
    if not value or not is_remember_enabled() or not has_tfa(user):
        return False
    try:
        user_id_b64, expires, signature = value.split(".")
        user_id = base64.urlsafe_b64decode(user_id_b64.encode()).decode()
        expires = int(expires)
    except ValueError:
        return False
    if user_id != user.getId() or expires < time.time():
        return False
    return _valid_signature(user, user_id_b64, expires, signature)
