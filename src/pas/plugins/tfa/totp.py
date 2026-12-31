"""The codes of the authenticator app (TOTP): new keys, checking codes,
and the QR code that adds a key to the app."""

from . import logger
from .properties import secret as confirmed_secret
from .storage import get_tree
from .storage import USED_TIMECODES
from .throttle import is_locked
from .throttle import record_failure
from .throttle import reset_failures
from datetime import datetime
from io import BytesIO
from plone import api
from urllib.parse import urlparse

import base64
import hashlib
import pyotp
import qrcode


def random_secret():
    """A new key, in base32."""
    return pyotp.random_base32()


def verify(secret, code, now=None):
    """The time step of the code when it is valid for the secret at ``now``
    (a datetime, by default the current time), else None."""
    if not isinstance(code, (str, int)):
        return None
    if now is None:
        now = datetime.now()
    try:
        totp = pyotp.TOTP(secret)
        if totp.verify(code, for_time=now):
            return totp.timecode(now)
    except (TypeError, ValueError):
        # Not a valid base32 secret (binascii.Error is a ValueError).
        pass
    return None


def validate_token(token, user=None, user_secret=None):
    """
    Validates the given token against user_secret, or the user's confirmed
    secret. With a user, a code is accepted only once and wrong codes are
    counted.

    :param string token:
    :return bool:
    """
    if user_secret is None:
        if user is None:
            user = api.user.get_current()
        user_secret = confirmed_secret(user)

    if not user_secret or not isinstance(user_secret, str):
        # No secret set up yet: no token can be valid.
        return False

    user_id = user.getId() if user is not None else None
    if user_id and is_locked(user_id):
        # Too many wrong codes: refuse all codes for a while.
        return False

    timecode = verify(user_secret, token)
    validation_result = timecode is not None
    logger.debug("validate_token: %s", validation_result)
    if validation_result and user_id:
        validation_result = accept_timecode(user_id, timecode, user_secret)
    if user_id:
        if validation_result:
            reset_failures(user_id)
        else:
            record_failure(user_id)
    return validation_result


def accept_timecode(user_id, timecode, secret=""):
    """
    Accept each code only once: refuse a time step at or before the last
    one used by this user with this secret. The last used time step is kept
    on the plugin, with a hash of the secret: a code from a new secret (a
    reset of 2FA) is accepted in the same time step as the last code of the
    old one.

    :param string user_id:
    :param int timecode:
    :param string secret:
    :return bool:
    """
    used = get_tree(USED_TIMECODES, create=True)
    if used is None:
        return True
    fingerprint = hashlib.sha256(secret.encode()).hexdigest()[:16]
    last = used.get(user_id)
    if isinstance(last, int):
        # Stored before the hash of the secret was kept.
        last = (fingerprint, last)
    if last is not None and last[0] == fingerprint and last[1] >= timecode:
        return False
    used[user_id] = (fingerprint, timecode)
    return True


def forget_used_code(user_id):
    """Forget the last used time step of the user (see ``accept_timecode``)."""
    used = get_tree(USED_TIMECODES)
    if used is not None and user_id in used:
        del used[user_id]


def get_domain_name():
    """The host name of the site: the issuer in the app."""
    parsed_uri = urlparse(api.portal.get().absolute_url())
    return parsed_uri.netloc.split(":")[0]


def provisioning_uri(user_id, domain, secret):
    """The ``otpauth://`` URI in the QR code, URL-encoded, with the domain
    as issuer: the app shows "domain (user id)".

    :param string user_id:
    :param string domain:
    :param string secret:
    :return string:
    """
    return pyotp.TOTP(secret).provisioning_uri(name=user_id, issuer_name=domain)


def get_barcode_image(username, domain, secret):
    """The QR code of ``provisioning_uri`` as a base64 encoded PNG image.

    :param string username:
    :param string domain:
    :param string secret:
    :return string:
    """
    image = qrcode.make(provisioning_uri(username, domain, secret))
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    img_str = base64.b64encode(buffer.getvalue())
    return img_str.decode("utf-8")
