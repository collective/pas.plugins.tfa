"""The signature of the password step: the Classic UI code pages and
``@login`` check that the code step follows a valid password step of the
same user, and is not too late."""

from . import logger
from .properties import has_tfa
from .properties import new_secret
from .properties import secret
from plone import api
from plone.keyring.interfaces import IKeyManager
from zope.component import getUtility
from zope.globalrequest import getRequest

import hashlib
import hmac
import time

SIGNATURE_LIFETIME = 600


def sign_data(secret_key="", **kwargs):
    """HMAC-SHA256 of the sorted keyword arguments, keyed with secret_key."""
    message = "&".join(f"{k}={v}" for k, v in sorted(kwargs.items()))
    return hmac.new(secret_key.encode(), message.encode(), hashlib.sha256).hexdigest()


def sign_url(login, secret_key, lifetime=SIGNATURE_LIFETIME, url=""):
    """Sign the URL.
    :param login: Username of the user making the request.
    :param secret_key: The shared secret key.
    :param lifetime: Signature lifetime in seconds.
    :param url: URL to be signed.
    """
    if lifetime is None:
        lifetime = SIGNATURE_LIFETIME

    assert isinstance(lifetime, int)

    valid_until = int(time.time()) + lifetime
    signature = sign_data(secret_key=secret_key, login=login, valid_until=valid_until)
    logger.debug(
        "S Signature: %s %s => %s",
        login,
        valid_until,
        signature,
    )
    sep = "?" if "?" not in url else "&"
    signed_url = (
        f"{url}{sep}login={login}&valid_until={valid_until}&signature={signature}"
    )
    logger.debug(
        "Signed URL: %s %s %s => %s",
        login,
        lifetime,
        url,
        signed_url,
    )
    return signed_url


def signing_secret(user):
    """The user's key in the signature of the password step: the confirmed
    key, or during a setup at login the new one. A new password step makes
    a new key for a setup, so it also makes older signatures invalid."""
    if has_tfa(user):
        return secret(user)
    return new_secret(user)


def sign_user_data(request=None, user=None, url="@@tfa"):
    """
    Signs the user data.

    :param ZPublisher.HTTPRequest request:
    :param Products.PlonePAS.tools.memberdata user:
    :param string url:
    :return string:
    """
    if request is None:
        request = getRequest()

    if user is None:
        user = api.user.get_current()

    secret_key = get_secret_key(request=request, user=user)
    signed_url = sign_url(login=user.getUserId(), secret_key=secret_key, url=url)
    return signed_url


def get_secret_key(request=None, user_secret=None, user=None):
    """
    The key of the signature: the user's key (see ``signing_secret``) and
    the site's keyring secret.

    :param ZPublisher.HTTPRequest request:
    :param string user_secret:
    :param Products.PlonePAS.tools.memberdata user:
    :return string:
    """
    if request is None:
        request = getRequest()

    if user_secret is None:
        if user is None:
            user = api.user.get_current()
        user_secret = signing_secret(user)
    manager = getUtility(IKeyManager)
    system_secret_key = manager.secret()
    return f"{user_secret}{system_secret_key}"


class SignatureValidationResult:
    def __init__(self, result, reason=""):
        self.result = result
        self.reason = reason


def validate_user_data(request, user):
    """
    Validates the user data.

    :param ZPublisher.HTTPRequest request:
    :param Products.PlonePAS.tools.memberdata user:
    :return SignatureValidationResult:
    """
    user_secret = get_secret_key(request=request, user=user)
    login = request.get("login")
    reason = []
    try:
        valid_until = int(request.get("valid_until"))
    except (TypeError, ValueError):
        return SignatureValidationResult(result=False, reason=["missing data"])
    if valid_until < int(time.time()):
        reason.append("token expired")
        result = False
    else:
        signature = sign_data(
            secret_key=user_secret, login=login, valid_until=valid_until
        )
        logger.debug(
            "V Signature: %s %s => %s",
            login,
            valid_until,
            signature,
        )
        if hmac.compare_digest(
            signature.encode(), str(request.get("signature", "")).encode()
        ):
            result = True
        else:
            reason.append("invalid signature")
            result = False
    return SignatureValidationResult(result=result, reason=reason)
