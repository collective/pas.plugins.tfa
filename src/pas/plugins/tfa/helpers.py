from . import logger
from .interfaces import ITFASettings
from .interfaces import POLICY_OPTIONAL
from .interfaces import POLICY_REQUIRED
from .throttle import is_locked
from .throttle import record_failure
from .throttle import reset_failures
from BTrees.OOBTree import OOBTree
from datetime import datetime
from io import BytesIO
from plone import api
from plone.keyring.interfaces import IKeyManager
from Products.statusmessages.interfaces import IStatusMessage
from urllib.parse import urlparse
from zope.component import getUtility
from zope.globalrequest import getRequest
from zope.i18n import translate

import base64
import hashlib
import hmac
import pyotp
import qrcode
import time

SIGNATURE_LIFETIME = 600


def sign_data(secret_key="", **kwargs):
    """HMAC-SHA256 of the sorted keyword arguments, keyed with secret_key."""
    secret_key = secret_key.replace("temp-", "")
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


def get_or_create_secret(user=None, overwrite=False, prefix=""):
    """
    Gets or creates token secret for the user given. Checks first if user
    given has a ``secret`` generated.
    If not, generate it for him and save it in his profile
    (``two_factor_authentication_secret``).

    :param Products.PlonePAS.tools.memberdata user: If provided, used.
        Otherwise ``plone.api.user.get_current`` is used to obtain the user.
    :return string:
    """
    if user is None:
        user = api.user.get_current()
    if not overwrite:
        secret = user.getProperty("two_factor_authentication_secret", None)
        if isinstance(secret, str) and secret:
            secret = secret.removeprefix(prefix)
            return secret
    secret = pyotp.random_base32()
    user.setMemberProperties(
        mapping={"two_factor_authentication_secret": f"{prefix}{secret}"}
    )
    return secret


def is_tfa_required():
    """Whether the control panel makes 2FA required for all users."""
    policy = api.portal.get_registry_record(
        "policy", interface=ITFASettings, default=POLICY_OPTIONAL
    )
    return policy == POLICY_REQUIRED


def has_tfa(user):
    """Whether the user has set up 2FA: enabled, with a confirmed secret."""
    if not user.getProperty("two_factor_authentication_enabled", False):
        return False
    secret = user.getProperty("two_factor_authentication_secret", None)
    return bool(secret) and not secret.startswith("temp-")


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

    # Make sure the secret key always exists
    user_secret = get_or_create_secret(user)
    secret_key = get_secret_key(request=request, user_secret=user_secret)
    signed_url = sign_url(login=user.getUserId(), secret_key=secret_key, url=url)
    return signed_url


def get_secret_key(request=None, user_secret=None, user=None):
    """
    Gets the `secret_key` to be used in `ska` package.

    - Value of the ``two_factor_authentication_secret`` (from users' profile).
    - Browser info (hash of)
    - The SECRET set for the `ska` (use `plone.app.registry`).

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
        user_secret = user.getProperty("two_factor_authentication_secret")
        if user_secret and user_secret.startswith("temp-"):
            user_secret = user_secret[5:]
    manager = getUtility(IKeyManager)
    system_secret_key = manager.secret()
    return f"{user_secret}{system_secret_key}"


def drop_login_failed_msg(request):
    """
    Drop an eventual "Login failed..." status message from the request,
    but keep all other messages by re-adding them.

    Because what ends up in the request is the message translated in the
    user's language, we have to first translate the "Login failed" message
    using the same request(i.e. language), and then filter out the status
    message based on that.

    :param ZPublisher.HTTPRequest request:
    """
    login_failed = (
        "Login failed. Both login name and password are case "
        "sensitive, check that caps lock is not enabled."
    )
    login_failed_translated = translate(login_failed, domain="plone", context=request)
    status_messages = IStatusMessage(request)
    msgs = status_messages.show()
    for msg in msgs:
        if msg.message == login_failed_translated:
            # Drop the "Login failed" message
            continue
        status_messages.add(msg.message, msg.type)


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
    if user_secret and user_secret.startswith("temp-"):
        user_secret = user_secret[5:]
        user_secret_temp = True
    else:
        user_secret_temp = False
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
            if user_secret_temp:
                user.setMemberProperties(
                    {"two_factor_authentication_secret": user_secret}
                )
            result = True
        else:
            reason.append("invalid signature")
            result = False
    return SignatureValidationResult(result=result, reason=reason)


# def extract_request_data_from_query_string(request_qs):
#     """
#     Plone seems to strip/escape some special chars (such as '+') from values
#     and those chars are quite important for us. This method extracts the vars
#     from request QUERY_STRING given and returns them unescaped.
#
#     :FIXME: As stated above, for some reason Plone escapes from special chars
#     from the values. If you know what the reason is and if it has some effects
#     on security, please make the changes necessary.
#
#     :param string request_qs:
#     :return dict:
#     """
#     request_data = {}
#     if not request_qs:
#         return request_data
#     for part in request_qs.split("&"):
#         try:
#             key, value = part.split("=", 1)
#             request_data.update({key: urlparse.unquote(value)})
#         except ValueError:
#             pass
#     return request_data


# def extract_request_data(request):
#     """
#     Plone seems to strip/escape some special chars (such as '+') from values
#     and those chars are quite important for us. This method extracts the vars
#     from request QUERY_STRING given and returns them unescaped.
#
#     :FIXME: As stated above, for some reason Plone escapes from special chars
#     from the values. If you know what the reason is and if it has some effects
#     on security, please make the changes necessary.
#
#     :param request ZPublisher.HTTPRequest:
#     :return dict:
#     """
#     request_qs = request.get("QUERY_STRING")
#     return extract_request_data_from_query_string(request_qs)


def validate_token(token, user=None, user_secret=None, interval=30):
    """
    Validates the given token.

    :param string token:
    :return bool:
    """
    user_secret_temp = False
    if user_secret is None:
        if user is None:
            user = api.user.get_current()
        user_secret = user.getProperty("two_factor_authentication_secret")
        if user_secret and user_secret.startswith("temp-"):
            user_secret = user_secret[5:]
            user_secret_temp = True
        else:
            user_secret_temp = False

    if not user_secret or not isinstance(user_secret, str):
        # No secret set up yet: no token can be valid.
        return False

    user_id = user.getId() if user is not None else None
    if user_id and is_locked(user_id):
        # Too many wrong codes: refuse all codes for a while.
        return False

    try:
        totp = pyotp.TOTP(user_secret, interval=interval)
        validation_result = isinstance(token, (str, int)) and totp.verify(token)
    except (TypeError, ValueError):
        # Not a valid base32 secret (binascii.Error is a ValueError).
        validation_result = False
    logger.debug("validate_token: %s", validation_result)
    if validation_result and user_id:
        validation_result = accept_timecode(
            user_id, totp.timecode(datetime.now()), user_secret
        )
    if user_id:
        if validation_result:
            reset_failures(user_id)
        else:
            record_failure(user_id)
    if user_secret_temp and validation_result:
        user.setMemberProperties({"two_factor_authentication_secret": user_secret})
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
    from .setuphandlers import PLUGIN_ID

    plugin = api.portal.get_tool("acl_users")._getOb(PLUGIN_ID, None)
    if plugin is None:
        return True
    used = getattr(plugin, "_used_timecodes", None)
    if used is None:
        used = plugin._used_timecodes = OOBTree()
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
    from .setuphandlers import PLUGIN_ID

    plugin = api.portal.get_tool("acl_users")._getOb(PLUGIN_ID, None)
    used = getattr(plugin, "_used_timecodes", None)
    if used is not None and user_id in used:
        del used[user_id]


def extract_ip_address_from_request(request=None):
    """
    Extracts client's IP address from request. This is not the safest solution,
    since client may change headers. The first endpoint must remove a possibly forged
    X-Forwarded-For header

    :param ZPublisher.HTTPRequest request:
    :return string:
    """
    if not request:
        request = getRequest()
    ip = request.get("REMOTE_ADDR")
    x_forwarded_for = request.get("HTTP_X_FORWARDED_FOR")

    if x_forwarded_for:
        proxies = [proxy.strip() for proxy in x_forwarded_for.split(",")]
        ip = proxies[0]
    return ip
    # return ipaddress.ip_address(ip)


def get_domain_name(request):
    """
    Gets domain name.
    """
    parsed_uri = urlparse(api.portal.get().absolute_url())
    return parsed_uri.netloc.split(":")[0]


def otpauth_uri(user_id, domain, secret):
    """The ``otpauth://`` URI in the QR code, URL-encoded, with the domain
    as issuer: the app shows "domain (user id)".

    :param string user_id:
    :param string domain:
    :param string secret:
    :return string:
    """
    return pyotp.TOTP(secret).provisioning_uri(name=user_id, issuer_name=domain)


def get_barcode_image(username, domain, secret):
    """
    Get barcode image URL.

    :param string username:
    :param string domain:
    :param string secret:
    :return string:
    """

    image = qrcode.make(otpauth_uri(username, domain, secret))
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    img_str = base64.b64encode(buffer.getvalue())
    return img_str.decode("utf-8")
