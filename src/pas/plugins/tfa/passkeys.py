"""Passkeys: log in with Touch ID, Windows Hello or a security key, without
password and code.

A passkey checks the user on the device (fingerprint, face or PIN) and is
bound to this site's domain, so it counts as both factors: logging in with a
passkey also passes 2FA.

Only the public keys are stored, on the PAS plugin like the recovery codes.
Challenges are not stored until they are used: the browser gets the challenge
with an expiry time, signed with the keyring secret, and sends it back.
"""

from BTrees.OOBTree import OOBTree
from plone import api
from plone.keyring.interfaces import IKeyManager
from plone.restapi.pas.plugin import JWTAuthenticationPlugin
from Products.PluggableAuthService.interfaces.plugins import IAuthenticationPlugin
from urllib.parse import urlparse
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers import parse_authentication_credential_json
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import AuthenticatorSelectionCriteria
from webauthn.helpers.structs import AuthenticatorTransport
from webauthn.helpers.structs import PublicKeyCredentialDescriptor
from webauthn.helpers.structs import PublicKeyCredentialHint
from webauthn.helpers.structs import ResidentKeyRequirement
from webauthn.helpers.structs import UserVerificationRequirement
from zope.component import getUtility

import hashlib
import hmac
import json
import secrets
import time
import webauthn

CHALLENGE_LIFETIME = 300
REGISTER = "register"
LOGIN = "login"


def _plugin():
    from .setuphandlers import PLUGIN_ID

    return api.portal.get_tool("acl_users")._getOb(PLUGIN_ID, None)


def _tree(name, create=False):
    plugin = _plugin()
    if plugin is None:
        return None
    tree = getattr(plugin, name, None)
    if tree is None and create:
        tree = OOBTree()
        setattr(plugin, name, tree)
    return tree


def _credentials(create=False):
    """credential id (base64url) -> dict with the user id and public key."""
    return _tree("_passkeys", create)


def _user_index(create=False):
    """user id -> tuple of credential ids."""
    return _tree("_passkey_users", create)


def relying_party():
    """The domain the passkeys are bound to, and the origin the browser must
    show. Both come from the site URL; in Volto that is the frontend URL when
    the API is reached through ``++api++``."""
    parsed = urlparse(api.portal.get().absolute_url())
    return parsed.hostname, f"{parsed.scheme}://{parsed.netloc}"


def _user_handle(user_id):
    """The WebAuthn user id: opaque, so no login name or email is stored on
    the device."""
    return hashlib.sha256(user_id.encode()).digest()


def list_passkeys(user_id):
    credentials = _credentials()
    index = _user_index()
    if not credentials or not index:
        return []
    return [
        {
            "id": credential_id,
            "name": credentials[credential_id]["name"],
            "created": credentials[credential_id]["created"],
            "last_used": credentials[credential_id]["last_used"],
        }
        for credential_id in index.get(user_id, ())
        if credential_id in credentials
    ]


def remove_passkey(user_id, credential_id):
    credentials = _credentials()
    index = _user_index()
    if not credentials or not index or credential_id not in index.get(user_id, ()):
        return False
    del credentials[credential_id]
    index[user_id] = tuple(c for c in index[user_id] if c != credential_id)
    return True


def remove_passkeys(user_id):
    """Remove all passkeys of the user."""
    credentials = _credentials()
    index = _user_index()
    if not index or user_id not in index:
        return
    for credential_id in index[user_id]:
        if credentials is not None and credential_id in credentials:
            del credentials[credential_id]
    del index[user_id]


def _descriptors(user_id):
    credentials = _credentials() or {}
    descriptors = []
    for credential_id in (_user_index() or {}).get(user_id, ()):
        stored = credentials.get(credential_id)
        if stored is None:
            continue
        transports = []
        for transport in stored["transports"]:
            try:
                transports.append(AuthenticatorTransport(transport))
            except ValueError:
                continue
        descriptors.append(
            PublicKeyCredentialDescriptor(
                id=stored["raw_id"], transports=transports or None
            )
        )
    return descriptors


# Challenges


def _sign(*parts):
    key = getUtility(IKeyManager).secret().encode()
    return hmac.new(key, ".".join(parts).encode(), hashlib.sha256).hexdigest()


def _make_challenge(purpose, user_id=""):
    """A new challenge, and the signed token the browser sends back with the
    response."""
    challenge = secrets.token_bytes(32)
    encoded = bytes_to_base64url(challenge)
    expires = str(int(time.time()) + CHALLENGE_LIFETIME)
    user = bytes_to_base64url(user_id.encode())
    signature = _sign(purpose, user, encoded, expires)
    return challenge, f"{purpose}.{user}.{encoded}.{expires}.{signature}"


def _use_challenge(token, purpose, user_id=""):
    """The challenge in the token, once: None when the token is not valid,
    expired or used before."""
    try:
        token_purpose, user, encoded, expires, signature = str(token).split(".")
        expires_at = int(expires)
    except ValueError:
        return None
    if token_purpose != purpose or user != bytes_to_base64url(user_id.encode()):
        return None
    if expires_at < time.time():
        return None
    if not hmac.compare_digest(signature, _sign(purpose, user, encoded, expires)):
        return None
    used = _tree("_passkey_challenges", create=True)
    now = time.time()
    for old in [key for key, until in used.items() if until < now]:
        del used[old]
    if encoded in used:
        return None
    used[encoded] = expires_at
    return base64url_to_bytes(encoded)


# Adding a passkey


def check_password(user, password):
    """Whether the password is the user's current password.

    Asks the authentication plugins directly instead of ``acl_users``, so the
    2FA plugin doesn't start its code step.
    """
    if not password or not isinstance(password, str):
        return False
    pas = api.portal.get_tool("acl_users")
    plugin = _plugin()
    credentials = {"login": user.getUserName(), "password": password}
    for plugin_id, authenticator in pas.plugins.listPlugins(IAuthenticationPlugin):
        if plugin is not None and plugin_id == plugin.getId():
            continue
        if isinstance(authenticator, JWTAuthenticationPlugin):
            continue
        result = authenticator.authenticateCredentials(dict(credentials))
        if result is not None and result[0] == user.getId():
            return True
    return False


def registration_options(user):
    """Options for ``navigator.credentials.create()``, as JSON, and the
    challenge token."""
    rp_id, _origin = relying_party()
    challenge, token = _make_challenge(REGISTER, user.getId())
    options = webauthn.generate_registration_options(
        rp_id=rp_id,
        rp_name=api.portal.get().Title() or rp_id,
        user_id=_user_handle(user.getId()),
        user_name=user.getUserName(),
        user_display_name=user.getProperty("fullname") or user.getUserName(),
        challenge=challenge,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=_descriptors(user.getId()),
        # Chrome: create it on this device (Touch ID, Windows Hello) instead of
        # asking for a security key or phone first.
        hints=[PublicKeyCredentialHint.CLIENT_DEVICE],
    )
    return json.loads(webauthn.options_to_json(options)), token


def register_passkey(user, credential, token, name=""):
    """Verify the browser's response and store the passkey.

    :return dict: the passkey as in ``list_passkeys``, or None.
    """
    challenge = _use_challenge(token, REGISTER, user.getId())
    if challenge is None:
        return None
    rp_id, origin = relying_party()
    try:
        verified = webauthn.verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verification=True,
        )
    except (WebAuthnException, KeyError, TypeError, ValueError):
        # Not valid, or not even the shape of a response.
        return None
    credential_id = bytes_to_base64url(verified.credential_id)
    credentials = _credentials(create=True)
    if credential_id in credentials:
        return None
    transports = []
    if isinstance(credential, dict):
        response = credential.get("response")
        if isinstance(response, dict) and isinstance(response.get("transports"), list):
            transports = response["transports"]
    now = int(time.time())
    credentials[credential_id] = {
        "user_id": user.getId(),
        "raw_id": verified.credential_id,
        "public_key": verified.credential_public_key,
        "sign_count": verified.sign_count,
        "transports": tuple(str(t) for t in transports if isinstance(t, str))[:10],
        "name": (name.strip()[:100] if isinstance(name, str) else "") or "Passkey",
        "created": now,
        "last_used": None,
    }
    index = _user_index(create=True)
    index[user.getId()] = index.get(user.getId(), ()) + (credential_id,)
    return {
        "id": credential_id,
        "name": credentials[credential_id]["name"],
        "created": now,
        "last_used": None,
    }


# Logging in


def authentication_options():
    """Options for ``navigator.credentials.get()``, as JSON, and the challenge
    token. Without a list of credentials: the browser offers the passkeys it
    has for this site."""
    rp_id, _origin = relying_party()
    challenge, token = _make_challenge(LOGIN)
    options = webauthn.generate_authentication_options(
        rp_id=rp_id,
        challenge=challenge,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    data = json.loads(webauthn.options_to_json(options))
    data["hints"] = [PublicKeyCredentialHint.CLIENT_DEVICE.value]
    return data, token


def authenticate(credential, token):
    """The user id of a valid passkey response, or None."""
    challenge = _use_challenge(token, LOGIN)
    if challenge is None:
        return None
    try:
        parsed = parse_authentication_credential_json(credential)
    except (WebAuthnException, KeyError, TypeError, ValueError):
        return None
    credentials = _credentials()
    credential_id = bytes_to_base64url(parsed.raw_id)
    if not credentials or credential_id not in credentials:
        return None
    stored = credentials[credential_id]
    user_id = stored["user_id"]
    handle = parsed.response.user_handle
    if handle and not hmac.compare_digest(handle, _user_handle(user_id)):
        return None
    rp_id, origin = relying_party()
    try:
        verified = webauthn.verify_authentication_response(
            credential=parsed,
            expected_challenge=challenge,
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=stored["public_key"],
            credential_current_sign_count=stored["sign_count"],
            require_user_verification=True,
        )
    except (WebAuthnException, KeyError, TypeError, ValueError):
        return None
    credentials[credential_id] = dict(
        stored, sign_count=verified.new_sign_count, last_used=int(time.time())
    )
    return user_id
