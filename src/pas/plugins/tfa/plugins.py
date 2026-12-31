"""
The idea of this PAS plugin is quite simple. It should check the user profile
for the user being logged in and if user has enabled two-step verification for
his account (``two_factor_authentication_enabled`` is set to True), then
redirect him further to a another page, where he would enter his 2FA token,
after successful validation of which the user would be
definitely logged in.

If user has not enabled the two-step verification for his account
(``two_factor_authentication_enabled`` is set to False), then do nothing so
that Plone continues logging in the user normal way.
"""

from . import _
from .helpers import get_domain_name
from .helpers import is_tfa_required
from .helpers import otpauth_uri
from .helpers import sign_user_data
from .interfaces import LOCKED_KEY
from .interfaces import OTP_CHALLENGE_KEY
from .interfaces import RECOVERY_CODES_KEY
from .login import begin_second_factor
from .login import complete_second_factor
from .login import LOCKED
from .login import SETUP
from .password import authenticate
from .remember import is_remember_enabled
from .remember import is_remembered_device
from .storage import create_trees
from AccessControl.class_init import InitializeClass
from AccessControl.SecurityInfo import ClassSecurityInfo
from plone import api
from plone.restapi.deserializer import json_body
from plone.restapi.exceptions import DeserializationError
from Products.PageTemplates.PageTemplateFile import PageTemplateFile
from Products.PluggableAuthService.interfaces.plugins import IAuthenticationPlugin
from Products.PluggableAuthService.interfaces.plugins import IExtractionPlugin
from Products.PluggableAuthService.plugins.BasePlugin import BasePlugin
from Products.PluggableAuthService.utils import classImplements
from urllib.parse import parse_qsl
from urllib.parse import quote
from zope.annotation.interfaces import IAnnotations

manage_addTwoFactorAutenticationPluginForm = PageTemplateFile(
    "www/add_tfa_form", globals(), __name__="manage_addTwoFactorAutenticationPluginForm"
)


def addTwoFactorAutenticationAuthenticatorPlugin(self, id, title="", REQUEST=None):
    """
    Add a Two Factor Authentication PAS Plugin to Plone PAS
    """
    o = TFAPlugin(id, title)
    self._setObject(o.getId(), o)

    if REQUEST is not None:
        msg = "Two+Factor+Authentication+PAS+Plugin+added."
        REQUEST["RESPONSE"].redirect(
            f"{self.absolute_url()}/manage_main?manage_tabs_message={msg}"
        )


def challenge_reply(user, challenge, request):
    """The reply of ``@login`` after the password step: send ``signature``
    back with the code; ``qr_code`` is only there for a setup."""
    return {
        "type": "totp",
        "action": "add" if challenge.kind == SETUP else "challenge",
        "login": user.getId(),
        "qr_code": (
            otpauth_uri(user.getId(), get_domain_name(request), challenge.secret)
            if challenge.kind == SETUP
            else None
        ),
        "signature": sign_user_data(request=request, user=user, url=""),
        # Whether to offer "Remember this device".
        "remember_device": is_remember_enabled(),
    }


class TFAPlugin(BasePlugin):
    """
    TFA PAS Plugin
    """

    meta_type = "Collective Two Factor Authentication PAS"
    security = ClassSecurityInfo()

    def __init__(self, id, title=None):
        self._setId(id)
        self.title = title
        create_trees(self)

    # def is_whitelisted_client(self):
    #     # TODO: spostare nei registry o nelle properties del plugin
    #     settings = {
    #         "whitelist": ["10.0.", "10.1."],
    #     }
    #     ip = extract_ip_address_from_request(self.REQUEST)
    #     logger.debug("ip detected %s", ip)
    #     for prefix in settings["whitelist"]:
    #         if ip.startswith(prefix):
    #             return True
    #     return False

    def extractCredentials(self, request):
        try:
            creds = json_body(request)
        except DeserializationError:
            return {}
        if creds:
            if "otp" in creds and "login" in creds and "signature" in creds:
                return creds
        return {}

    def authenticateCredentials(self, credentials):
        """
        Without 2FA for the user, do nothing: the other plugins log in with
        the password. With 2FA, a correct password starts the code step
        instead (``_challenge``), and the code step logs in (``_complete``).

        :return: (user id, login) after a valid code step, else None.
        """
        login = credentials.get("login")
        if not login:
            return None
        user = api.user.get(username=login)
        if not user:
            return None
        # With 2FA required in the control panel, a user without 2FA goes
        # through the same steps as a user who enabled 2FA but has no secret
        # yet: password, then the QR code and a valid code.
        if not (
            user.getProperty("two_factor_authentication_enabled", False)
            or is_tfa_required()
        ):
            return None

        if credentials.get("extractor") == self.getId():
            # The code step. Whatever fails here, also with an error
            # (which PAS swallows), the credentials are cleared: a password
            # sent along must not log the user in through the next
            # authentication plugin.
            valid = False
            try:
                valid = self._complete(user, credentials)
            finally:
                if not valid:
                    credentials.clear()
            return (user.getId(), login) if valid else None

        if not self._password_ok(credentials):
            return None
        request = self.REQUEST
        if credentials.get("extractor") == "jwt" and "token" in credentials:
            # A JWT token, not a password: the JWT plugin logs in.
            return None
        if is_remembered_device(request, user):
            # The code step is skipped on a remembered device: leave the
            # credentials to the other plugins, as without 2FA.
            return None
        # The other plugins must not log the user in before the code step.
        # Plone shows "Login failed" for that; the code page drops it.
        credentials.clear()
        self._challenge(user, request)
        return None

    def _complete(self, user, credentials):
        """The code step of ``@login``: True when it passed."""
        signed = dict(parse_qsl(str(credentials.get("signature", "")).lstrip("?")))
        outcome = complete_second_factor(
            user,
            signed,
            credentials.get("otp"),
            remember=credentials.get("remember"),
            request=self.REQUEST,
        )
        annotations = IAnnotations(self.REQUEST)
        if outcome.error == LOCKED:
            annotations[LOCKED_KEY] = True
        if outcome.recovery_codes:
            # The @login service returns them with the token.
            annotations[RECOVERY_CODES_KEY] = outcome.recovery_codes
        return outcome.ok

    def _password_ok(self, credentials):
        """Whether one of the other authentication plugins accepts the
        credentials (the password)."""
        return authenticate(self._getPAS(), credentials) is not None

    def _challenge(self, user, request):
        """Start the code step, once per request: PAS can authenticate more
        than once in a request, and a setup makes a new secret."""
        annotations = IAnnotations(request)
        if annotations.get(OTP_CHALLENGE_KEY):
            return
        challenge = begin_second_factor(user)
        annotations[OTP_CHALLENGE_KEY] = challenge_reply(user, challenge, request)
        if request.getHeader("Accept") != "application/json":
            self._challenge_classic(user, challenge, request)

    def _challenge_classic(self, user, challenge, request):
        """Classic UI: redirect to the page of the code step."""
        if challenge.kind == SETUP:
            url = sign_user_data(request=request, user=user, url="@@tfa-add")
            message = _("Set up two-factor authentication to log in.")
        else:
            url = sign_user_data(request=request, user=user, url="@@tfa")
            message = _("Enter the code from your authenticator app to log in.")
        came_from = request.get("came_from", "")
        if came_from:
            url = f"{url}&next_url={quote(came_from)}"
        api.portal.show_message(message, request, type="info")
        request["RESPONSE"].redirect(url, lock=1)

    # def create_and_deliver_token(self, user):
    #     """_summary_

    #     Args:
    #         user (_type_): _description_
    #         token (_type_): _description_

    #     Raise:
    #         ....

    #     Returns:
    #         _type_: _description_
    #     """
    #     # TODO: creare e spedire il token via sms all'utente. usando un adapter
    #     # TODO: opzione a: si crea una form intermedia dove l'utente sceglie la modalità di
    #     # token preferita (sms, voicecall, app, ...), se di modalità disponibili ce n'è solo una
    #     # la pagian intermedia viene saltata
    #     # TODO: opzione b: la scelta dell'utente è salvata sul suo profilo
    #     user_secret = get_or_create_secret(user)
    #     logger.debug("User secret: %s", user_secret)
    #     # TODO: per gli SMS mettiamo 10 minuti di validità, si potrebbe eventualmente anche pensare
    #     # di usare HOTP al posto di TOTP
    #     # TODO: riportare in uno statusmessage l'informazione che il token è stato spedito
    #     # al numero di cellulare via sms indicando le ultime cifre del numero
    #     token = pyotp.TOTP(user_secret, interval=10 * 60).now()
    #     logger.debug("Deliver token: %s to user: %s", token, user)
    #     return True


classImplements(TFAPlugin, IAuthenticationPlugin, IExtractionPlugin)
InitializeClass(TFAPlugin)
