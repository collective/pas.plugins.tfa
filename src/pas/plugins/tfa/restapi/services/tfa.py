"""``@tfa``: the logged-in user's 2FA, for frontends such as Volto."""

from pas.plugins.tfa.account import can_reset
from pas.plugins.tfa.account import can_turn_off
from pas.plugins.tfa.account import confirm_setup
from pas.plugins.tfa.account import new_recovery_codes
from pas.plugins.tfa.account import start_setup
from pas.plugins.tfa.account import turn_off
from pas.plugins.tfa.helpers import get_domain_name
from pas.plugins.tfa.helpers import has_tfa
from pas.plugins.tfa.helpers import is_tfa_required
from pas.plugins.tfa.helpers import otpauth_uri
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.remember import is_remember_enabled
from pas.plugins.tfa.restapi.services import json_object
from pas.plugins.tfa.throttle import is_locked
from pas.plugins.tfa.throttle import LOCK_TIME
from plone import api
from plone.protect.interfaces import IDisableCSRFProtection
from plone.restapi.services import Service
from zope.interface import alsoProvides
from zope.interface import implementer
from zope.publisher.interfaces import IPublishTraverse


class TFAGet(Service):
    def reply(self):
        user = api.user.get_current()
        return {
            "@id": f"{self.context.absolute_url()}/@tfa",
            "enabled": has_tfa(user),
            "required": is_tfa_required(),
            "can_turn_off": can_turn_off(user),
            "recovery_codes_left": count_recovery_codes(user.getId()),
            "remember_device": is_remember_enabled(),
        }


@implementer(IPublishTraverse)
class TFAPost(Service):
    """``POST @tfa/setup``, ``@tfa/verify``, ``@tfa/disable`` and
    ``@tfa/recovery-codes``."""

    def __init__(self, context, request):
        super().__init__(context, request)
        self.params = []

    def publishTraverse(self, request, name):
        self.params.append(name)
        return self

    def reply(self):
        alsoProvides(self.request, IDisableCSRFProtection)
        action = self.params[0] if len(self.params) == 1 else None
        handler = {
            "setup": self.setup,
            "verify": self.verify,
            "disable": self.disable,
            "recovery-codes": self.recovery_codes,
        }.get(action)
        if handler is None:
            return self.error(404, "Not Found", "Unknown action.")
        self.user = api.user.get_current()
        code = json_object(self.request).get("code", "")
        self.code = code if isinstance(code, str) else ""
        if is_locked(self.user.getId()):
            return self.error(
                429,
                "Too many wrong codes",
                f"Too many wrong codes. Try again in {LOCK_TIME // 60} minutes.",
            )
        return handler()

    def error(self, status, type, message):
        self.request.response.setStatus(status)
        return {"error": {"type": type, "message": message}}

    def setup(self):
        reset = can_reset(self.user)
        secret = start_setup(self.user, self.code)
        if secret is None and reset:
            return self.error(400, "Bad Request", "The code is not valid.")
        if secret is None:
            return self.error(
                400,
                "Bad Request",
                "Two-factor authentication is on. Turn it off first.",
            )
        domain = get_domain_name(self.request)
        return {
            "qr_code": otpauth_uri(self.user.getId(), domain, secret),
            "secret": secret,
        }

    def verify(self):
        if not confirm_setup(self.user, self.code):
            return self.error(400, "Bad Request", "The code is not valid.")
        return {"recovery_codes": generate_recovery_codes(self.user.getId())}

    def disable(self):
        if not can_turn_off(self.user):
            return self.error(
                403, "Forbidden", "Two-factor authentication can't be turned off."
            )
        if not turn_off(self.user, self.code):
            return self.error(400, "Bad Request", "The code is not valid.")
        return self.reply_no_content()

    def recovery_codes(self):
        if not has_tfa(self.user):
            return self.error(400, "Bad Request", "Two-factor authentication is off.")
        codes = new_recovery_codes(self.user, self.code)
        if codes is None:
            return self.error(400, "Bad Request", "The code is not valid.")
        return {"recovery_codes": codes}
