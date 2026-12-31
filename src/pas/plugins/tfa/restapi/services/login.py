from pas.plugins.tfa.interfaces import LOCKED_KEY
from pas.plugins.tfa.interfaces import OTP_CHALLENGE_KEY
from pas.plugins.tfa.interfaces import RECOVERY_CODES_KEY
from pas.plugins.tfa.restapi.services import json_object
from pas.plugins.tfa.restapi.services import log_in
from pas.plugins.tfa.throttle import LOCK_TIME
from plone import api
from plone.protect.interfaces import IDisableCSRFProtection
from plone.restapi.services.auth.login import Login as BaseLogin
from zope.annotation.interfaces import IAnnotations
from zope.interface import alsoProvides


class Login(BaseLogin):
    def reply(self):
        data = json_object(self.request)
        annotations = IAnnotations(self.request)
        challenge = annotations.get(OTP_CHALLENGE_KEY)
        if challenge:
            # The password step passed: the code step comes next (see
            # ``plugins.challenge_reply``).
            return challenge
        if "otp" not in data:
            return super().reply()
        if not api.user.is_anonymous():
            # The plugin accepted the code: log in as after a password.
            alsoProvides(self.request, IDisableCSRFProtection)
            token = log_in(self.context, self.request, api.user.get_current().getId())
            if token is None:
                return self.error(
                    501, "Login failed", "JWT authentication plugin not installed."
                )
            result = {"token": token}
            recovery_codes = annotations.get(RECOVERY_CODES_KEY)
            if recovery_codes:
                # 2FA was just set up: the codes are shown once.
                result["recovery_codes"] = recovery_codes
            return result
        if annotations.get(LOCKED_KEY):
            return self.error(
                429,
                "Too many wrong codes",
                f"Too many wrong codes. Try again in {LOCK_TIME // 60} minutes.",
            )
        return self.error(401, "Invalid code", "The code is not valid.")

    def error(self, status, type, message):
        self.request.response.setStatus(status)
        return {"error": {"type": type, "message": message}}
