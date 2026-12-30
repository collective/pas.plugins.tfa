from pas.plugins.tfa.interfaces import LOCKED_KEY
from pas.plugins.tfa.interfaces import OTP_CHALLENGE_KEY
from pas.plugins.tfa.interfaces import RECOVERY_CODES_KEY
from pas.plugins.tfa.remember import is_remember_enabled
from pas.plugins.tfa.restapi.services import json_object
from pas.plugins.tfa.throttle import LOCK_TIME
from plone import api
from plone.restapi.services.auth.login import Login as BaseLogin
from plone.restapi.services.auth.renew import Renew
from zope.annotation.interfaces import IAnnotations


class Login(BaseLogin):
    def reply(self):
        data = json_object(self.request)
        annotations = IAnnotations(self.request)
        otp_challenge = annotations.get(OTP_CHALLENGE_KEY)
        if otp_challenge:
            return {
                "action": otp_challenge.get("action", "challenge"),
                "type": otp_challenge.get("type"),
                "login": otp_challenge.get("login"),
                "qr_code": otp_challenge.get("qr_code"),
                # Send this back with the code, to prove the password step.
                "signature": otp_challenge.get("signature"),
                # Whether to offer "Remember this device".
                "remember_device": is_remember_enabled(),
            }
        if "otp" not in data:
            return super().reply()
        if not api.user.is_anonymous():
            # user is authenticated with pas, generate a new auth_token
            result = Renew.reply(self)
            recovery_codes = annotations.get(RECOVERY_CODES_KEY)
            if recovery_codes and isinstance(result, dict):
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
