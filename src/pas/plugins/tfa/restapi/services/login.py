from pas.plugins.tfa.interfaces import OTP_CHALLENGE_KEY
from pas.plugins.tfa.interfaces import RECOVERY_CODES_KEY
from plone import api
from plone.restapi.deserializer import json_body
from plone.restapi.services.auth.login import Login as BaseLogin
from plone.restapi.services.auth.renew import Renew
from zope.annotation.interfaces import IAnnotations


class Login(BaseLogin):
    def reply(self):
        data = json_body(self.request)
        otp_challenge = IAnnotations(self.request).get(OTP_CHALLENGE_KEY)
        if otp_challenge:
            return {
                "action": otp_challenge.get("action", "challenge"),
                "type": otp_challenge.get("type"),
                "login": otp_challenge.get("login"),
                # "form": self.request.form,
                "qr_code": otp_challenge.get("qr_code"),
                # Send this back with the code, to prove the password step.
                "signature": otp_challenge.get("signature"),
            }
        if "otp" in data and not api.user.is_anonymous():
            # user is authenticated with pas, generate a new auth_token
            result = Renew.reply(self)
            recovery_codes = IAnnotations(self.request).get(RECOVERY_CODES_KEY)
            if recovery_codes and isinstance(result, dict):
                # 2FA was just set up: the codes are shown once.
                result["recovery_codes"] = recovery_codes
            return result
        return super().reply()
