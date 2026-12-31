from pas.plugins.tfa.account import remove_tfa
from pas.plugins.tfa.properties import ENABLED
from pas.plugins.tfa.properties import has_tfa
from pas.plugins.tfa.properties import NEW_SECRET
from pas.plugins.tfa.properties import PROPERTIES
from pas.plugins.tfa.properties import SECRET
from pas.plugins.tfa.properties import SECRETS
from pas.plugins.tfa.restapi.services import json_object
from pas.plugins.tfa.totp import validate_token
from plone import api
from plone.restapi import _
from plone.restapi.services.users.update import UsersPatch as UsersPatchBase

import json

# The code that confirms a new key; not a member property.
OTP = "two_factor_authentication_otp"


class UsersPatch(UsersPatchBase):
    def reply(self):
        data = json_object(self.request)
        # Not a member property: setMemberProperties fails on it.
        otp = data.pop(OTP, None)
        user = self._get_user(self.params[0]) if len(self.params) == 1 else None
        if user is not None:
            if user.getId() == api.user.get_current().getId():
                error = self.check_own_tfa(user, data, otp)
                if error:
                    return error
            elif self.can_manage_users and data.get(ENABLED) is False:
                # An administrator turned 2FA off for a user: remove the key,
                # the recovery codes and the passkeys too, as in Classic UI.
                remove_tfa(user)
                for key in SECRETS:
                    data.pop(key, None)
        # UsersPatch from plone.restapi reads the body.
        self.request.set("BODY", json.dumps(data))
        return super().reply()

    def check_own_tfa(self, user, data, otp):
        """Users turn 2FA on and off with ``@tfa``, where a code is needed.

        An unchanged value is dropped, so a profile form can send it back.
        Turning 2FA on with a secret and a valid code for it still works.
        Returns an error response, or None to go on.
        """
        if (
            data.get(ENABLED) is True
            and data.get(SECRET)
            and NEW_SECRET not in data
            and (not has_tfa(user) or data[SECRET] == user.getProperty(SECRET))
        ):
            # Setting up 2FA with the key and a code from it, as volto-tfa
            # does. Replacing the key of a working 2FA needs @tfa/setup.
            if validate_token(otp or "", user_secret=data[SECRET]):
                return None
            return self._error(400, "Bad Request", _("OTP Value is invalid"))
        for key in PROPERTIES:
            if key in data and data[key] == user.getProperty(key):
                del data[key]
        if any(key in data for key in PROPERTIES):
            return self._error(
                400,
                "Bad Request",
                "Turn two-factor authentication on or off with @tfa, "
                "where a valid code is needed.",
            )
        return None
