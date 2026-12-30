from AccessControl import getSecurityManager
from pas.plugins.tfa.restapi.services.update import SECRETS
from pas.plugins.tfa.restapi.services.update import TFA_PROPERTIES
from plone.restapi.permissions import PloneManageUsers
from plone.restapi.services.userschema.user import UserSchemaGet as UserSchemaGetBase


class UserSchemaGet(UserSchemaGetBase):
    """Never the 2FA key. The on/off checkbox only for those who can manage
    users, to reset 2FA for a user: users turn their own 2FA on and off with
    ``@tfa``."""

    def reply(self):
        result = super().reply()
        if "properties" not in result:
            return result
        if getSecurityManager().checkPermission(PloneManageUsers, self.context):
            hidden = SECRETS
        else:
            hidden = TFA_PROPERTIES
        for name in hidden:
            result["properties"].pop(name, None)
            if name in result.get("required", []):
                result["required"].remove(name)
        for fieldset in result.get("fieldsets", []):
            fieldset["fields"] = [
                field for field in fieldset["fields"] if field not in hidden
            ]
        return result
