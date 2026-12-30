from AccessControl import getSecurityManager
from pas.plugins.tfa.restapi.services.update import TFA_PROPERTIES
from plone.restapi.permissions import PloneManageUsers
from plone.restapi.services.userschema.user import UserSchemaGet as UserSchemaGetBase


class UserSchemaGet(UserSchemaGetBase):
    """The 2FA fields only for those who can manage users, to reset 2FA for
    a user. Users turn their own 2FA on and off with ``@tfa``."""

    def reply(self):
        result = super().reply()
        if "properties" not in result or getSecurityManager().checkPermission(
            PloneManageUsers, self.context
        ):
            return result
        for name in TFA_PROPERTIES:
            result["properties"].pop(name, None)
            if name in result.get("required", []):
                result["required"].remove(name)
        for fieldset in result.get("fieldsets", []):
            fieldset["fields"] = [
                field for field in fieldset["fields"] if field not in TFA_PROPERTIES
            ]
        return result
