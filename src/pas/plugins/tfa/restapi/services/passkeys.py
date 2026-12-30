"""``@passkeys``: the logged-in user's passkeys, and ``@passkey-login``:
logging in with a passkey instead of password and code."""

from AccessControl.SecurityManagement import newSecurityManager
from pas.plugins.tfa.passkeys import authenticate
from pas.plugins.tfa.passkeys import authentication_options
from pas.plugins.tfa.passkeys import check_password
from pas.plugins.tfa.passkeys import list_passkeys
from pas.plugins.tfa.passkeys import register_passkey
from pas.plugins.tfa.passkeys import registration_options
from pas.plugins.tfa.passkeys import remove_passkey
from pas.plugins.tfa.restapi.services import json_object
from plone import api
from plone.protect.interfaces import IDisableCSRFProtection
from plone.restapi.services import Service
from Products.PluggableAuthService.interfaces.plugins import IAuthenticationPlugin
from zope.component import getMultiAdapter
from zope.interface import alsoProvides
from zope.interface import implementer
from zope.publisher.interfaces import IPublishTraverse


class TraversingService(Service):
    def __init__(self, context, request):
        super().__init__(context, request)
        self.params = []

    def publishTraverse(self, request, name):
        self.params.append(name)
        return self

    def error(self, status, type, message):
        self.request.response.setStatus(status)
        return {"error": {"type": type, "message": message}}


class PasskeysGet(Service):
    def reply(self):
        user = api.user.get_current()
        return {
            "@id": f"{self.context.absolute_url()}/@passkeys",
            "items": list_passkeys(user.getId()),
        }


@implementer(IPublishTraverse)
class PasskeysPost(TraversingService):
    """``POST @passkeys/options`` with the password, then ``POST @passkeys``
    with the browser's response."""

    def reply(self):
        alsoProvides(self.request, IDisableCSRFProtection)
        user = api.user.get_current()
        data = json_object(self.request)
        if self.params == ["options"]:
            if not check_password(user, data.get("password", "")):
                return self.error(401, "Unauthorized", "The password is not valid.")
            options, token = registration_options(user)
            return {"options": options, "challenge": token}
        if self.params:
            return self.error(404, "Not Found", "Unknown action.")
        passkey = register_passkey(
            user, data.get("credential"), data.get("challenge", ""), data.get("name")
        )
        if passkey is None:
            return self.error(400, "Bad Request", "The passkey could not be added.")
        self.request.response.setStatus(201)
        return passkey


@implementer(IPublishTraverse)
class PasskeysDelete(TraversingService):
    """``DELETE @passkeys/<id>``"""

    def reply(self):
        alsoProvides(self.request, IDisableCSRFProtection)
        user = api.user.get_current()
        if len(self.params) != 1 or not remove_passkey(user.getId(), self.params[0]):
            return self.error(404, "Not Found", "Unknown passkey.")
        return self.reply_no_content()


@implementer(IPublishTraverse)
class PasskeyLogin(TraversingService):
    """``POST @passkey-login/options``, then ``POST @passkey-login`` with the
    browser's response: a token, as from ``@login``."""

    def reply(self):
        alsoProvides(self.request, IDisableCSRFProtection)
        if self.params == ["options"]:
            options, token = authentication_options()
            return {"options": options, "challenge": token}
        if self.params:
            return self.error(404, "Not Found", "Unknown action.")
        data = json_object(self.request)
        user_id = authenticate(data.get("credential"), data.get("challenge", ""))
        user = api.user.get(userid=user_id) if user_id else None
        if user is None:
            return self.error(
                401, "Invalid credentials", "The passkey is not valid for this site."
            )
        jwt_plugin = None
        pas = api.portal.get_tool("acl_users")
        for _id, plugin in pas.plugins.listPlugins(IAuthenticationPlugin):
            if plugin.meta_type == "JWT Authentication Plugin":
                jwt_plugin = plugin
                break
        if jwt_plugin is None:
            return self.error(
                501, "Login failed", "JWT authentication plugin not installed."
            )
        # The same steps after login as plone.restapi's @login: login time,
        # the "user logged in" event and the session cookie.
        newSecurityManager(self.request, pas.getUserById(user_id))
        getMultiAdapter((self.context, self.request), name="login")._post_login()
        token = jwt_plugin.create_token(
            user_id, data={"fullname": user.getProperty("fullname")}
        )
        return {"token": token}

    def check_permission(self):
        pass
