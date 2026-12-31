from AccessControl.SecurityManagement import newSecurityManager
from plone import api
from plone.restapi.deserializer import json_body
from plone.restapi.exceptions import DeserializationError
from plone.restapi.pas.plugin import JWTAuthenticationPlugin
from Products.PluggableAuthService.interfaces.plugins import IAuthenticationPlugin
from zExceptions import BadRequest
from zope.component import getMultiAdapter


def json_object(request):
    """The JSON body as a dict; a 400 response for invalid JSON, or JSON
    that is not an object, instead of an error further on."""
    try:
        data = json_body(request)
    except DeserializationError as error:
        raise BadRequest(str(error))
    if not isinstance(data, dict):
        raise BadRequest("The body must be a JSON object.")
    return data


def log_in(context, request, user_id):
    """Log the user in as plone.restapi's ``@login`` does: the login time,
    the "user logged in" event, the session cookie and a token. None when
    the JWT authentication plugin is not installed."""
    pas = api.portal.get_tool("acl_users")
    jwt_plugin = None
    for _id, plugin in pas.plugins.listPlugins(IAuthenticationPlugin):
        if isinstance(plugin, JWTAuthenticationPlugin):
            jwt_plugin = plugin
            break
    if jwt_plugin is None:
        return None
    user = pas.getUserById(user_id)
    newSecurityManager(request, user)
    getMultiAdapter((context, request), name="login")._post_login()
    return jwt_plugin.create_token(
        user_id, data={"fullname": user.getProperty("fullname")}
    )
