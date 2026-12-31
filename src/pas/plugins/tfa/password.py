"""Checking a password with the other authentication plugins, without the
2FA plugin: for the password step of a login and to add a passkey."""

from . import logger
from .constants import PLUGIN_ID
from plone.restapi.pas.plugin import JWTAuthenticationPlugin
from Products.PluggableAuthService.interfaces.plugins import IAuthenticationPlugin
from Products.PluggableAuthService.PluggableAuthService import (
    _SWALLOWABLE_PLUGIN_EXCEPTIONS,
)
from Products.PluggableAuthService.PluggableAuthService import reraise


def authenticate(pas, credentials):
    """The (user id, login) of the first other authentication plugin that
    accepts the credentials, or None. The JWT plugin is asked only for
    credentials with a token."""
    for plugin_id, plugin in pas.plugins.listPlugins(IAuthenticationPlugin):
        if plugin_id == PLUGIN_ID:
            continue
        if isinstance(plugin, JWTAuthenticationPlugin) and "token" not in credentials:
            continue
        try:
            result = plugin.authenticateCredentials(credentials)
        except _SWALLOWABLE_PLUGIN_EXCEPTIONS:
            reraise(plugin)
            logger.warning("AuthenticationPlugin %s error", plugin_id, exc_info=True)
            continue
        if result is not None:
            return result
    return None
