from . import logger
from .constants import NEW_SECRET
from .constants import PLUGIN_ID
from .plugins import TFAPlugin
from Acquisition import aq_base
from plone.base.interfaces import INonInstallable
from Products.CMFCore.utils import getToolByName
from Products.PlonePAS.plugins.property import ZODBMutablePropertyProvider
from zope.interface import implementer

MEMBER_PROPERTIES = (
    "two_factor_authentication_enabled",
    "two_factor_authentication_secret",
    NEW_SECRET,
)


@implementer(INonInstallable)
class HiddenProfiles:
    def getNonInstallableProfiles(self):
        """Hide uninstall profile from site-creation and quickinstaller."""
        return [
            "pas.plugins.tfa:uninstall",
        ]

    def getNonInstallableProducts(self):
        """Hide the upgrades package from site-creation and quickinstaller."""
        return ["pas.plugins.tfa.upgrades"]


def post_install(context):
    """Post install script"""
    # Do something at the end of the installation of this package.
    pas = getToolByName(context, "acl_users")

    # Create plugin if it does not exist.
    if PLUGIN_ID not in pas.objectIds():
        plugin = TFAPlugin(
            PLUGIN_ID,
            title="Two Factor Authentication",
        )
        pas._setObject(PLUGIN_ID, plugin)
        logger.info("Created %s in acl_users.", PLUGIN_ID)
    plugin = getattr(pas, PLUGIN_ID)
    if not isinstance(plugin, TFAPlugin):
        raise ValueError(f"Existing PAS plugin {PLUGIN_ID} is not a TFAPlugin.")

    # Activate all supported interfaces for this plugin.
    activate = []
    plugins = pas.plugins
    for info in plugins.listPluginTypeInfo():
        interface = info["interface"]
        interface_name = info["id"]
        if plugin.testImplements(interface):
            activate.append(interface_name)
            logger.info(
                "Activating interface %s for plugin %s", interface_name, info["title"]
            )

    plugin.manage_activateInterfaces(activate)
    logger.info("Plugins activated.")

    # Order some plugins to make sure our plugin is at the top.
    # This is not needed for all plugin interfaces.
    for info in plugins.listPluginTypeInfo():
        interface_name = info["id"]
        if interface_name in ["IAuthenticationPlugin", "IExtractionPlugin"]:
            iface = plugins._getInterfaceFromName(interface_name)
            for obj in plugins.listPlugins(iface):
                plugins.movePluginsUp(iface, [PLUGIN_ID])
            logger.info("Moved %s to top of %s.", PLUGIN_ID, interface_name)


def stored_member_properties(pas):
    """(storage, user id, properties) of each user in the property plugins
    of PlonePAS. Listing all users can miss some, for example with LDAP.
    Write a changed dict back to the storage."""
    for plugin in pas.objectValues():
        if isinstance(aq_base(plugin), ZODBMutablePropertyProvider):
            storage = plugin._storage
            for user_id, data in list(storage.items()):
                yield storage, user_id, data


def clear_member_properties(pas):
    """Remove the 2FA member properties of all users.

    The recovery codes and passkeys go with the plugin, so a user who keeps
    2FA on after a reinstall would have neither.
    """
    count = 0
    for storage, user_id, data in stored_member_properties(pas):
        if any(name in data for name in MEMBER_PROPERTIES):
            storage[user_id] = {
                key: value
                for key, value in data.items()
                if key not in MEMBER_PROPERTIES
            }
            count += 1
    logger.info("Removed the 2FA member properties of %s users.", count)


def uninstall(context):
    """Uninstall script"""
    pas = getToolByName(context, "acl_users")
    clear_member_properties(pas)
    if PLUGIN_ID not in pas.objectIds():
        return

    plugin = getattr(pas, PLUGIN_ID)
    if not isinstance(plugin, TFAPlugin):
        logger.warning("PAS plugin %s not removed: it is not a TFAPlugin.", PLUGIN_ID)
        return
    pas._delObject(PLUGIN_ID)
    logger.info("Removed TFAPlugin %s from acl_users.", PLUGIN_ID)
