"""Setup tests for this package."""

from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING  # noqa: E501
from plone import api
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID
from plone.base.utils import get_installer

import unittest


class TestSetup(unittest.TestCase):
    """Test that pas.plugins.tfa is properly installed."""

    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def setUp(self):
        """Custom shared utility setup for tests."""
        self.portal = self.layer["portal"]
        self.installer = get_installer(self.portal, self.layer["request"])

    def test_product_installed(self):
        """Test if pas.plugins.tfa is installed."""
        installed = self.installer.is_product_installed("pas.plugins.tfa")
        self.assertTrue(installed)

    def test_plugin_added(self):
        """Test if the plugin is added to acl_users."""
        from pas.plugins.tfa.plugins import TFAPlugin
        from pas.plugins.tfa.setuphandlers import PLUGIN_ID

        pas = api.portal.get_tool("acl_users")
        self.assertIn(PLUGIN_ID, pas.objectIds())
        plugin = getattr(pas, PLUGIN_ID)
        self.assertIsInstance(plugin, TFAPlugin)

    def test_browserlayer(self):
        """Test that IPasPluginsOtpLayer is registered."""
        from pas.plugins.tfa.interfaces import IPasPluginsOtpLayer
        from plone.browserlayer import utils

        self.assertIn(IPasPluginsOtpLayer, utils.registered_layers())

    def test_noninstallable(self):

        from plone.base.interfaces import INonInstallable
        from zope.component import getAllUtilitiesRegisteredFor

        not_installable = []
        utils = getAllUtilitiesRegisteredFor(INonInstallable)
        for util in utils:
            gnip = getattr(util, "getNonInstallableProducts", None)
            if gnip is None:
                continue
            not_installable.extend(gnip())

        self.assertTrue("pas.plugins.tfa.upgrades" in not_installable)

    def test_policy_optional_by_default(self):
        from pas.plugins.tfa.interfaces import ITFASettings

        self.assertEqual(
            api.portal.get_registry_record("policy", interface=ITFASettings),
            "optional",
        )

    def test_volto_personal_tools(self):
        action = self.portal.portal_actions.personal_tools.tfa
        self.assertEqual(action.url_expr, "string:/two-factor-authentication")

    def test_plugin_has_storage(self):
        from pas.plugins.tfa.constants import PLUGIN_ID
        from pas.plugins.tfa.storage import TREES

        plugin = self.portal.acl_users[PLUGIN_ID]
        for name in TREES:
            self.assertIn(name, plugin.__dict__)


class TestUpgrade(unittest.TestCase):
    """A site installed at profile 1000, before the settings and storage."""

    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING
    profile = "pas.plugins.tfa:default"

    def setUp(self):
        from BTrees.OOBTree import OOBTree
        from pas.plugins.tfa.constants import PLUGIN_ID
        from pas.plugins.tfa.storage import TREES
        from plone.registry.interfaces import IRegistry
        from zope.component import getUtility

        self.portal = self.layer["portal"]
        self.plugin = self.portal.acl_users[PLUGIN_ID]
        for name in TREES:
            delattr(self.plugin, name)
        self.plugin._passkey_challenges = OOBTree({"used-challenge": 2000000000})
        registry = getUtility(IRegistry)
        for name in list(registry.records.keys()):
            if name.startswith("pas.plugins.tfa.interfaces.ITFASettings."):
                del registry.records[name]
        self.portal.portal_actions.user.manage_delObjects(["tfa-setup"])
        self.portal.portal_controlpanel.unregisterConfiglet("pas.plugins.tfa")
        api.user.get(userid=TEST_USER_ID).setMemberProperties(
            mapping={"two_factor_authentication_secret": "temp-JBSWY3DPEHPK3PXP"}
        )
        self.setup = self.portal.portal_setup
        self.setup.setLastVersionForProfile(self.profile, "1000")
        self.setup.upgradeProfile(self.profile)

    def test_version(self):
        self.assertEqual(self.setup.getLastVersionForProfile(self.profile), ("1002",))

    def test_settings(self):
        from pas.plugins.tfa.interfaces import ITFASettings

        self.assertEqual(
            api.portal.get_registry_record("policy", interface=ITFASettings),
            "optional",
        )
        self.assertIn("tfa-setup", self.portal.portal_actions.user.objectIds())
        self.assertIn(
            "pas.plugins.tfa",
            [a.getId() for a in self.portal.portal_controlpanel.listActions()],
        )

    def test_storage(self):
        from pas.plugins.tfa.storage import TREES
        from pas.plugins.tfa.storage import USED_CHALLENGES

        for name in TREES:
            self.assertIn(name, self.plugin.__dict__)
        self.assertNotIn("_passkey_challenges", self.plugin.__dict__)
        self.assertEqual(
            list(getattr(self.plugin, USED_CHALLENGES).keys()),
            [(2000000000, "used-challenge")],
        )

    def test_temporary_secret_moved(self):
        user = api.user.get(userid=TEST_USER_ID)
        self.assertEqual(user.getProperty("two_factor_authentication_secret"), "")
        self.assertEqual(
            user.getProperty("two_factor_authentication_new_secret"),
            "JBSWY3DPEHPK3PXP",
        )


class TestUninstall(unittest.TestCase):
    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def setUp(self):
        self.portal = self.layer["portal"]
        if get_installer:
            self.installer = get_installer(self.portal, self.layer["request"])
        else:
            self.installer = api.portal.get_tool("portal_quickinstaller")
        api.user.get(userid=TEST_USER_ID).setMemberProperties(
            mapping={
                "two_factor_authentication_enabled": True,
                "two_factor_authentication_secret": "JBSWY3DPEHPK3PXP",
                "two_factor_authentication_new_secret": "KRSXG5CTMVRXEZLU",
                "email": "test@example.com",
            }
        )
        roles_before = api.user.get_roles(TEST_USER_ID)
        setRoles(self.portal, TEST_USER_ID, ["Manager"])
        self.installer.uninstall_product("pas.plugins.tfa")
        setRoles(self.portal, TEST_USER_ID, roles_before)

    def test_product_uninstalled(self):
        """Test if pas.plugins.tfa is cleanly uninstalled."""
        installed = self.installer.is_product_installed("pas.plugins.tfa")
        self.assertFalse(installed)

    def test_browserlayer_removed(self):
        """Test that IPasPluginsOtpLayer is removed."""
        from pas.plugins.tfa.interfaces import IPasPluginsOtpLayer
        from plone.browserlayer import utils

        self.assertNotIn(IPasPluginsOtpLayer, utils.registered_layers())

    def test_settings_removed(self):
        controlpanel = api.portal.get_tool("portal_controlpanel")
        self.assertNotIn(
            "pas.plugins.tfa", [a.getId() for a in controlpanel.listActions()]
        )
        self.assertNotIn("tfa-setup", self.portal.portal_actions.user.objectIds())
        self.assertNotIn("tfa", self.portal.portal_actions.personal_tools.objectIds())
        self.assertIsNone(
            api.portal.get_registry_record(
                "pas.plugins.tfa.interfaces.ITFASettings.policy", default=None
            )
        )

    def test_member_properties_removed(self):
        # After a reinstall, the user doesn't have 2FA on without the
        # recovery codes and passkeys that went with the plugin.
        user = api.user.get(userid=TEST_USER_ID)
        self.assertFalse(user.getProperty("two_factor_authentication_enabled"))
        self.assertEqual(user.getProperty("two_factor_authentication_secret"), "")
        self.assertEqual(user.getProperty("two_factor_authentication_new_secret"), "")
        self.assertEqual(user.getProperty("email"), "test@example.com")
