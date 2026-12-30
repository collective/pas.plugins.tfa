from pas.plugins.tfa.browser.warning import COOKIE_NAME
from pas.plugins.tfa.browser.warning import should_warn
from pas.plugins.tfa.interfaces import ITFASettings
from pas.plugins.tfa.interfaces import POLICY_REQUIRED
from pas.plugins.tfa.tests.test_setup_view import SetupBase
from plone import api
from plone.app.testing import TEST_USER_ID

import pyotp
import transaction

WARNING = "Two-factor authentication is not enabled yet."
WELCOME = "Welcome! You are now logged in."


class TestWarning(SetupBase):

    def set_warning(self, value):
        api.portal.set_registry_record(
            "warn_without_tfa", value, interface=ITFASettings
        )
        transaction.commit()

    def test_off_by_default(self):
        browser = self._anon_browser()
        self.login(browser)
        self.assertIn(WELCOME, browser.contents)
        self.assertNotIn(WARNING, browser.contents)

    def test_warning_below_login_message(self):
        self.set_warning(True)
        browser = self._anon_browser()
        self.login(browser)
        contents = browser.contents
        self.assertIn(WARNING, contents)
        self.assertLess(contents.index(WELCOME), contents.index(WARNING))
        link = browser.getLink("Set up 2FA now")
        self.assertEqual(link.url, f"{self.portal_url}/@@tfa-setup")

    def test_shown_once(self):
        self.set_warning(True)
        browser = self._anon_browser()
        self.login(browser)
        self.assertIn(WARNING, browser.contents)
        self.assertNotIn(COOKIE_NAME, browser.cookies)
        browser.open(self.portal_url)
        self.assertNotIn(WARNING, browser.contents)

    def test_not_for_users_with_tfa(self):
        self.set_warning(True)
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        browser = self._anon_browser()
        self.login(browser)
        browser.getControl(name="form.widgets.token").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn(WELCOME, browser.contents)
        self.assertNotIn(WARNING, browser.contents)

    def test_not_when_required(self):
        self.set_warning(True)
        user = api.user.get(userid=TEST_USER_ID)
        self.assertTrue(should_warn(user))
        self.set_policy(POLICY_REQUIRED)
        self.assertFalse(should_warn(user))
