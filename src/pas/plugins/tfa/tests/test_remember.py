from pas.plugins.tfa.interfaces import ITFASettings
from pas.plugins.tfa.remember import COOKIE_NAME
from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING
from pas.plugins.tfa.tests.base import fresh_code
from pas.plugins.tfa.tests.test_setup_view import SetupBase
from plone import api
from plone.app.testing import TEST_USER_NAME
from plone.app.testing import TEST_USER_PASSWORD

import pyotp
import transaction
import unittest


class TestRememberDevice(SetupBase):

    def setUp(self):
        super().setUp()
        self.secret = pyotp.random_base32()
        self.set_tfa(True, self.secret)

    def set_remember(self, value):
        api.portal.set_registry_record("remember_device", value, interface=ITFASettings)
        transaction.commit()

    def login_with_code(self, browser, remember):
        self.login(browser)
        self.assertIn("@@tfa", browser.url)
        browser.getControl(name="form.widgets.token").value = fresh_code(self.secret)
        if remember:
            browser.getControl(name="form.widgets.remember:list").value = ["selected"]
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Welcome! You are now logged in", browser.contents)

    def login_again(self, browser):
        browser.open(f"{self.portal_url}/logout")
        self.login(browser)

    def test_no_checkbox_by_default(self):
        browser = self._anon_browser()
        self.login(browser)
        self.assertNotIn("Remember this device", browser.contents)

    def test_remembered_device(self):
        self.set_remember(True)
        browser = self._anon_browser()
        self.login_with_code(browser, remember=True)
        self.assertIn(COOKIE_NAME, browser.cookies)

        self.login_again(browser)
        self.assertNotIn("@@tfa", browser.url)
        self.assertIn("Log out", browser.contents)

    def test_not_ticked(self):
        self.set_remember(True)
        browser = self._anon_browser()
        self.login_with_code(browser, remember=False)
        self.assertNotIn(COOKIE_NAME, browser.cookies)
        self.login_again(browser)
        self.assertIn("@@tfa", browser.url)

    def test_setting_turned_off(self):
        self.set_remember(True)
        browser = self._anon_browser()
        self.login_with_code(browser, remember=True)
        self.set_remember(False)
        self.login_again(browser)
        self.assertIn("@@tfa", browser.url)

    def test_new_secret(self):
        self.set_remember(True)
        browser = self._anon_browser()
        self.login_with_code(browser, remember=True)
        # 2FA was reset and set up again.
        self.set_tfa(True, pyotp.random_base32())
        self.login_again(browser)
        self.assertIn("@@tfa", browser.url)

    def test_forged_cookie(self):
        self.set_remember(True)
        browser = self._anon_browser()
        self.login_with_code(browser, remember=True)
        user_id_b64, expires, signature = browser.cookies[COOKIE_NAME].split(".")
        browser.cookies[COOKIE_NAME] = f"{user_id_b64}.{int(expires) + 1}.{signature}"
        self.login_again(browser)
        self.assertIn("@@tfa", browser.url)

    def test_restapi_login(self):
        import requests

        self.set_remember(True)
        browser = self._anon_browser()
        self.login_with_code(browser, remember=True)
        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            cookies={COOKIE_NAME: browser.cookies[COOKIE_NAME]},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        self.assertIn("token", response.json())


class TestRememberCookie(unittest.TestCase):

    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def test_cookie_flags(self):
        from pas.plugins.tfa.remember import remember_device

        request = self.layer["request"]
        request["SERVER_URL"] = "https://example.org"
        user = api.user.get(username=TEST_USER_NAME)
        user.setMemberProperties(
            mapping={"two_factor_authentication_secret": pyotp.random_base32()}
        )
        remember_device(request, user)
        cookie = request.response.cookies[COOKIE_NAME]
        self.assertTrue(cookie["HttpOnly"])
        self.assertTrue(cookie["Secure"])
        self.assertEqual(cookie["SameSite"], "Lax")
        self.assertIn("Expires", cookie)
