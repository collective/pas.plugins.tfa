from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.recovery import use_recovery_code
from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING
from pas.plugins.tfa.tests.test_setup_view import SetupBase
from plone.app.testing import TEST_USER_ID
from plone.app.testing import TEST_USER_NAME

import pyotp
import re
import transaction
import unittest

CODE = re.compile(r"\b[a-z2-9]{5}-[a-z2-9]{5}\b")


class TestRecoveryCodes(unittest.TestCase):

    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def test_generate(self):
        codes = generate_recovery_codes(TEST_USER_ID)
        self.assertEqual(len(set(codes)), 10)
        for code in codes:
            self.assertRegex(code, CODE)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 10)

    def test_stored_hashed(self):
        from pas.plugins.tfa.setuphandlers import PLUGIN_ID

        codes = generate_recovery_codes(TEST_USER_ID)
        plugin = self.layer["portal"].acl_users[PLUGIN_ID]
        stored = repr(plugin._recovery_codes[TEST_USER_ID])
        for code in codes:
            self.assertNotIn(code.replace("-", ""), stored)

    def test_each_code_once(self):
        code = generate_recovery_codes(TEST_USER_ID)[0]
        self.assertTrue(use_recovery_code(TEST_USER_ID, code))
        self.assertFalse(use_recovery_code(TEST_USER_ID, code))
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 9)

    def test_code_as_typed(self):
        code = generate_recovery_codes(TEST_USER_ID)[0]
        self.assertTrue(
            use_recovery_code(TEST_USER_ID, f" {code.replace('-', '').upper()} ")
        )

    def test_other_user(self):
        code = generate_recovery_codes(TEST_USER_ID)[0]
        self.assertFalse(use_recovery_code("other", code))
        self.assertFalse(use_recovery_code(TEST_USER_ID, ""))

    def test_new_set_replaces_old(self):
        old = generate_recovery_codes(TEST_USER_ID)[0]
        generate_recovery_codes(TEST_USER_ID)
        self.assertFalse(use_recovery_code(TEST_USER_ID, old))


class TestRecoveryCodesPages(SetupBase):

    def codes_in(self, contents):
        match = re.search(
            r"data-tfa-recovery-codes.*?<pre[^>]*>(.*?)</pre>", contents, re.S
        )
        return CODE.findall(match.group(1)) if match else []

    def set_up_2fa(self, browser):
        """Log in without 2FA, set it up and return the secret and codes."""
        self.login(browser)
        browser.open(f"{self.portal_url}/@@tfa-setup")
        browser.getControl(name="form.buttons.setup").click()
        secret = self.stored()[1].removeprefix("temp-")
        browser.getControl(name="code").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.verify").click()
        return secret, self.codes_in(browser.contents)

    def test_codes_after_setup(self):
        browser = self._anon_browser()
        secret, codes = self.set_up_2fa(browser)
        self.assertEqual(len(codes), 10)
        self.assertIn("I have stored my recovery codes", browser.contents)
        self.assertIn("Download", browser.contents)
        self.assertIn("Copy", browser.contents)

        browser.getControl(name="form.buttons.continue").click()
        self.assertEqual(browser.url, f"{self.portal_url}/@@tfa-setup")
        # The codes are not shown again.
        self.assertEqual(self.codes_in(browser.contents), [])
        self.assertIn("<span>10</span> recovery codes left.", browser.contents)

    def test_new_codes(self):
        browser = self._anon_browser()
        secret, codes = self.set_up_2fa(browser)
        self.forget_used_codes()
        browser.open(f"{self.portal_url}/@@tfa-setup")
        # A session alone is not enough: a code is needed.
        browser.getControl(name="current_code").value = "000000"
        browser.getControl(name="form.buttons.recovery").click()
        self.assertIn("No new recovery codes were made", browser.contents)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 10)
        browser.getControl(name="current_code").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.recovery").click()
        new_codes = self.codes_in(browser.contents)
        self.assertEqual(len(new_codes), 10)
        self.assertFalse(set(codes) & set(new_codes))
        self.assertFalse(use_recovery_code(TEST_USER_ID, codes[0]))

    def test_login_with_recovery_code(self):
        codes = generate_recovery_codes(TEST_USER_ID)
        self.set_tfa(True, pyotp.random_base32())

        browser = self._anon_browser()
        self.login(browser)
        url = browser.url
        browser.getControl(name="form.widgets.token").value = codes[0]
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Welcome! You are now logged in", browser.contents)
        self.assertIn("You have 9 left", browser.contents)

        # The same code doesn't work twice.
        browser = self._anon_browser()
        self.login(browser)
        browser.getControl(name="form.widgets.token").value = codes[0]
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Invalid token or token expired", browser.contents)
        self.assertIn("@@tfa", url)

    def test_turn_off_removes_codes(self):
        browser = self._anon_browser()
        secret, codes = self.set_up_2fa(browser)
        self.forget_used_codes()
        browser.open(f"{self.portal_url}/@@tfa-setup")
        browser.getControl(name="code").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.disable").click()
        self.assertIn("Two-factor authentication is off.", browser.contents)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 0)

    def test_admin_reset_removes_codes(self):
        self._getMember(TEST_USER_NAME).setMemberProperties(
            mapping={"email": "test@example.org"}
        )
        generate_recovery_codes(TEST_USER_ID)
        self.set_tfa(True, pyotp.random_base32())
        browser = self._manager_browser()
        browser.open(f"{self.portal_url}/@@user-information?userid={TEST_USER_ID}")
        browser.getControl(
            name="form.widgets.two_factor_authentication_enabled:list"
        ).value = []
        browser.getControl(name="form.buttons.save").click()
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 0)

    def test_codes_after_setup_at_login(self):
        self.set_policy("required")
        browser = self._anon_browser()
        self.login(browser)
        self.assertIn("@@tfa-add", browser.url)
        secret = self.stored()[1].removeprefix("temp-")
        browser.getControl(name="form.widgets.token").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertEqual(len(self.codes_in(browser.contents)), 10)
        self.assertNotIn("form.widgets.token", browser.contents)

        browser.getControl(name="form.buttons.continue").click()
        self.assertEqual(browser.url, self.portal_url)
        self.assertIn("Log out", browser.contents)

    def test_restapi_login_with_recovery_code(self):
        import requests

        codes = generate_recovery_codes(TEST_USER_ID)
        self.set_tfa(True, pyotp.random_base32())
        signature = self.password_step()["signature"]
        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "otp": codes[0], "signature": signature},
        )
        transaction.commit()
        self.assertIn("token", response.json())
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 9)

    def test_continue_stays_in_site(self):
        browser = self._anon_browser()
        browser.open(
            f"{self.portal_url}/@@tfa-recovery-codes?next_url=https://example.org/"
        )
        self.assertEqual(browser.url, self.portal_url)
