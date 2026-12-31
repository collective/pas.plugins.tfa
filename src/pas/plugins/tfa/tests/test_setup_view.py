from pas.plugins.tfa.interfaces import ITFASettings
from pas.plugins.tfa.properties import NEW_SECRET
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.setuphandlers import PLUGIN_ID
from pas.plugins.tfa.tests.base import FunctionalBase
from plone import api
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID
from plone.app.testing import TEST_USER_NAME
from plone.app.testing import TEST_USER_PASSWORD

import pyotp
import transaction


class SetupBase(FunctionalBase):

    def setUp(self):
        self.portal = self.layer["portal"]
        self.portal_url = self.portal.absolute_url()
        setRoles(self.portal, TEST_USER_ID, ["Member"])

    def set_policy(self, policy):
        api.portal.set_registry_record("policy", policy, interface=ITFASettings)
        transaction.commit()

    def set_tfa(self, enabled, secret):
        self._getMember(TEST_USER_NAME).setMemberProperties(
            mapping={
                "two_factor_authentication_enabled": enabled,
                "two_factor_authentication_secret": secret,
            }
        )
        transaction.commit()

    def stored(self):
        member = self._getMember(TEST_USER_NAME)
        return (
            member.getProperty("two_factor_authentication_enabled"),
            member.getProperty("two_factor_authentication_secret"),
        )

    def pending(self):
        """The new secret that waits for its first valid code."""
        return self._getMember(TEST_USER_NAME).getProperty(NEW_SECRET)

    def login(self, browser):
        browser.open(f"{self.portal_url}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()

    def forget_used_codes(self):
        """Each code is accepted once: forget the codes used earlier in the
        test, so the next step can use a code of the same time step."""
        plugin = self.portal.acl_users[PLUGIN_ID]
        getattr(plugin, "_used_timecodes", {}).pop(TEST_USER_ID, None)
        transaction.commit()

    def password_step(self):
        """The password step of ``@login``: the code step to take next,
        with the signature to send back with the code."""
        import requests

        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        transaction.commit()
        return response.json()


class TestSetupView(SetupBase):

    def test_user_action(self):
        browser = self._anon_browser()
        self.login(browser)
        link = browser.getLink("Two-factor authentication")
        self.assertEqual(link.url, f"{self.portal_url}/@@tfa-setup")

    def test_set_up(self):
        browser = self._anon_browser()
        self.login(browser)
        browser.open(f"{self.portal_url}/@@tfa-setup")
        self.assertIn("Two-factor authentication is off.", browser.contents)

        browser.getControl(name="form.buttons.setup").click()
        self.assertIn("data:image/png;base64,", browser.contents)
        self.assertEqual(self.stored(), (False, ""))
        secret = self.pending()
        self.assertIn(secret, browser.contents)

        # A wrong code doesn't switch 2FA on, and shows the same QR code again.
        browser.getControl(name="code").value = "000000"
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("The code is not valid.", browser.contents)
        self.assertIn(secret, browser.contents)
        self.assertEqual(self.stored(), (False, ""))
        self.assertEqual(self.pending(), secret)

        browser.getControl(name="code").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Two-factor authentication is on.", browser.contents)
        self.assertEqual(self.stored(), (True, secret))
        browser.getControl(name="form.buttons.continue").click()
        self.assertIn("Turn off 2FA", browser.contents)

    def test_leaving_setup_keeps_2fa_off(self):
        browser = self._anon_browser()
        self.login(browser)
        browser.open(f"{self.portal_url}/@@tfa-setup")
        browser.getControl(name="form.buttons.setup").click()
        browser.getLink("Cancel").click()
        self.assertIn("Two-factor authentication is off.", browser.contents)

        # Logging in again needs no code.
        browser = self._anon_browser()
        self.login(browser)
        self.assertNotIn("@@tfa", browser.url)
        self.assertIn("Log out", browser.contents)

    def test_turn_off(self):
        browser = self._anon_browser()
        self.login(browser)
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)

        browser.open(f"{self.portal_url}/@@tfa-setup")
        self.assertIn("Two-factor authentication is on.", browser.contents)

        browser.getControl(name="code").value = "000000"
        browser.getControl(name="form.buttons.disable").click()
        self.assertIn("Two-factor authentication is still on.", browser.contents)
        self.assertEqual(self.stored(), (True, secret))

        browser.getControl(name="code").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.disable").click()
        self.assertIn("Two-factor authentication is off.", browser.contents)
        self.assertEqual(self.stored(), (False, ""))

    def test_required_cannot_turn_off(self):
        browser = self._anon_browser()
        self.login(browser)
        self.set_tfa(True, pyotp.random_base32())
        self.set_policy("required")

        browser.open(f"{self.portal_url}/@@tfa-setup")
        self.assertIn("required on this site", browser.contents)
        self.assertNotIn("form.buttons.disable", browser.contents)

    def test_required_reset(self):
        browser = self._anon_browser()
        self.login(browser)
        old = pyotp.random_base32()
        self.set_tfa(True, old)
        self.set_policy("required")

        browser.open(f"{self.portal_url}/@@tfa-setup")
        browser.getControl(name="code").value = "000000"
        browser.getControl("Reset 2FA").click()
        self.assertIn("Two-factor authentication is not reset.", browser.contents)
        self.assertNotIn("data:image/png;base64,", browser.contents)
        self.assertFalse(self._getMember(TEST_USER_NAME).getProperty(NEW_SECRET))

        browser.getControl(name="code").value = pyotp.TOTP(old).now()
        browser.getControl("Reset 2FA").click()
        self.assertIn("data:image/png;base64,", browser.contents)
        new = self._getMember(TEST_USER_NAME).getProperty(NEW_SECRET)
        self.assertNotEqual(new, old)
        self.assertIn(new, browser.contents)
        # The old key keeps working until the new one is confirmed.
        self.assertEqual(self.stored(), (True, old))

        browser.getControl(name="code").value = pyotp.TOTP(old).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("The code is not valid.", browser.contents)
        self.assertIn(new, browser.contents)
        self.assertEqual(self.stored(), (True, old))

        browser.getControl(name="code").value = pyotp.TOTP(new).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Two-factor authentication is reset.", browser.contents)
        self.assertIn("form.buttons.continue", browser.contents)
        self.assertEqual(self.stored(), (True, new))
        self.assertEqual(self._getMember(TEST_USER_NAME).getProperty(NEW_SECRET), "")

    def test_required_reset_with_recovery_code(self):
        browser = self._anon_browser()
        self.login(browser)
        self.set_tfa(True, pyotp.random_base32())
        self.set_policy("required")
        recovery_code = generate_recovery_codes(TEST_USER_ID)[0]
        transaction.commit()

        browser.open(f"{self.portal_url}/@@tfa-setup")
        browser.getControl(name="code").value = recovery_code
        browser.getControl("Reset 2FA").click()
        self.assertIn("data:image/png;base64,", browser.contents)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 9)

    def test_optional_no_reset(self):
        browser = self._anon_browser()
        self.login(browser)
        self.set_tfa(True, pyotp.random_base32())
        browser.open(f"{self.portal_url}/@@tfa-setup")
        self.assertNotIn("Reset 2FA", browser.contents)
        self.assertIn("Turn off 2FA", browser.contents)

    def test_anonymous(self):
        from zExceptions import Unauthorized

        browser = self._anon_browser()
        browser.open(self.portal_url)
        with self.assertRaises(Unauthorized):
            browser.open(f"{self.portal_url}/@@tfa-setup")


class TestRequired(SetupBase):

    def test_optional_login_without_2fa(self):
        browser = self._anon_browser()
        self.login(browser)
        self.assertNotIn("@@tfa", browser.url)
        self.assertIn("Log out", browser.contents)

    def test_required_login_sets_up_2fa(self):
        old_secret = pyotp.random_base32()
        self.set_tfa(False, old_secret)
        self.set_policy("required")

        browser = self._anon_browser()
        self.login(browser)
        self.assertIn("@@tfa-add", browser.url)

        self.assertFalse(self.stored()[0])
        # A secret from before is never reused.
        secret = self.pending()
        self.assertNotEqual(secret, old_secret)

        browser.getControl(name="form.widgets.token").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Welcome! You are now logged in", browser.contents)
        self.assertEqual(self.stored(), (True, secret))

    def test_required_login_without_code(self):
        self.set_policy("required")
        browser = self._anon_browser()
        self.login(browser)
        self.assertIn("@@tfa-add", browser.url)
        from zExceptions import Unauthorized

        with self.assertRaises(Unauthorized):
            browser.open(f"{self.portal_url}/@@tfa-setup")

    def test_required_restapi_login(self):
        import requests

        self.set_policy("required")
        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        transaction.commit()
        data = response.json()
        self.assertEqual(data["action"], "add")
        self.assertNotIn("token", data)
        secret = self._extract_secret(data["qr_code"])
        self.assertEqual(self.stored(), (False, ""))
        self.assertEqual(self.pending(), secret)

        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            json={
                "login": TEST_USER_NAME,
                "otp": pyotp.TOTP(secret).now(),
                "signature": data["signature"],
            },
        )
        transaction.commit()
        self.assertIn("token", response.json())
        self.assertEqual(self.stored(), (True, secret))


class TestProfileForm(SetupBase):

    def test_own_profile_without_2fa_fields(self):
        browser = self._anon_browser()
        self.login(browser)
        browser.open(f"{self.portal_url}/@@personal-information")
        self.assertNotIn("two_factor_authentication", browser.contents)

    def test_administrator_resets_2fa(self):
        self._getMember(TEST_USER_NAME).setMemberProperties(
            mapping={"email": "test@example.org"}
        )
        self.set_tfa(True, pyotp.random_base32())
        browser = self._manager_browser()
        browser.open(f"{self.portal_url}/@@user-information?userid={TEST_USER_ID}")
        self.assertNotIn("two_factor_authentication_secret", browser.contents)
        control = browser.getControl(
            name="form.widgets.two_factor_authentication_enabled:list"
        )
        self.assertEqual(control.value, ["selected"])
        control.value = []
        browser.getControl(name="form.buttons.save").click()
        self.assertEqual(self.stored(), (False, ""))


class TestControlPanel(SetupBase):

    def test_control_panel(self):
        browser = self._manager_browser()
        browser.open(f"{self.portal_url}/@@overview-controlpanel")
        browser.getLink(url="@@tfa-controlpanel").click()
        self.assertIn("Two-factor authentication", browser.contents)
        browser.getControl(name="form.widgets.policy").value = ["required"]
        browser.getControl(name="form.buttons.save").click()
        self.assertEqual(
            api.portal.get_registry_record("policy", interface=ITFASettings),
            "required",
        )

    def test_member_cannot_open_control_panel(self):
        from zExceptions import Unauthorized

        browser = self._anon_browser()
        self.login(browser)
        with self.assertRaises(Unauthorized):
            browser.open(f"{self.portal_url}/@@tfa-controlpanel")
