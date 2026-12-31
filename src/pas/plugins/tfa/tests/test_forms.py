from pas.plugins.tfa.properties import NEW_SECRET
from pas.plugins.tfa.tests.base import FunctionalBase
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID
from plone.app.testing import TEST_USER_NAME
from plone.app.testing import TEST_USER_PASSWORD


class TestFunctionalForms(FunctionalBase):

    def setUp(self):
        self.portal = self.layer["portal"]
        setRoles(self.portal, TEST_USER_ID, ["Member"])

        member = self._getMember(TEST_USER_NAME)

        # enable 2fa
        member.setMemberProperties(mapping={"two_factor_authentication_enabled": True})

        # no secret
        member.setMemberProperties(mapping={"two_factor_authentication_secret": None})

    def set_secret(self, member):
        import pyotp

        secret = pyotp.random_base32()
        member.setMemberProperties(mapping={"two_factor_authentication_secret": secret})
        return secret

    def test_redirect_login_to_tfadd_form(self):

        member = self._getMember(TEST_USER_NAME)

        secret = member.getProperty("two_factor_authentication_secret")

        # the secret is empty
        self.assertFalse(secret, "The secret should be empty")

        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()

        # the form url contain tfa-add
        self.assertIn("@@tfa-add", browser.url)

    def test_tfaddform_login_process(self):
        import pyotp

        member = self._getMember(TEST_USER_NAME)

        secret = member.getProperty("two_factor_authentication_secret")

        # the secret is empty
        self.assertFalse(secret, "The secret should be empty")

        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()

        member = self._getMember(TEST_USER_NAME)
        # the new secret waits for the first valid code
        self.assertFalse(member.getProperty("two_factor_authentication_secret"))
        secret = member.getProperty(NEW_SECRET)
        self.assertTrue(secret, "The new secret should be stored")

        # use the secret, we didn't scan the qr-code in tests
        totp = pyotp.TOTP(secret)
        browser.getControl(name="form.widgets.token").value = totp.now()
        browser.getControl(name="form.buttons.verify").click()

        self.assertIn("Welcome! You are now logged in", browser.contents)

    def test_tfaddform_login_process_with_expired_token(self):
        import pyotp
        import time

        member = self._getMember(TEST_USER_NAME)

        secret = member.getProperty("two_factor_authentication_secret")

        # the secret is empty
        self.assertFalse(secret, "The secret should be empty")

        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()

        member = self._getMember(TEST_USER_NAME)
        # the new secret waits for the first valid code
        self.assertFalse(member.getProperty("two_factor_authentication_secret"))
        secret = member.getProperty(NEW_SECRET)
        self.assertTrue(secret, "The new secret should be stored")

        # use the secret, we didn't scan the qr-code in tests
        totp = pyotp.TOTP(secret)

        # first we wait a little bit, until the token is invalid and then we click verify
        token = totp.now()
        browser.getControl(name="form.widgets.token").value = token

        # wait with the click
        time.sleep(40)
        browser.getControl(name="form.buttons.verify").click()

        self.assertIn("Invalid token or token expired", browser.contents)

    def test_tfaddform_login_process_with_invalid_token(self):

        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()

        # we guess the token
        token = "00195300"
        browser.getControl(name="form.widgets.token").value = token
        browser.getControl(name="form.buttons.verify").click()

        self.assertIn("Invalid token or token expired", browser.contents)

    def test_tfaform(self):

        import pyotp

        member = self._getMember(TEST_USER_NAME)
        # enable 2fa
        member.setMemberProperties(mapping={"two_factor_authentication_enabled": True})

        # set secret
        secret = self.set_secret(member)

        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()

        self.assertIn(
            "Enter the code from your authenticator app to log in.", browser.contents
        )

        totp = pyotp.TOTP(secret)
        token = totp.now()
        browser.getControl(name="form.widgets.token").value = token
        browser.getControl(name="form.buttons.verify").click()

        self.assertIn("Welcome! You are now logged in.", browser.contents)

    def test_tfaform_no_redirect_outside_site(self):
        from pas.plugins.tfa.setuphandlers import PLUGIN_ID

        import pyotp

        member = self._getMember(TEST_USER_NAME)
        secret = self.set_secret(member)

        for came_from, expected in (
            ("https://evil.example/", self.portal.absolute_url()),
            (
                f"{self.portal.absolute_url()}/news?a=1&b=2",
                f"{self.portal.absolute_url()}/news?a=1&b=2",
            ),
        ):
            # Each code is accepted only once: forget the code of the
            # previous login, which may have used the same time step.
            used = getattr(self.portal.acl_users[PLUGIN_ID], "_used_timecodes", {})
            used.pop(member.getId(), None)
            browser = self._anon_browser()
            browser.open(f"{self.portal.absolute_url()}/login")
            browser.getControl(name="__ac_name").value = TEST_USER_NAME
            browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
            browser.getControl(name="came_from").value = came_from
            browser.getControl(name="buttons.login").click()

            browser.getControl(name="form.widgets.token").value = pyotp.TOTP(
                secret
            ).now()
            browser.followRedirects = False
            browser.getControl(name="form.buttons.verify").click()
            self.assertEqual(expected, browser.headers["Location"])

    def test_tfaddform_needs_signature(self):
        # Without the signed URL from the login step, the QR code
        # (which contains the secret) must not be shown.
        browser = self._anon_browser()
        url = f"{self.portal.absolute_url()}/@@tfa-add?login={TEST_USER_NAME}"
        browser.open(url)
        self.assertNotIn("data:image/png", browser.contents)
        self.assertIn("This link is invalid or has expired", browser.contents)

        browser.open(f"{url}&valid_until=9999999999&signature=forged")
        self.assertNotIn("data:image/png", browser.contents)
        self.assertIn("This link is invalid or has expired", browser.contents)

    def test_tfaddform_hides_secret_of_user_with_tfa(self):
        # The signed link of the code step, opened as the QR code page,
        # must not show the secret: with only the password, anyone could
        # read it from the QR code.
        member = self._getMember(TEST_USER_NAME)
        self.set_secret(member)
        member.setMemberProperties(mapping={NEW_SECRET: "KRSXG5CTMVRXEZLU"})
        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()
        self.assertIn("@@tfa?", browser.url)
        browser.open(browser.url.replace("@@tfa?", "@@tfa-add?"))
        self.assertNotIn("data:image/png", browser.contents)
        self.assertIn("This link is invalid or has expired", browser.contents)

    def test_tfaddform_shows_qr_code_after_login(self):
        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()
        self.assertIn("@@tfa-add", browser.url)
        self.assertIn("data:image/png", browser.contents)

    def test_each_form_has_its_own_description(self):
        # Both pages use the same schema field; neither changes it.
        from pas.plugins.tfa.browser.views import ITokenForm

        description = ITokenForm["token"].description
        recovery = "or one of your recovery codes"
        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()
        self.assertIn("@@tfa-add", browser.url)
        self.assertIn("Enter the code from your authenticator app.", browser.contents)
        self.assertNotIn(recovery, browser.contents)

        self.set_secret(self._getMember(TEST_USER_NAME))
        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()
        self.assertIn("@@tfa?", browser.url)
        self.assertIn(recovery, browser.contents)
        self.assertEqual(ITokenForm["token"].description, description)

    def test_tfaddform_again_after_closing_it(self):
        # A user who closes the QR code page without entering a code
        # gets the QR code again at the next login.
        for _i in range(2):
            browser = self._anon_browser()
            browser.open(f"{self.portal.absolute_url()}/login")
            browser.getControl(name="__ac_name").value = TEST_USER_NAME
            browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
            browser.getControl(name="buttons.login").click()
            self.assertIn("@@tfa-add", browser.url)

    def test_tfaddform_secret_permanent_after_valid_code(self):
        import pyotp

        browser = self._anon_browser()
        browser.open(f"{self.portal.absolute_url()}/login")
        browser.getControl(name="__ac_name").value = TEST_USER_NAME
        browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
        browser.getControl(name="buttons.login").click()
        secret = self._getMember(TEST_USER_NAME).getProperty(NEW_SECRET)
        browser.getControl(name="form.widgets.token").value = pyotp.TOTP(secret).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Welcome! You are now logged in", browser.contents)
        member = self._getMember(TEST_USER_NAME)
        self.assertEqual(secret, member.getProperty("two_factor_authentication_secret"))
        self.assertEqual("", member.getProperty(NEW_SECRET))

    def test_tfaform_code_only_once(self):

        import pyotp
        import time

        member = self._getMember(TEST_USER_NAME)
        secret = self.set_secret(member)
        totp = pyotp.TOTP(secret)
        # stay within one 30 second time step
        while totp.interval - time.time() % totp.interval < 5:
            time.sleep(1)
        token = totp.now()

        for expected in (
            "Welcome! You are now logged in",
            "Invalid token or token expired",
        ):
            browser = self._anon_browser()
            browser.open(f"{self.portal.absolute_url()}/login")
            browser.getControl(name="__ac_name").value = TEST_USER_NAME
            browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
            browser.getControl(name="buttons.login").click()
            browser.getControl(name="form.widgets.token").value = token
            browser.getControl(name="form.buttons.verify").click()
            self.assertIn(expected, browser.contents)

    def test_no_secrets_in_debug_log(self):

        import pyotp

        member = self._getMember(TEST_USER_NAME)
        secret = self.set_secret(member)

        with self.assertLogs("pas.plugins.tfa", level="DEBUG") as logs:
            browser = self._anon_browser()
            browser.open(f"{self.portal.absolute_url()}/login")
            browser.getControl(name="__ac_name").value = TEST_USER_NAME
            browser.getControl(name="__ac_password").value = TEST_USER_PASSWORD
            browser.getControl(name="buttons.login").click()
            token = pyotp.TOTP(secret).now()
            browser.getControl(name="form.widgets.token").value = token
            browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Welcome! You are now logged in", browser.contents)
        output = "\n".join(logs.output)
        self.assertNotIn(secret, output)
        self.assertNotIn(token, output)
