"""Attacks on the login steps and malformed input: each must fail cleanly."""

from pas.plugins.tfa.interfaces import ITFASettings
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.remember import COOKIE_NAME
from pas.plugins.tfa.setuphandlers import PLUGIN_ID
from pas.plugins.tfa.tests.test_setup_view import SetupBase
from pas.plugins.tfa.throttle import LOCK_TIME
from pas.plugins.tfa.throttle import MAX_FAILURES
from pas.plugins.tfa.throttle import reset_failures
from pas.plugins.tfa.totp import provisioning_uri
from plone import api
from plone.app.testing import SITE_OWNER_NAME
from plone.app.testing import SITE_OWNER_PASSWORD
from plone.app.testing import TEST_USER_ID
from plone.app.testing import TEST_USER_NAME
from plone.app.testing import TEST_USER_PASSWORD
from plone.keyring.interfaces import IKeyManager
from urllib.parse import parse_qs
from urllib.parse import urlparse
from zope.component import getUtility

import pyotp
import requests
import transaction
import unittest


class AttackBase(SetupBase):

    def setUp(self):
        super().setUp()
        self.secret = pyotp.random_base32()
        self.set_tfa(True, self.secret)

    def request(self, method, path, json=None, auth=None, data=None):
        response = requests.request(
            method,
            f"{self.portal_url}/{path}",
            headers={"Accept": "application/json"},
            auth=auth,
            json=json,
            data=data,
        )
        transaction.commit()
        return response

    def code_step(self, otp, signature=None):
        if signature is None:
            signature = self.password_step()["signature"]
        return self.request(
            "POST",
            "@login",
            {"login": TEST_USER_NAME, "otp": otp, "signature": signature},
        )

    def wrong_codes(self, count=MAX_FAILURES):
        signature = self.password_step()["signature"]
        for i in range(count):
            response = self.code_step(f"{i:06d}", signature)
            # The last wrong code locks the user out.
            expected = 429 if i + 1 >= MAX_FAILURES else 401
            self.assertEqual(response.status_code, expected)

    def failures(self):
        storage = getattr(self.portal.acl_users[PLUGIN_ID], "_failed_codes", {})
        return storage.get(TEST_USER_ID)


class TestPasswordAndCode(AttackBase):
    """The password and the code are both needed, for every service."""

    def test_code_without_password(self):
        response = self.request(
            "POST",
            "@login",
            {"login": TEST_USER_NAME, "otp": pyotp.TOTP(self.secret).now()},
        )
        self.assertNotIn("token", response.json())

    def test_basic_auth_password_only(self):
        # Basic auth sends the password on each request, without a code.
        response = self.request(
            "GET", "@tfa", auth=(TEST_USER_NAME, TEST_USER_PASSWORD)
        )
        self.assertEqual(response.status_code, 401)

    def test_password_and_wrong_code(self):
        response = self.code_step("000000")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["error"]["type"], "Invalid code")

    def test_fake_signature_on_other_service(self):
        # The credentials in the JSON body are read for every service, not
        # only @login: a wrong code or signature must not leave the user
        # logged in by the password alone.
        for otp, signature in (
            ("000000", "x"),
            ("000000", self.password_step()["signature"]),
            (pyotp.TOTP(self.secret).now(), "x"),
            ("000000", None),
        ):
            body = {"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD}
            body["otp"] = otp
            if signature is not None:
                body["signature"] = signature
            response = self.request("POST", "@tfa/recovery-codes", body)
            self.assertEqual(response.status_code, 401, body)
            response = self.request("GET", f"@users/{TEST_USER_ID}", body)
            self.assertEqual(response.status_code, 401, body)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 0)

    def test_code_replay(self):
        code = pyotp.TOTP(self.secret).now()
        self.assertIn("token", self.code_step(code).json())
        self.assertEqual(self.code_step(code).status_code, 401)

    def test_remember_device_in_challenge(self):
        self.assertIs(self.password_step()["remember_device"], False)
        api.portal.set_registry_record("remember_device", True, interface=ITFASettings)
        transaction.commit()
        self.assertIs(self.password_step()["remember_device"], True)


class TestLockout(AttackBase):
    """A code has 6 digits: guessing it needs many tries."""

    def test_restapi_login(self):
        self.wrong_codes()
        response = self.code_step(pyotp.TOTP(self.secret).now())
        self.assertEqual(response.status_code, 429)
        self.assertNotIn("token", response.json())

    def test_recovery_code_locked_too(self):
        codes = generate_recovery_codes(TEST_USER_ID)
        transaction.commit()
        self.wrong_codes()
        self.assertEqual(self.code_step(codes[0]).status_code, 429)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 10)

    def test_lock_ends(self):
        self.wrong_codes()
        count, last = self.failures()
        self.portal.acl_users[PLUGIN_ID]._failed_codes[TEST_USER_ID] = (
            count,
            last - LOCK_TIME - 1,
        )
        transaction.commit()
        response = self.code_step(pyotp.TOTP(self.secret).now())
        self.assertIn("token", response.json())
        self.assertIsNone(self.failures())

    def test_good_code_resets_count(self):
        self.wrong_codes(MAX_FAILURES - 1)
        self.assertIn("token", self.code_step(pyotp.TOTP(self.secret).now()).json())
        self.assertIsNone(self.failures())

    def test_tfa_service(self):
        self.wrong_codes(MAX_FAILURES - 1)
        token = self.code_step(pyotp.TOTP(self.secret).now()).json()["token"]
        self.forget_used_codes()
        self.wrong_codes()
        response = requests.post(
            f"{self.portal_url}/@tfa/recovery-codes",
            headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
            json={"code": pyotp.TOTP(self.secret).now()},
        )
        self.assertEqual(response.status_code, 429)

    def test_classic_login(self):
        browser = self._anon_browser()
        self.login(browser)
        for i in range(MAX_FAILURES):
            browser.getControl(name="form.widgets.token").value = f"{i:06d}"
            browser.getControl(name="form.buttons.verify").click()
        browser.getControl(name="form.widgets.token").value = pyotp.TOTP(
            self.secret
        ).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("Too many wrong codes", browser.contents)
        self.assertNotIn("You are now logged in", browser.contents)


class TestClassicLogin(AttackBase):

    def test_login_event(self):
        # The code step finishes the login like the login form does: with
        # the logged-in event, which sets the login time.
        before = self._getMember(TEST_USER_NAME).getProperty("login_time")
        browser = self._anon_browser()
        self.login(browser)
        browser.getControl(name="form.widgets.token").value = pyotp.TOTP(
            self.secret
        ).now()
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("You are now logged in", browser.contents)
        transaction.begin()
        after = self._getMember(TEST_USER_NAME).getProperty("login_time")
        self.assertNotEqual(before, after)

    def test_unknown_login(self):
        browser = self._anon_browser()
        for login in ("nobody", TEST_USER_NAME):
            # Without a signature too.
            browser.open(f"{self.portal_url}/@@tfa?login={login}")
            browser.getControl(name="form.widgets.token").value = pyotp.TOTP(
                self.secret
            ).now()
            browser.getControl(name="form.buttons.verify").click()
            self.assertNotIn("You are now logged in", browser.contents)
        browser.open(f"{self.portal_url}/@@tfa?login=nobody")
        browser.getControl(name="form.widgets.token").value = "123456"
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn("This link is invalid or has expired", browser.contents)


class TestRememberedDevice(AttackBase):

    def test_cookie_survives_keyring_rotation(self):
        api.portal.set_registry_record("remember_device", True, interface=ITFASettings)
        transaction.commit()
        browser = self._anon_browser()
        self.login(browser)
        browser.getControl(name="form.widgets.token").value = pyotp.TOTP(
            self.secret
        ).now()
        browser.getControl(name="form.widgets.remember:list").value = ["selected"]
        browser.getControl(name="form.buttons.verify").click()
        self.assertIn(COOKIE_NAME, browser.cookies)

        # plone.protect rotates the keyring weekly, at a login.
        getUtility(IKeyManager)["_system"].rotate()
        transaction.commit()
        browser.open(f"{self.portal_url}/logout")
        self.login(browser)
        self.assertNotIn("@@tfa", browser.url)

        # Once the key is gone from the keyring, the cookie is not valid.
        for i in range(5):
            getUtility(IKeyManager)["_system"].rotate()
        transaction.commit()
        browser.open(f"{self.portal_url}/logout")
        self.login(browser)
        self.assertIn("@@tfa", browser.url)


class TestDeletedUser(AttackBase):

    def test_new_user_with_same_id(self):
        from pas.plugins.tfa.passkeys import _credentials
        from pas.plugins.tfa.passkeys import _user_index

        api.user.create(username="victim", email="victim@example.org")
        generate_recovery_codes("victim")
        _credentials(create=True)["credential"] = {"user_id": "victim"}
        _user_index(create=True)["victim"] = ("credential",)
        transaction.commit()

        with api.env.adopt_roles(["Manager"]):
            api.user.delete(username="victim")
        transaction.commit()
        self.assertEqual(count_recovery_codes("victim"), 0)
        self.assertNotIn("victim", _user_index())
        self.assertNotIn("credential", _credentials())

    def test_administrator_turns_off(self):
        generate_recovery_codes(TEST_USER_ID)
        transaction.commit()
        self.wrong_codes(2)
        response = self.request(
            "PATCH",
            f"@users/{TEST_USER_ID}",
            {"two_factor_authentication_enabled": False},
            auth=(SITE_OWNER_NAME, SITE_OWNER_PASSWORD),
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 0)
        self.assertIsNone(self.failures())


class TestBadInput(AttackBase):
    """Malformed requests get a 400 or 401, never a 500."""

    user = (TEST_USER_NAME, TEST_USER_PASSWORD)

    def setUp(self):
        super().setUp()
        # Basic auth works for a user without 2FA only.
        self.set_tfa(False, "")

    def assertStatus(self, response, status):
        self.assertEqual(response.status_code, status, response.text[:200])

    def test_json_not_an_object(self):
        for path in (
            "@tfa/verify",
            "@tfa/setup",
            "@tfa/disable",
            "@tfa/recovery-codes",
            "@passkeys/options",
            "@passkeys",
        ):
            for body in (["x"], "x", 1):
                response = self.request("POST", path, body, auth=self.user)
                self.assertStatus(response, 400)

    def test_invalid_json(self):
        response = requests.post(
            f"{self.portal_url}/@tfa/verify",
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            auth=self.user,
            data="{",
        )
        self.assertStatus(response, 400)

    def test_code_not_a_string(self):
        self.request("POST", "@tfa/setup", auth=self.user)
        for code in ([1], {"a": 1}, 123456, None, True):
            response = self.request(
                "POST", "@tfa/verify", {"code": code}, auth=self.user
            )
            self.assertStatus(response, 400)
        # Five wrong codes: the user is locked out now.
        self.assertTrue(self.failures())
        reset_failures(TEST_USER_ID)
        self.set_tfa(True, self.secret)
        for code in ([1], {"a": 1}, None, True):
            self.assertStatus(self.code_step(code), 401)

    def test_login_values_not_strings(self):
        self.set_tfa(True, self.secret)
        signature = self.password_step()["signature"]
        for body in (
            {"login": [TEST_USER_NAME], "otp": "000000", "signature": signature},
            {"login": TEST_USER_NAME, "otp": "000000", "signature": [signature]},
            {"login": TEST_USER_NAME, "otp": "000000", "signature": {"a": 1}},
        ):
            response = self.request("POST", "@login", body)
            self.assertIn(response.status_code, (400, 401), body)

    def test_passkey_password_not_a_string(self):
        for password in ([TEST_USER_PASSWORD], 1, None):
            response = self.request(
                "POST", "@passkeys/options", {"password": password}, auth=self.user
            )
            self.assertStatus(response, 401)

    def test_bad_passkey_registration(self):
        response = self.request(
            "POST",
            "@passkeys/options",
            {"password": TEST_USER_PASSWORD},
            auth=self.user,
        )
        challenge = response.json()["challenge"]
        for credential in ({"id": 1, "rawId": [], "response": 5}, "x", [1], {}):
            response = self.request(
                "POST",
                "@passkeys",
                {"credential": credential, "challenge": challenge, "name": ["x"]},
                auth=self.user,
            )
            self.assertStatus(response, 400)

    def test_bad_passkey_login(self):
        for credential in ({"id": 1, "rawId": [], "response": 5}, "x", [1], {}):
            challenge = self.request("POST", "@passkey-login/options").json()[
                "challenge"
            ]
            response = self.request(
                "POST",
                "@passkey-login",
                {"credential": credential, "challenge": challenge},
            )
            self.assertIn(response.status_code, (400, 401), response.text[:200])

    def test_users_patch_bad_secret(self):
        self.set_tfa(False, "")
        response = self.request(
            "PATCH",
            f"@users/{TEST_USER_ID}",
            {
                "two_factor_authentication_enabled": True,
                "two_factor_authentication_secret": "!!!",
                "two_factor_authentication_otp": "123456",
            },
            auth=self.user,
        )
        self.assertStatus(response, 400)


class TestOtpauthUri(unittest.TestCase):

    def test_values_encoded(self):
        # A user id with URL syntax must not add or change parameters.
        uri = provisioning_uri("a b&issuer=evil", "example.org", "JBSWY3DPEHPK3PXP")
        query = parse_qs(urlparse(uri).query)
        self.assertEqual(query["issuer"], ["example.org"])
        self.assertEqual(query["secret"], ["JBSWY3DPEHPK3PXP"])
