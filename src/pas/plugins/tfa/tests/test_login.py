from pas.plugins.tfa.interfaces import ITFASettings
from pas.plugins.tfa.login import begin_second_factor
from pas.plugins.tfa.login import CODE
from pas.plugins.tfa.login import complete_second_factor
from pas.plugins.tfa.login import INVALID_CODE
from pas.plugins.tfa.login import INVALID_LINK
from pas.plugins.tfa.login import LOCKED
from pas.plugins.tfa.login import SETUP
from pas.plugins.tfa.properties import NEW_SECRET
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.remember import COOKIE_NAME
from pas.plugins.tfa.signing import sign_user_data
from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING
from pas.plugins.tfa.throttle import MAX_FAILURES
from plone import api
from plone.app.testing import TEST_USER_ID
from urllib.parse import parse_qsl

import pyotp
import unittest


class TestLogin(unittest.TestCase):
    """The second factor without a browser: login.py."""

    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def setUp(self):
        self.request = self.layer["request"]
        self.user = api.user.get(userid=TEST_USER_ID)

    def set_tfa(self):
        secret = pyotp.random_base32()
        self.user.setMemberProperties(
            mapping={
                "two_factor_authentication_enabled": True,
                "two_factor_authentication_secret": secret,
            }
        )
        return secret

    def signed(self, user=None):
        """The signature of the password step, as sent back with the code."""
        url = sign_user_data(request=self.request, user=user or self.user, url="")
        return dict(parse_qsl(url.lstrip("?")))

    def complete(self, code, signed=None, **kwargs):
        return complete_second_factor(
            self.user,
            self.signed() if signed is None else signed,
            code,
            request=self.request,
            **kwargs,
        )

    def test_begin_setup(self):
        challenge = begin_second_factor(self.user)
        self.assertEqual(challenge.kind, SETUP)
        self.assertEqual(challenge.secret, self.user.getProperty(NEW_SECRET))
        # Each password step makes a new secret.
        self.assertNotEqual(begin_second_factor(self.user).secret, challenge.secret)

    def test_begin_code(self):
        self.set_tfa()
        challenge = begin_second_factor(self.user)
        self.assertEqual(challenge.kind, CODE)
        self.assertIsNone(challenge.secret)

    def test_complete_setup(self):
        secret = begin_second_factor(self.user).secret
        outcome = self.complete(pyotp.TOTP(secret).now())
        self.assertTrue(outcome.ok)
        self.assertTrue(outcome.setup_completed)
        self.assertEqual(len(outcome.recovery_codes), 10)
        self.assertTrue(self.user.getProperty("two_factor_authentication_enabled"))
        self.assertEqual(
            self.user.getProperty("two_factor_authentication_secret"), secret
        )

    def test_complete_code(self):
        secret = self.set_tfa()
        outcome = self.complete(pyotp.TOTP(secret).now())
        self.assertTrue(outcome.ok)
        self.assertFalse(outcome.setup_completed)
        self.assertFalse(outcome.used_recovery)
        self.assertIsNone(outcome.recovery_codes)

    def test_complete_recovery_code(self):
        self.set_tfa()
        code = generate_recovery_codes(TEST_USER_ID)[0]
        outcome = self.complete(code)
        self.assertTrue(outcome.ok)
        self.assertTrue(outcome.used_recovery)

    def test_needs_signature(self):
        secret = self.set_tfa()
        code = pyotp.TOTP(secret).now()
        other = api.user.create(email="other@example.com", username="other")
        for signed in (
            {},
            {"login": TEST_USER_ID, "valid_until": "9999999999", "signature": "x"},
            # The signature of another user's password step.
            self.signed(other),
        ):
            self.assertEqual(self.complete(code, signed).error, INVALID_LINK)

    def test_wrong_code_and_lock(self):
        self.set_tfa()
        self.assertEqual(self.complete("000000").error, INVALID_CODE)
        for _i in range(MAX_FAILURES):
            outcome = self.complete("000000")
        self.assertEqual(outcome.error, LOCKED)

    def test_remember(self):
        secret = self.set_tfa()
        api.portal.set_registry_record("remember_device", True, interface=ITFASettings)
        self.assertTrue(self.complete(pyotp.TOTP(secret).now(), remember=True).ok)
        self.assertIn(COOKIE_NAME, self.request.response.cookies)
