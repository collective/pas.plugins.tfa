from pas.plugins.tfa.account import remove_tfa
from pas.plugins.tfa.account import turn_off
from pas.plugins.tfa.passkeys import list_passkeys
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.storage import get_tree
from pas.plugins.tfa.storage import PASSKEY_USERS
from pas.plugins.tfa.storage import PASSKEYS
from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING
from pas.plugins.tfa.throttle import is_locked
from pas.plugins.tfa.throttle import MAX_FAILURES
from pas.plugins.tfa.throttle import record_failure
from plone import api
from plone.app.testing import TEST_USER_ID

import pyotp
import unittest


class TestRemoveTFA(unittest.TestCase):
    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def setUp(self):
        self.secret = pyotp.random_base32()
        self.user = api.user.get(userid=TEST_USER_ID)
        self.user.setMemberProperties(
            mapping={
                "two_factor_authentication_enabled": True,
                "two_factor_authentication_secret": self.secret,
                "two_factor_authentication_new_secret": pyotp.random_base32(),
            }
        )
        generate_recovery_codes(TEST_USER_ID)
        get_tree(PASSKEYS)["cred"] = {
            "user_id": TEST_USER_ID,
            "name": "MacBook",
            "created": "2026-12-31T00:00:00",
            "last_used": None,
        }
        get_tree(PASSKEY_USERS)[TEST_USER_ID] = ("cred",)

    def assertTFARemoved(self):
        self.assertFalse(self.user.getProperty("two_factor_authentication_enabled"))
        self.assertEqual(self.user.getProperty("two_factor_authentication_secret"), "")
        self.assertEqual(
            self.user.getProperty("two_factor_authentication_new_secret"), ""
        )
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 0)

    def test_remove_tfa(self):
        for _i in range(MAX_FAILURES):
            record_failure(TEST_USER_ID)
        remove_tfa(self.user)
        self.assertTFARemoved()
        self.assertEqual(list_passkeys(TEST_USER_ID), [])
        self.assertFalse(is_locked(TEST_USER_ID))

    def test_remove_tfa_keeps_passkeys(self):
        remove_tfa(self.user, passkeys=False)
        self.assertTFARemoved()
        self.assertEqual(len(list_passkeys(TEST_USER_ID)), 1)

    def test_turn_off_keeps_passkeys(self):
        self.assertTrue(turn_off(self.user, pyotp.TOTP(self.secret).now()))
        self.assertTFARemoved()
        self.assertEqual(len(list_passkeys(TEST_USER_ID)), 1)
