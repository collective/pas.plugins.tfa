from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING  # noqa: E501
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID

import unittest


class TestSigning(unittest.TestCase):
    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def setUp(self):
        self.portal = self.layer["portal"]
        self.request = self.layer["request"]
        setRoles(self.portal, TEST_USER_ID, ["Member"])
        self.portal.acl_users.userFolderAddUser("user1", "secret", ["Member"], [])

    def test_sign_url(self):
        from pas.plugins.tfa.signing import sign_url

        login = "user1"
        secret_key = "secret"
        signed_url = sign_url(login, secret_key, lifetime=10, url="")
        self.assertTrue(signed_url.startswith("?login=user1&"))

        signed_url = sign_url(login, secret_key, lifetime=None, url="")
        self.assertTrue(signed_url.startswith("?login=user1&"))

    def test_sign_data(self):
        from pas.plugins.tfa.signing import sign_data

        import hashlib
        import hmac

        signature1 = sign_data(
            secret_key="tmp-123",
            name="john doe",
        )

        signature2 = hmac.new(b"tmp-123", b"name=john doe", hashlib.sha256).hexdigest()

        self.assertEqual(signature1, signature2)

    def test_sign_user_data(self):
        from pas.plugins.tfa.signing import sign_user_data

        url = sign_user_data(request=None, user=None)
        self.assertIn("@@tfa", url)
        self.assertIn(TEST_USER_ID, url)

    def test_get_secret_key(self):
        from pas.plugins.tfa.signing import get_secret_key

        key = get_secret_key()
        self.assertIsNotNone(key)

    def test_get_secret_key_setup(self):
        from pas.plugins.tfa.signing import get_secret_key

        # that's the memberdata object
        member = self.portal.portal_membership.getMemberById("user1")
        member.setMemberProperties(
            mapping={
                "two_factor_authentication_secret": "1953",
                "two_factor_authentication_new_secret": "2001",
            }
        )
        # During a setup, the signature uses the new secret.
        self.assertTrue(get_secret_key(user=member).startswith("2001"))
        # With 2FA, it uses the confirmed one, also during a reset.
        member.setMemberProperties(mapping={"two_factor_authentication_enabled": True})
        self.assertTrue(get_secret_key(user=member).startswith("1953"))
