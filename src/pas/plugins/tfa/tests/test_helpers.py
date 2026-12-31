from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING  # noqa: E501
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID

import base64
import unittest


class TestIntegrationHelpers(unittest.TestCase):
    """Test that pas.plugins.tfa is properly installed."""

    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def setUp(self):
        """Custom shared utility setup for tests."""
        self.portal = self.layer["portal"]
        self.request = self.layer["request"]
        setRoles(self.portal, TEST_USER_ID, ["Member"])
        self.portal.acl_users.userFolderAddUser("user1", "secret", ["Member"], [])

    def test_sign_url(self):

        from pas.plugins.tfa.helpers import sign_url

        login = "user1"
        secret_key = "secret"
        signed_url = sign_url(login, secret_key, lifetime=10, url="")
        self.assertTrue(signed_url.startswith("?login=user1&"))

        signed_url = sign_url(login, secret_key, lifetime=None, url="")
        self.assertTrue(signed_url.startswith("?login=user1&"))

    def test_sign_data(self):
        from pas.plugins.tfa.helpers import sign_data

        import hashlib
        import hmac

        signature1 = sign_data(
            secret_key="tmp-123",
            name="john doe",
        )

        signature2 = hmac.new(b"tmp-123", b"name=john doe", hashlib.sha256).hexdigest()

        self.assertEqual(signature1, signature2)

    def test_sign_user_data(self):

        from pas.plugins.tfa.helpers import sign_user_data

        url = sign_user_data(request=None, user=None)
        self.assertIn("@@tfa", url)
        self.assertIn(TEST_USER_ID, url)

    def test_extract_ip_address_from_request(self):
        from pas.plugins.tfa.helpers import extract_ip_address_from_request

        # inject a IP
        remote_ip = "10.10.10.11"
        self.request.environ.update({"REMOTE_ADDR": remote_ip})

        # extract with request as parameter
        ip = extract_ip_address_from_request(self.request)
        self.assertEqual(ip, remote_ip)

        # extract without request as parameter
        ip = extract_ip_address_from_request()
        self.assertEqual(ip, remote_ip)

        # inject a proxy IP
        proxy_ips = "10.10.10.9, 10.10.10.10"
        self.request.environ.update({"HTTP_X_FORWARDED_FOR": proxy_ips})
        ip = extract_ip_address_from_request(self.request)
        self.assertEqual(ip, "10.10.10.9")

    def test_get_domain_name(self):
        from pas.plugins.tfa.helpers import get_domain_name

        domain = get_domain_name(self.request)
        self.assertEqual(domain, "nohost")

    def test_qr_code_generation(self):
        from pas.plugins.tfa.helpers import get_barcode_image

        # that's the plone user
        testuser = self.portal.acl_users.getUser("user1")

        # that's the memberdata object
        # member = self.portal.portal_membership.getMemberById(testuser.getId())

        # use a dummy domain
        domain = "dummy-host.local"

        # use a dummy secret, in base32 like a real one
        secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

        base64_image = get_barcode_image(
            testuser.getId(),
            domain,
            secret,
        )
        # The exact image bytes differ between qrcode releases,
        # so check that we get a base64 encoded PNG image.
        png = base64.b64decode(base64_image)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_get_secret_key(self):
        from pas.plugins.tfa.helpers import get_secret_key

        key = get_secret_key()
        self.assertIsNotNone(key)

    def test_get_secret_key_setup(self):
        from pas.plugins.tfa.helpers import get_secret_key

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

    def test_checks_write_nothing(self):
        # A code from the new secret of a setup doesn't log in, and checking
        # it doesn't confirm the secret: only account.confirm_setup does.
        from pas.plugins.tfa.helpers import validate_token

        import pyotp

        member = self.portal.portal_membership.getMemberById("user1")
        secret = pyotp.random_base32()
        member.setMemberProperties(
            mapping={"two_factor_authentication_new_secret": secret}
        )
        self.assertFalse(validate_token(pyotp.TOTP(secret).now(), user=member))
        self.assertEqual(member.getProperty("two_factor_authentication_secret"), "")
        self.assertEqual(
            member.getProperty("two_factor_authentication_new_secret"), secret
        )

    def test_validate_token(self):
        from pas.plugins.tfa.helpers import validate_token

        # no user as parameter and an invalid token
        result = validate_token(123)
        self.assertFalse(result)
