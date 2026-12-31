from datetime import datetime
from datetime import timedelta
from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING  # noqa: E501
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID

import base64
import pyotp
import unittest


class TestTotp(unittest.TestCase):
    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def setUp(self):
        self.portal = self.layer["portal"]
        setRoles(self.portal, TEST_USER_ID, ["Member"])
        self.portal.acl_users.userFolderAddUser("user1", "secret", ["Member"], [])

    def test_verify(self):
        from pas.plugins.tfa.totp import verify

        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        now = datetime(2026, 1, 1, 12, 0, 10)
        code = totp.at(now)
        # The time step of the code, from the same moment as the check.
        self.assertEqual(verify(secret, code, now), totp.timecode(now))
        self.assertIsNone(verify(secret, code, now + timedelta(seconds=30)))
        self.assertIsNone(verify(secret, ["x"], now))
        self.assertIsNone(verify("not base32!", code, now))

    def test_get_domain_name(self):
        from pas.plugins.tfa.totp import get_domain_name

        self.assertEqual(get_domain_name(), "nohost")

    def test_qr_code_generation(self):
        from pas.plugins.tfa.totp import get_barcode_image

        base64_image = get_barcode_image(
            "user1", "dummy-host.local", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        )
        # The exact image bytes differ between qrcode releases,
        # so check that we get a base64 encoded PNG image.
        png = base64.b64decode(base64_image)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_checks_write_nothing(self):
        # A code from the new secret of a setup doesn't log in, and checking
        # it doesn't confirm the secret: only account.confirm_setup does.
        from pas.plugins.tfa.totp import validate_token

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
        from pas.plugins.tfa.totp import validate_token

        # no user as parameter and an invalid token
        self.assertFalse(validate_token(123))
