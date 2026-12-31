from pas.plugins.tfa.interfaces import ITFASettings
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.remember import COOKIE_NAME
from pas.plugins.tfa.tests.test_setup_view import SetupBase
from plone import api
from plone.app.testing import SITE_OWNER_NAME
from plone.app.testing import SITE_OWNER_PASSWORD
from plone.app.testing import TEST_USER_ID
from plone.app.testing import TEST_USER_NAME
from plone.app.testing import TEST_USER_PASSWORD

import pyotp
import requests
import transaction


class BearerAuth(requests.auth.AuthBase):
    def __init__(self, token):
        self.token = token

    def __call__(self, request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        return request


class TestTFAService(SetupBase):

    def api(self, method, path, json=None, auth=(TEST_USER_NAME, TEST_USER_PASSWORD)):
        response = requests.request(
            method,
            f"{self.portal_url}/{path}",
            headers={"Accept": "application/json"},
            auth=auth,
            json=json,
        )
        transaction.commit()
        return response

    def test_anonymous(self):
        self.assertEqual(self.api("GET", "@tfa", auth=None).status_code, 401)

    def test_status(self):
        data = self.api("GET", "@tfa").json()
        self.assertEqual(data["enabled"], False)
        self.assertEqual(data["required"], False)
        self.assertEqual(data["recovery_codes_left"], 0)
        self.assertEqual(data["remember_device"], False)

    def test_set_up_and_turn_off(self):
        data = self.api("POST", "@tfa/setup").json()
        self.assertTrue(data["qr_code"].startswith("otpauth://totp/"))
        secret = data["secret"]
        self.assertEqual(self.stored(), (False, ""))
        self.assertEqual(self.pending(), secret)

        response = self.api("POST", "@tfa/verify", {"code": "000000"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.stored(), (False, ""))
        self.assertEqual(self.pending(), secret)

        response = self.api("POST", "@tfa/verify", {"code": pyotp.TOTP(secret).now()})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["recovery_codes"]), 10)
        self.assertEqual(self.stored(), (True, secret))

    def token(self, secret):
        """A JWT token after the code step, as Volto has it."""
        signature = self.password_step()["signature"]
        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            json={
                "login": TEST_USER_NAME,
                "otp": pyotp.TOTP(secret).now(),
                "signature": signature,
            },
        )
        transaction.commit()
        token = response.json()["token"]
        # The test goes on with a code of the same time step.
        self.forget_used_codes()
        return BearerAuth(token)

    def test_turn_off(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        auth = self.token(secret)
        self.assertEqual(self.api("GET", "@tfa", auth=auth).json()["enabled"], True)
        response = self.api("POST", "@tfa/disable", {"code": "000000"}, auth=auth)
        self.assertEqual(response.status_code, 400)
        code = pyotp.TOTP(secret).now()
        response = self.api("POST", "@tfa/disable", {"code": code}, auth=auth)
        self.assertEqual(response.status_code, 204)
        self.assertEqual(self.stored(), (False, ""))

    def test_required_cannot_turn_off(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        self.set_policy("required")
        auth = self.token(secret)
        code = pyotp.TOTP(secret).now()
        response = self.api("POST", "@tfa/disable", {"code": code}, auth=auth)
        self.assertEqual(response.status_code, 403)

    def test_required_reset(self):
        old = pyotp.random_base32()
        self.set_tfa(True, old)
        self.set_policy("required")
        auth = self.token(old)
        response = self.api("POST", "@tfa/setup", {"code": "000000"}, auth=auth)
        self.assertEqual(response.status_code, 400)
        code = pyotp.TOTP(old).now()
        response = self.api("POST", "@tfa/setup", {"code": code}, auth=auth)
        new = response.json()["secret"]
        self.assertNotEqual(new, old)
        self.assertEqual(self.stored(), (True, old))

        code = pyotp.TOTP(new).now()
        response = self.api("POST", "@tfa/verify", {"code": code}, auth=auth)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["recovery_codes"]), 10)
        self.assertEqual(self.stored(), (True, new))

    def test_optional_no_reset(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        auth = self.token(secret)
        response = self.api("POST", "@tfa/setup", auth=auth)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.stored(), (True, secret))

    def test_new_recovery_codes(self):
        self.assertEqual(self.api("POST", "@tfa/recovery-codes").status_code, 400)
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        auth = self.token(secret)
        # A token alone is not enough: a code is needed.
        response = self.api("POST", "@tfa/recovery-codes", auth=auth)
        self.assertEqual(response.status_code, 400)
        response = self.api(
            "POST",
            "@tfa/recovery-codes",
            {"code": pyotp.TOTP(secret).now()},
            auth=auth,
        )
        self.assertEqual(len(response.json()["recovery_codes"]), 10)

    def test_unknown_action(self):
        self.assertEqual(self.api("POST", "@tfa/other").status_code, 404)

    def test_controlpanel(self):
        owner = (SITE_OWNER_NAME, SITE_OWNER_PASSWORD)
        response = self.api("GET", "@controlpanels/tfa-settings", auth=owner)
        self.assertEqual(response.status_code, 200)
        self.assertIn("policy", response.json()["schema"]["properties"])
        response = self.api(
            "PATCH",
            "@controlpanels/tfa-settings",
            {"policy": "required", "remember_device": True},
            auth=owner,
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(
            api.portal.get_registry_record("policy", interface=ITFASettings),
            "required",
        )


class TestLoginService(SetupBase):

    def login(self, **data):
        if "otp" in data and "signature" not in data:
            # The code step needs the signature of a password step.
            data["signature"] = self.password_step()["signature"]
        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, **data},
        )
        transaction.commit()
        return response

    def test_recovery_codes_after_setup(self):
        self.set_policy("required")
        data = self.login(password=TEST_USER_PASSWORD).json()
        secret = self._extract_secret(data["qr_code"])
        data = self.login(
            otp=pyotp.TOTP(secret).now(), signature=data["signature"]
        ).json()
        self.assertIn("token", data)
        self.assertEqual(len(data["recovery_codes"]), 10)
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 10)

    def test_no_recovery_codes_after_normal_login(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        data = self.login(otp=pyotp.TOTP(secret).now()).json()
        self.assertIn("token", data)
        self.assertNotIn("recovery_codes", data)

    def test_remember(self):
        api.portal.set_registry_record("remember_device", True, interface=ITFASettings)
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        response = self.login(otp=pyotp.TOTP(secret).now(), remember=True)
        self.assertIn(COOKIE_NAME, response.cookies)

        # The next login on this device needs only the password.
        response = requests.post(
            f"{self.portal_url}/@login",
            headers={"Accept": "application/json"},
            cookies={COOKIE_NAME: response.cookies[COOKIE_NAME]},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        self.assertIn("token", response.json())

    def test_remember_not_allowed(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        response = self.login(otp=pyotp.TOTP(secret).now(), remember=True)
        self.assertNotIn(COOKIE_NAME, response.cookies)


class TestProfile(SetupBase):
    """``PATCH @users`` and ``@userschema``, as Volto's profile form uses them."""

    api = TestTFAService.api
    token = TestTFAService.token

    def patch(self, data, auth=None, userid=TEST_USER_ID):
        return self.api("PATCH", f"@users/{userid}", data, auth=auth)

    def test_profile_without_2fa_fields(self):
        response = self.api("GET", "@userschema")
        self.assertNotIn(
            "two_factor_authentication_enabled", response.json()["properties"]
        )
        fields = response.json()["fieldsets"][0]["fields"]
        self.assertNotIn("two_factor_authentication_enabled", fields)

    def test_admin_sees_2fa_field(self):
        response = self.api(
            "GET", "@userschema", auth=(SITE_OWNER_NAME, SITE_OWNER_PASSWORD)
        )
        properties = response.json()["properties"]
        self.assertIn("two_factor_authentication_enabled", properties)
        self.assertNotIn("two_factor_authentication_secret", properties)

    def test_admin_does_not_get_key(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        admin = (SITE_OWNER_NAME, SITE_OWNER_PASSWORD)
        user = self.api("GET", f"@users/{TEST_USER_ID}", auth=admin).json()
        self.assertEqual(user["two_factor_authentication_enabled"], True)
        self.assertNotIn("two_factor_authentication_secret", user)
        response = self.api("GET", "@users", auth=admin)
        self.assertNotIn(secret, response.text)

    def test_save_profile(self):
        auth = (TEST_USER_NAME, TEST_USER_PASSWORD)
        response = self.patch({"fullname": "Jane"}, auth)
        self.assertEqual(response.status_code, 204)
        # An unchanged value, as a profile form sends it back.
        response = self.patch(
            {"fullname": "Jane Doe", "two_factor_authentication_enabled": False},
            auth,
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(api.user.get(TEST_USER_ID).getProperty("fullname"), "Jane Doe")

    def test_turn_on_without_code(self):
        response = self.patch(
            {"two_factor_authentication_enabled": True},
            (TEST_USER_NAME, TEST_USER_PASSWORD),
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.stored(), (False, ""))

    def test_turn_off_without_code(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        auth = self.token(secret)
        response = self.patch({"two_factor_authentication_enabled": False}, auth)
        self.assertEqual(response.status_code, 400)
        response = self.patch({"two_factor_authentication_secret": "OTHER"}, auth)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.stored(), (True, secret))

    def test_replace_key_needs_reset(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        auth = self.token(secret)
        other = pyotp.random_base32()
        response = self.patch(
            {
                "two_factor_authentication_enabled": True,
                "two_factor_authentication_secret": other,
                "two_factor_authentication_otp": pyotp.TOTP(other).now(),
            },
            auth,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.stored(), (True, secret))

    def test_admin_turns_off(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        generate_recovery_codes(TEST_USER_ID)
        transaction.commit()
        response = self.patch(
            {"two_factor_authentication_enabled": False},
            (SITE_OWNER_NAME, SITE_OWNER_PASSWORD),
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(self.stored(), (False, ""))
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 0)

    def test_other_user_cannot_turn_off(self):
        secret = pyotp.random_base32()
        self.set_tfa(True, secret)
        generate_recovery_codes(TEST_USER_ID)
        api.user.create(
            email="x@example.org", username="other", password="other-pw-2026"
        )
        transaction.commit()
        response = self.patch(
            {"two_factor_authentication_enabled": False}, ("other", "other-pw-2026")
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.stored(), (True, secret))
        self.assertEqual(count_recovery_codes(TEST_USER_ID), 10)
