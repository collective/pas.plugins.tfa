from pas.plugins.tfa.tests.base import FunctionalBase
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID
from plone.app.testing import TEST_USER_NAME
from plone.app.testing import TEST_USER_PASSWORD

import transaction


class ServiceEndpointLoginFunctionalTest(FunctionalBase):

    def setUp(self):
        self.portal = self.layer["portal"]
        setRoles(self.portal, TEST_USER_ID, ["Member"])

    def test_login_without_2FA(self):
        import requests

        # login without "2FA"
        response = requests.post(
            f"{self.portal.absolute_url()}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        transaction.commit()

        self.assertIn("token", response.text)

    def test_login_with_2FA(self):
        import json
        import pyotp
        import requests

        member = self._getMember(TEST_USER_NAME)

        # enable 2fa
        member.setMemberProperties(mapping={"two_factor_authentication_enabled": True})

        transaction.commit()

        # login
        response = requests.post(
            f"{self.portal.absolute_url()}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        transaction.commit()

        data = json.loads(response.text)
        self.assertIn("action", data.keys())
        self.assertIn("login", data.keys())
        self.assertIn("qr_code", data.keys())
        self.assertIn("type", data.keys())
        self.assertIn("add", data.get("action"))
        self.assertIn(TEST_USER_ID, data.get("login"))
        self.assertIn("otpauth://", data.get("qr_code"))
        self.assertIn("totp", data.get("type"))

        # extract the secret
        data = json.loads(response.text)
        secret = self._extract_secret(data.get("qr_code"))
        signature = data.get("signature")

        # get the current otp token
        otp = pyotp.TOTP(secret).now()

        # login with 2FA
        response = requests.post(
            f"{self.portal.absolute_url()}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "otp": otp, "signature": signature},
        )
        transaction.commit()
        self.assertIn("token", response.text)

    def test_login_with_otp_needs_signature(self):
        import json
        import pyotp
        import requests

        member = self._getMember(TEST_USER_NAME)
        member.setMemberProperties(mapping={"two_factor_authentication_enabled": True})
        transaction.commit()

        # password step: get the secret and the signature
        response = requests.post(
            f"{self.portal.absolute_url()}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        transaction.commit()
        data = json.loads(response.text)
        secret = self._extract_secret(data.get("qr_code"))
        self.assertIn("signature=", data.get("signature"))

        # A valid code alone does not log in, without the password step.
        for extra in ({}, {"signature": "?login=x&valid_until=9999999999&signature=x"}):
            response = requests.post(
                f"{self.portal.absolute_url()}/@login",
                headers={"Accept": "application/json"},
                json={
                    "login": TEST_USER_NAME,
                    "otp": pyotp.TOTP(secret).now(),
                    **extra,
                },
            )
            transaction.commit()
            self.assertNotIn("token", response.text)

        # A valid code alone does not authenticate any other request either.
        response = requests.post(
            f"{self.portal.absolute_url()}/@@personal-information",
            json={"login": TEST_USER_NAME, "otp": pyotp.TOTP(secret).now()},
            allow_redirects=False,
        )
        self.assertNotEqual(200, response.status_code)

    def test_challenge_keys(self):
        # Volto reads these keys (volto-mfa Login.jsx): keep them exactly.
        import pyotp
        import requests

        keys = {"type", "action", "login", "qr_code", "signature", "remember_device"}
        member = self._getMember(TEST_USER_NAME)
        member.setMemberProperties(mapping={"two_factor_authentication_enabled": True})
        transaction.commit()
        for action in ("add", "challenge"):
            response = requests.post(
                f"{self.portal.absolute_url()}/@login",
                headers={"Accept": "application/json"},
                json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
            )
            transaction.commit()
            data = response.json()
            self.assertEqual(set(data), keys)
            self.assertEqual(data["action"], action)
            self.assertEqual(data["remember_device"], False)
            if action == "add":
                self.assertTrue(data["qr_code"].startswith("otpauth://"))
                # Set up 2FA, so the next password step asks for a code.
                member.setMemberProperties(
                    mapping={"two_factor_authentication_secret": pyotp.random_base32()}
                )
                transaction.commit()
            else:
                self.assertIsNone(data["qr_code"])

    def test_code_login_logs_in(self):
        # Logging in with a code sets the login time and fires the
        # logged-in event, as a login with only a password does.
        from DateTime import DateTime
        from Products.PlonePAS.interfaces.events import IUserLoggedInEvent
        from zope.component import getGlobalSiteManager

        import pyotp
        import requests

        events = []
        gsm = getGlobalSiteManager()
        gsm.registerHandler(events.append, (IUserLoggedInEvent,))
        self.addCleanup(gsm.unregisterHandler, events.append, (IUserLoggedInEvent,))

        secret = pyotp.random_base32()
        member = self._getMember(TEST_USER_NAME)
        member.setMemberProperties(
            mapping={
                "two_factor_authentication_enabled": True,
                "two_factor_authentication_secret": secret,
            }
        )
        transaction.commit()
        start = DateTime()

        response = requests.post(
            f"{self.portal.absolute_url()}/@login",
            headers={"Accept": "application/json"},
            json={"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
        )
        transaction.commit()
        signature = response.json()["signature"]
        self.assertEqual(events, [])

        response = requests.post(
            f"{self.portal.absolute_url()}/@login",
            headers={"Accept": "application/json"},
            json={
                "login": TEST_USER_NAME,
                "otp": pyotp.TOTP(secret).now(),
                "signature": signature,
            },
        )
        transaction.commit()
        self.assertIn("token", response.json())
        self.assertEqual([event.object.getId() for event in events], [TEST_USER_ID])
        login_time = self._getMember(TEST_USER_NAME).getProperty("login_time")
        self.assertGreaterEqual(login_time, start - 1 / 86400)
