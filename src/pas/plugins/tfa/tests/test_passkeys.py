from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from pas.plugins.tfa.tests.test_service_tfa import BearerAuth
from pas.plugins.tfa.tests.test_setup_view import SetupBase
from plone.app.testing import TEST_USER_NAME
from plone.app.testing import TEST_USER_PASSWORD
from urllib.parse import urlparse
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers import bytes_to_base64url

import cbor2
import hashlib
import json
import os
import pyotp
import requests
import transaction


class SoftAuthenticator:
    """A passkey on a device, as Touch ID: it checks the user, and its
    signature counter stays 0."""

    def __init__(self, origin):
        self.origin = origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(16)
        self.user_handle = None

    def _client_data(self, type, challenge):
        return json.dumps(
            {"type": type, "challenge": challenge, "origin": self.origin}
        ).encode()

    def _cose_key(self):
        numbers = self.key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    def create(self, options):
        self.user_handle = options["user"]["id"]
        auth_data = (
            hashlib.sha256(options["rp"]["id"].encode()).digest()
            + bytes([0x01 | 0x04 | 0x40])
            + (0).to_bytes(4, "big")
            + bytes(16)
            + len(self.credential_id).to_bytes(2, "big")
            + self.credential_id
            + self._cose_key()
        )
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        credential_id = bytes_to_base64url(self.credential_id)
        client_data = self._client_data("webauthn.create", options["challenge"])
        return {
            "id": credential_id,
            "rawId": credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "attestationObject": bytes_to_base64url(attestation),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
        }

    def get(self, options, user_verified=True):
        flags = 0x01 | (0x04 if user_verified else 0)
        auth_data = (
            hashlib.sha256(options["rpId"].encode()).digest()
            + bytes([flags])
            + (0).to_bytes(4, "big")
        )
        client_data = self._client_data("webauthn.get", options["challenge"])
        signature = self.key.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
        credential_id = bytes_to_base64url(self.credential_id)
        return {
            "id": credential_id,
            "rawId": credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "authenticatorData": bytes_to_base64url(auth_data),
                "signature": bytes_to_base64url(signature),
                "userHandle": self.user_handle,
            },
            "clientExtensionResults": {},
        }


class TestPasskeys(SetupBase):
    def setUp(self):
        super().setUp()
        parsed = urlparse(self.portal_url)
        self.authenticator = SoftAuthenticator(f"{parsed.scheme}://{parsed.netloc}")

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

    def add_passkey(self, name="MacBook"):
        response = self.api(
            "POST", "@passkeys/options", {"password": TEST_USER_PASSWORD}
        )
        self.assertEqual(response.status_code, 200)
        data = response.json()
        credential = self.authenticator.create(data["options"])
        return self.api(
            "POST",
            "@passkeys",
            {"credential": credential, "challenge": data["challenge"], "name": name},
        )

    def login_options(self):
        return self.api("POST", "@passkey-login/options", auth=None).json()

    def login(self, data, credential):
        return self.api(
            "POST",
            "@passkey-login",
            {"credential": credential, "challenge": data["challenge"]},
            auth=None,
        )

    def test_add_needs_password(self):
        response = self.api("POST", "@passkeys/options", {"password": "wrong"})
        self.assertEqual(response.status_code, 401)
        response = self.api("POST", "@passkeys/options", {})
        self.assertEqual(response.status_code, 401)

    def test_anonymous_cant_add(self):
        response = self.api(
            "POST", "@passkeys/options", {"password": TEST_USER_PASSWORD}, auth=None
        )
        self.assertEqual(response.status_code, 401)

    def test_registration_options(self):
        response = self.api(
            "POST", "@passkeys/options", {"password": TEST_USER_PASSWORD}
        )
        options = response.json()["options"]
        self.assertEqual(options["rp"]["id"], "localhost")
        self.assertEqual(options["user"]["name"], TEST_USER_NAME)
        # Not the user id: an opaque hash of it.
        self.assertEqual(len(base64url_to_bytes(options["user"]["id"])), 32)
        self.assertEqual(options["authenticatorSelection"]["residentKey"], "required")
        self.assertEqual(
            options["authenticatorSelection"]["userVerification"], "required"
        )
        self.assertEqual(options["hints"], ["client-device"])

    def test_add_and_log_in(self):
        response = self.add_passkey()
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["name"], "MacBook")
        items = self.api("GET", "@passkeys").json()["items"]
        self.assertEqual([item["name"] for item in items], ["MacBook"])
        self.assertIsNone(items[0]["last_used"])

        data = self.login_options()
        self.assertEqual(data["options"]["rpId"], "localhost")
        self.assertEqual(data["options"]["userVerification"], "required")
        self.assertEqual(data["options"]["allowCredentials"], [])
        response = self.login(data, self.authenticator.get(data["options"]))
        self.assertEqual(response.status_code, 200)
        token = response.json()["token"]
        response = self.api("GET", "@passkeys", auth=BearerAuth(token))
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(response.json()["items"][0]["last_used"])

    def test_existing_passkeys_excluded(self):
        self.add_passkey()
        response = self.api(
            "POST", "@passkeys/options", {"password": TEST_USER_PASSWORD}
        )
        excluded = response.json()["options"]["excludeCredentials"]
        self.assertEqual(
            excluded,
            [
                {
                    "id": bytes_to_base64url(self.authenticator.credential_id),
                    "type": "public-key",
                    "transports": ["internal", "hybrid"],
                }
            ],
        )

    def test_passes_2fa(self):
        self.add_passkey()
        self.set_tfa(True, pyotp.random_base32())
        # The password alone is no longer enough.
        response = self.api(
            "POST",
            "@login",
            {"login": TEST_USER_NAME, "password": TEST_USER_PASSWORD},
            auth=None,
        )
        self.assertNotIn("token", response.json())
        data = self.login_options()
        response = self.login(data, self.authenticator.get(data["options"]))
        self.assertEqual(response.status_code, 200)
        self.assertIn("token", response.json())

    def test_challenge_works_once(self):
        self.add_passkey()
        data = self.login_options()
        credential = self.authenticator.get(data["options"])
        self.assertEqual(self.login(data, credential).status_code, 200)
        self.assertEqual(self.login(data, credential).status_code, 401)

    def test_registration_challenge_works_once(self):
        response = self.api(
            "POST", "@passkeys/options", {"password": TEST_USER_PASSWORD}
        )
        data = response.json()
        credential = self.authenticator.create(data["options"])
        body = {"credential": credential, "challenge": data["challenge"]}
        self.assertEqual(self.api("POST", "@passkeys", body).status_code, 201)
        self.authenticator.credential_id = os.urandom(16)
        credential = self.authenticator.create(data["options"])
        body = {"credential": credential, "challenge": data["challenge"]}
        self.assertEqual(self.api("POST", "@passkeys", body).status_code, 400)

    def test_registration_challenge_not_for_login(self):
        self.add_passkey()
        response = self.api(
            "POST", "@passkeys/options", {"password": TEST_USER_PASSWORD}
        )
        data = response.json()
        options = {"rpId": "localhost", "challenge": data["options"]["challenge"]}
        credential = self.authenticator.get(options)
        self.assertEqual(self.login(data, credential).status_code, 401)

    def test_user_not_verified(self):
        self.add_passkey()
        data = self.login_options()
        credential = self.authenticator.get(data["options"], user_verified=False)
        self.assertEqual(self.login(data, credential).status_code, 401)

    def test_other_origin(self):
        self.add_passkey()
        self.authenticator.origin = "https://phishing.example"
        data = self.login_options()
        credential = self.authenticator.get(data["options"])
        self.assertEqual(self.login(data, credential).status_code, 401)

    def test_other_key(self):
        self.add_passkey()
        self.authenticator.key = ec.generate_private_key(ec.SECP256R1())
        data = self.login_options()
        credential = self.authenticator.get(data["options"])
        self.assertEqual(self.login(data, credential).status_code, 401)

    def test_unknown_passkey(self):
        data = self.login_options()
        credential = self.authenticator.get(data["options"])
        self.assertEqual(self.login(data, credential).status_code, 401)

    def test_remove(self):
        self.add_passkey()
        credential_id = bytes_to_base64url(self.authenticator.credential_id)
        response = self.api("DELETE", f"@passkeys/{credential_id}")
        self.assertEqual(response.status_code, 204)
        self.assertEqual(self.api("GET", "@passkeys").json()["items"], [])
        response = self.api("DELETE", f"@passkeys/{credential_id}")
        self.assertEqual(response.status_code, 404)
        data = self.login_options()
        credential = self.authenticator.get(data["options"])
        self.assertEqual(self.login(data, credential).status_code, 401)
