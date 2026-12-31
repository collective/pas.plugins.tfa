"""Recovery codes: one-time codes to log in without the authenticator app.

Only a salted PBKDF2 hash of each code is stored, on the PAS plugin, so the
codes are not part of the user's properties and can't be shown again.
"""

from .storage import get_tree
from .storage import RECOVERY_CODES
from .throttle import is_locked
from .throttle import reset_failures

import hashlib
import hmac
import secrets

CODE_COUNT = 10
CODE_LENGTH = 10
# No 0/o, 1/i/l: easy to read back from paper.
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
ITERATIONS = 100_000


def _storage(create=False):
    return get_tree(RECOVERY_CODES, create)


def _normalize(code):
    return "".join(code.lower().split()).replace("-", "")


def _hash(code, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", _normalize(code).encode(), salt, ITERATIONS
    ).hex()


def generate_recovery_codes(user_id):
    """Make a new set of recovery codes for the user, replacing the old set.

    :return list: the codes, formatted as ``xxxxx-xxxxx``.
    """
    codes = [
        "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))
        for _ in range(CODE_COUNT)
    ]
    salt = secrets.token_bytes(16)
    _storage(create=True)[user_id] = (salt, tuple(_hash(code, salt) for code in codes))
    return [f"{code[:5]}-{code[5:]}" for code in codes]


def use_recovery_code(user_id, code):
    """Accept a recovery code once: a valid code is removed.

    :return bool:
    """
    storage = _storage()
    if not storage or not isinstance(code, str) or user_id not in storage:
        return False
    code = _normalize(code)
    if len(code) != CODE_LENGTH or is_locked(user_id):
        # Not a recovery code (an app code is 6 digits), or too many wrong
        # codes. The wrong code itself was counted by ``validate_token``.
        return False
    salt, hashes = storage[user_id]
    hashed = _hash(code, salt)
    for stored in hashes:
        if hmac.compare_digest(stored, hashed):
            storage[user_id] = (salt, tuple(h for h in hashes if h != stored))
            reset_failures(user_id)
            return True
    return False


def count_recovery_codes(user_id):
    storage = _storage()
    if not storage or user_id not in storage:
        return 0
    return len(storage[user_id][1])


def remove_recovery_codes(user_id):
    storage = _storage()
    if storage is not None and user_id in storage:
        del storage[user_id]
