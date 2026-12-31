"""The member properties of 2FA, and reading and writing them."""

# Whether the user turned 2FA on.
ENABLED = "two_factor_authentication_enabled"
# The confirmed key: the authenticator app makes its codes from it.
SECRET = "two_factor_authentication_secret"
# A new key that is not confirmed yet: at a setup or a reset, until the first
# valid code from it. The confirmed key keeps working until then.
NEW_SECRET = "two_factor_authentication_new_secret"

PROPERTIES = (ENABLED, SECRET, NEW_SECRET)
# Never in a response: with the key, anyone can make valid codes.
SECRETS = (SECRET, NEW_SECRET)


def has_tfa(user):
    """Whether the user has set up 2FA: enabled, with a confirmed secret."""
    return bool(user.getProperty(ENABLED, False)) and bool(secret(user))


def secret(user):
    """The confirmed secret, or ""."""
    return user.getProperty(SECRET, "") or ""


def new_secret(user):
    """The new secret of a setup or reset, or ""."""
    return user.getProperty(NEW_SECRET, "") or ""


def set_new_secret(user, value):
    user.setMemberProperties(mapping={NEW_SECRET: value})


def confirm_new_secret(user, value):
    """Turn 2FA on with ``value`` as the confirmed secret."""
    user.setMemberProperties(mapping={SECRET: value, ENABLED: True, NEW_SECRET: ""})


def clear(user):
    """Turn 2FA off and remove both secrets."""
    user.setMemberProperties(mapping={SECRET: "", ENABLED: False, NEW_SECRET: ""})
