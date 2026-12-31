"""Names used by several modules."""

# The id of the 2FA plugin in acl_users.
PLUGIN_ID = "two-factor-authentication"

# A new key that is not confirmed yet: at a setup or a reset, until the first
# valid code from it. The confirmed key is in
# ``two_factor_authentication_secret``; the current one keeps working.
NEW_SECRET = "two_factor_authentication_new_secret"
