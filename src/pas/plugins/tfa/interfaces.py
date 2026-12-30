"""Module where all interfaces, events and exceptions live."""

from pas.plugins.tfa import _
from zope import schema
from zope.interface import Interface
from zope.publisher.interfaces.browser import IDefaultBrowserLayer
from zope.schema.vocabulary import SimpleTerm
from zope.schema.vocabulary import SimpleVocabulary

OTP_CHALLENGE_KEY = "pas.plugins.tfa.otp_challenge"
NEW_SECRET_KEY = "pas.plugins.tfa.new_secret"
RECOVERY_CODES_KEY = "pas.plugins.tfa.recovery_codes"
# Set on the request when a code was refused because of too many wrong codes.
LOCKED_KEY = "pas.plugins.tfa.locked"

POLICY_OPTIONAL = "optional"
POLICY_REQUIRED = "required"


class IPasPluginsOtpLayer(IDefaultBrowserLayer):
    """Marker interface that defines a browser layer."""


class ITFASettings(Interface):
    """Settings of the two-factor authentication control panel."""

    policy = schema.Choice(
        title=_("Two-factor authentication"),
        description=_(
            "Optional: each user decides whether to set up two-factor "
            "authentication. Required: users without two-factor authentication "
            "must set it up the next time they log in, and can't turn it off."
        ),
        vocabulary=SimpleVocabulary(
            [
                SimpleTerm(POLICY_OPTIONAL, POLICY_OPTIONAL, _("Optional")),
                SimpleTerm(POLICY_REQUIRED, POLICY_REQUIRED, _("Required")),
            ]
        ),
        default=POLICY_OPTIONAL,
        required=True,
    )

    remember_device = schema.Bool(
        title=_("Allow users to remember a device for 30 days"),
        description=_(
            'Shows a checkbox "Remember this device for 30 days" at the code '
            "step. On a remembered device, logging in needs only the password."
        ),
        default=False,
        required=False,
    )

    warn_without_tfa = schema.Bool(
        title=_(
            "Warn users to enable 2FA to improve security after login, if not enabled"
        ),
        description=_(
            "After login, users without two-factor authentication see a warning "
            "with a link to set it up. Only when two-factor authentication is "
            "optional."
        ),
        default=False,
        required=False,
    )
