"""The 2FA settings of the control panel."""

from .interfaces import ITFASettings
from .interfaces import POLICY_OPTIONAL
from .interfaces import POLICY_REQUIRED
from plone import api


def _setting(name, default):
    return api.portal.get_registry_record(name, interface=ITFASettings, default=default)


def is_tfa_required():
    """Whether 2FA is required for all users."""
    return _setting("policy", POLICY_OPTIONAL) == POLICY_REQUIRED


def is_remember_enabled():
    """Whether users may skip the code step on a remembered device."""
    return bool(_setting("remember_device", False))


def warn_without_tfa():
    """Whether users without 2FA see a warning."""
    return bool(_setting("warn_without_tfa", False))
