from pas.plugins.tfa.interfaces import IPasPluginsOtpLayer
from pas.plugins.tfa.interfaces import ITFASettings
from plone.restapi.controlpanels import RegistryConfigletPanel
from zope.component import adapter
from zope.interface import Interface


@adapter(Interface, IPasPluginsOtpLayer)
class TFAControlpanel(RegistryConfigletPanel):
    """``@controlpanels/tfa-settings``: the settings of the 2FA control panel."""

    schema = ITFASettings
    schema_prefix = None
    configlet_id = "pas.plugins.tfa"
    configlet_category_id = "plone-users"
