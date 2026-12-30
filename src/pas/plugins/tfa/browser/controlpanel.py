from pas.plugins.tfa import _
from pas.plugins.tfa.interfaces import ITFASettings
from plone.app.registry.browser.controlpanel import ControlPanelFormWrapper
from plone.app.registry.browser.controlpanel import RegistryEditForm
from plone.z3cform import layout
from z3c.form.browser.radio import RadioFieldWidget


class TFAControlPanelForm(RegistryEditForm):
    schema = ITFASettings
    label = _("Two-factor authentication")

    def updateFields(self):
        super().updateFields()
        self.fields["policy"].widgetFactory = RadioFieldWidget


TFAControlPanelView = layout.wrap_form(TFAControlPanelForm, ControlPanelFormWrapper)
