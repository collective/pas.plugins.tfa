from pas.plugins.tfa.account import remove_tfa
from pas.plugins.tfa.properties import ENABLED
from pas.plugins.tfa.properties import SECRET
from plone import api
from plone.app.users.browser.userdatapanel import UserDataPanel
from plone.z3cform.fieldsets.extensible import FormExtender


class UserDataPanelExtender(FormExtender):
    """Keep the 2FA fields out of the personal information form.

    Users turn 2FA on and off on the ``@@tfa-setup`` page, where a valid code
    is needed. The secret is never shown. Administrators who edit another
    user keep the checkbox, to reset 2FA for that user.
    """

    def update(self):
        self.remove(SECRET)
        userid = self.request.form.get("userid")
        if not userid or userid == api.user.get_current().getId():
            self.remove(ENABLED)


def reset_secret_when_disabled(event):
    """An administrator turned 2FA off for a user: remove the secret, the
    recovery codes and the passkeys too (see ``account.remove_tfa``)."""
    form = event.context
    if not isinstance(form, UserDataPanel):
        return
    if event.data.get(ENABLED, True) is False:
        remove_tfa(form.member)
