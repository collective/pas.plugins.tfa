from pas.plugins.tfa.account import forget_user
from pas.plugins.tfa.constants import NEW_SECRET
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
        self.remove("two_factor_authentication_secret")
        userid = self.request.form.get("userid")
        if not userid or userid == api.user.get_current().getId():
            self.remove("two_factor_authentication_enabled")


def reset_secret_when_disabled(event):
    """An administrator turned 2FA off for a user: drop the secret, the
    recovery codes and the passkeys too, so they don't work when 2FA is
    turned on again (a lost or stolen phone)."""
    form = event.context
    if not isinstance(form, UserDataPanel):
        return
    if event.data.get("two_factor_authentication_enabled", True) is False:
        form.member.setMemberProperties(
            mapping={
                "two_factor_authentication_secret": "",
                NEW_SECRET: "",
            }
        )
        forget_user(form.member.getId())
