from pas.plugins.tfa import _
from pas.plugins.tfa.helpers import get_barcode_image
from pas.plugins.tfa.helpers import get_domain_name
from pas.plugins.tfa.helpers import get_or_create_secret
from pas.plugins.tfa.helpers import has_tfa
from pas.plugins.tfa.helpers import is_tfa_required
from pas.plugins.tfa.helpers import validate_token
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.recovery import remove_recovery_codes
from plone import api
from plone.protect import CheckAuthenticator
from Products.Five.browser import BrowserView
from Products.Five.browser.pagetemplatefile import ViewPageTemplateFile
from zope.component import getMultiAdapter


class SetupView(BrowserView):
    """Page where users set up 2FA, and turn it off again.

    2FA is only switched on after a valid code with the new secret; until
    then the secret is stored with the ``temp-`` prefix and not used to log in.
    """

    index = ViewPageTemplateFile("templates/setup.pt")

    # The new secret, while the QR code is shown.
    secret = None
    # A new set of recovery codes, rendered once.
    recovery_codes = None

    def __call__(self):
        self.member = api.user.get_current()
        form = self.request.form
        if self.request.method == "POST":
            CheckAuthenticator(self.request)
            if "form.buttons.setup" in form:
                self.start_setup()
            elif "form.buttons.verify" in form:
                if self.verify(form.get("code", "")):
                    self.new_recovery_codes()
            elif "form.buttons.recovery" in form:
                if self.active:
                    self.new_recovery_codes()
            elif "form.buttons.disable" in form:
                if self.disable(form.get("code", "")):
                    return self.redirect()
        return self.index()

    @property
    def active(self):
        return has_tfa(self.member)

    @property
    def required(self):
        return is_tfa_required()

    @property
    def can_disable(self):
        return self.active and not self.required

    @property
    def recovery_codes_left(self):
        return count_recovery_codes(self.member.getId())

    def new_recovery_codes(self):
        codes = generate_recovery_codes(self.member.getId())
        view = getMultiAdapter((self.context, self.request), name="tfa-recovery-codes")
        self.recovery_codes = view.render(codes, next_url=self.request.getURL())

    @property
    def barcode(self):
        return get_barcode_image(
            self.member.getId(), get_domain_name(self.request), self.secret
        )

    def start_setup(self):
        if self.active:
            return
        self.secret = get_or_create_secret(self.member, overwrite=True, prefix="temp-")

    def verify(self, code):
        stored = self.member.getProperty("two_factor_authentication_secret", "")
        if self.active or not stored or not stored.startswith("temp-"):
            return False
        secret = stored.removeprefix("temp-")
        if not validate_token(code.strip(), user=self.member, user_secret=secret):
            self.secret = secret
            self.message(_("The code is not valid. Enter the current code."), "error")
            return False
        self.member.setMemberProperties(
            mapping={
                "two_factor_authentication_secret": secret,
                "two_factor_authentication_enabled": True,
            }
        )
        self.message(_("Two-factor authentication is on."))
        return True

    def disable(self, code):
        if not self.can_disable:
            return False
        stored = self.member.getProperty("two_factor_authentication_secret")
        if not validate_token(code.strip(), user=self.member, user_secret=stored):
            self.message(
                _("The code is not valid. Two-factor authentication is still on."),
                "error",
            )
            return False
        self.member.setMemberProperties(
            mapping={
                "two_factor_authentication_secret": "",
                "two_factor_authentication_enabled": False,
            }
        )
        remove_recovery_codes(self.member.getId())
        self.message(_("Two-factor authentication is off."))
        return True

    def message(self, text, type="info"):
        api.portal.show_message(text, self.request, type=type)

    def redirect(self):
        self.request.response.redirect(self.request.getURL())
        return ""
