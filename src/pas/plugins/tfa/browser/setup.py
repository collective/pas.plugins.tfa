from pas.plugins.tfa import _
from pas.plugins.tfa.account import can_reset
from pas.plugins.tfa.account import can_turn_off
from pas.plugins.tfa.account import confirm_setup
from pas.plugins.tfa.account import new_recovery_codes
from pas.plugins.tfa.account import pending_secret
from pas.plugins.tfa.account import start_setup
from pas.plugins.tfa.account import turn_off
from pas.plugins.tfa.helpers import get_barcode_image
from pas.plugins.tfa.helpers import get_domain_name
from pas.plugins.tfa.helpers import has_tfa
from pas.plugins.tfa.helpers import is_tfa_required
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.throttle import is_locked
from pas.plugins.tfa.throttle import LOCK_TIME
from plone import api
from plone.protect import CheckAuthenticator
from Products.Five.browser import BrowserView
from Products.Five.browser.pagetemplatefile import ViewPageTemplateFile
from zope.component import getMultiAdapter


class SetupView(BrowserView):
    """Page where users set up 2FA, and turn it off again, or reset it when
    2FA is required.

    2FA is only switched on, or to a new secret, after a valid code with the
    new secret; until then the new secret is not used to log in.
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
            if is_locked(self.member.getId()):
                self.message(
                    _(
                        "Too many wrong codes. Try again in ${minutes} minutes.",
                        mapping={"minutes": LOCK_TIME // 60},
                    ),
                    "error",
                )
                return self.index()
            if "form.buttons.setup" in form:
                self.start_setup(form.get("code", ""))
            elif "form.buttons.verify" in form:
                if self.verify(form.get("code", "")):
                    self.new_recovery_codes()
            elif "form.buttons.recovery" in form:
                if self.active:
                    self.new_recovery_codes(form.get("current_code", ""))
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
        return can_turn_off(self.member)

    @property
    def can_reset(self):
        return can_reset(self.member)

    @property
    def recovery_codes_left(self):
        return count_recovery_codes(self.member.getId())

    def new_recovery_codes(self, code=None):
        """Show a new set of codes: right after the setup (``code`` None),
        or with a valid code."""
        if code is None:
            codes = generate_recovery_codes(self.member.getId())
        else:
            codes = new_recovery_codes(self.member, code)
            if codes is None:
                self.message(
                    _("The code is not valid. No new recovery codes were made."),
                    "error",
                )
                return
        view = getMultiAdapter((self.context, self.request), name="tfa-recovery-codes")
        self.recovery_codes = view.render(codes, next_url=self.request.getURL())

    @property
    def barcode(self):
        return get_barcode_image(
            self.member.getId(), get_domain_name(self.request), self.secret
        )

    def start_setup(self, code):
        reset = self.can_reset
        self.secret = start_setup(self.member, code)
        if reset and not self.secret:
            self.message(
                _("The code is not valid. Two-factor authentication is not reset."),
                "error",
            )

    def verify(self, code):
        reset = self.active
        if not confirm_setup(self.member, code):
            self.secret = pending_secret(self.member)
            self.message(_("The code is not valid. Enter the current code."), "error")
            return False
        if reset:
            self.message(
                _(
                    "Two-factor authentication is reset. Log in with the codes "
                    "from your new authenticator app."
                )
            )
        else:
            self.message(_("Two-factor authentication is on."))
        return True

    def disable(self, code):
        if not self.can_disable:
            return False
        if not turn_off(self.member, code):
            self.message(
                _("The code is not valid. Two-factor authentication is still on."),
                "error",
            )
            return False
        self.message(_("Two-factor authentication is off."))
        return True

    def message(self, text, type="info"):
        api.portal.show_message(text, self.request, type=type)

    def redirect(self):
        self.request.response.redirect(self.request.getURL())
        return ""
