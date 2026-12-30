from AccessControl.SecurityManagement import newSecurityManager
from pas.plugins.tfa import _
from pas.plugins.tfa import logger
from pas.plugins.tfa import PMF
from pas.plugins.tfa.helpers import drop_login_failed_msg
from pas.plugins.tfa.helpers import get_barcode_image
from pas.plugins.tfa.helpers import get_domain_name
from pas.plugins.tfa.helpers import get_or_create_secret
from pas.plugins.tfa.helpers import validate_token
from pas.plugins.tfa.helpers import validate_user_data
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.recovery import generate_recovery_codes
from pas.plugins.tfa.recovery import use_recovery_code
from pas.plugins.tfa.remember import is_remember_enabled
from pas.plugins.tfa.remember import remember_device
from pas.plugins.tfa.throttle import is_locked
from pas.plugins.tfa.throttle import LOCK_TIME
from plone import api
from plone.autoform.form import AutoExtensibleForm
from plone.supermodel import model
from plone.z3cform.layout import FormWrapper
from plone.z3cform.layout import wrap_form
from Products.Five.browser.pagetemplatefile import ViewPageTemplateFile
from Products.statusmessages.interfaces import IStatusMessage
from z3c.form import button
from z3c.form import field
from z3c.form import form
from zope.component import getMultiAdapter
from zope.i18n import translate
from zope.schema import Bool
from zope.schema import TextLine

import html


class ITokenForm(model.Schema):
    """
    Interface for the 2FA Token validation form.
    """

    token = TextLine(
        title=_("Enter code"),
        description=_("Enter the verification code."),
        required=True,
    )

    remember = Bool(
        title=_("Remember this device for 30 days"),
        required=False,
    )


class ITokenFormAdd(model.Schema):
    """
    Interface for the 2FA Token validation form.
    """

    token = TextLine(
        title=_("Enter code"),
        description=_("Enter the verification code."),
        required=True,
    )


class TokenForm(AutoExtensibleForm, form.Form):
    """
    Form for the 2FA Token validation. Any user that has
    two-step verification enabled, uses this form upon logging in.
    """

    fields = field.Fields(ITokenForm)
    ignoreContext = True
    schema = ITokenForm
    label = _("Two-step verification")
    # TODO: questo va personalizzato in base al device 2FA dell'utente
    description = _("Confirm your login by entering the verification " "token.")

    def action(self):
        return "{}?{}".format(
            self.request.getURL(), self.request.get("QUERY_STRING", "")
        )

    @button.buttonAndHandler(_("Verify"))
    def handleSubmit(self, action):
        """
        Here we should check couple of things:

        - If the token provided is valid.
        - If the signature contains the user data needed (username and hash
          made of his data are valid).

        If all is well and valid, we sudo login the user given.
        """
        data, errors = self.extractData()
        if errors:
            return False

        token = data.get("token", "")

        username = self.request.get("login", "")
        user = api.user.get(username=username) if isinstance(username, str) else None
        if user is None:
            # Only after the password step, with its signed link.
            IStatusMessage(self.request).addStatusMessage(
                _("This link is invalid or has expired. Log in again."), "error"
            )
            return

        # Validating the signed request data. If invalid (likely tampered
        # with or expired), generate an appropriate error message.
        user_data_validation_result = validate_user_data(
            request=self.request, user=user
        )

        if not user_data_validation_result.result:
            # TODO: se c'è il rendering e non un redirect, lo status message viene perso
            IStatusMessage(self.request).addStatusMessage(
                _(
                    "Invalid data. Details: {}".format(
                        " ".join(user_data_validation_result.reason)
                    )
                ),
                "error",
            )
            return

        logger.debug("validate token for %s", user)
        valid_token = validate_token(token, user=user)
        # self.context.plone_log(valid_token)
        # self.context.plone_log(token)
        used_recovery_code = False
        if not valid_token and self.accept_recovery_codes:
            valid_token = used_recovery_code = use_recovery_code(user.getId(), token)

        if valid_token:
            self.token_accepted(user)
            if data.get("remember") and is_remember_enabled():
                remember_device(self.request, user)
            self.log_in(user, username)
            msg = PMF("Welcome! You are now logged in.")
            IStatusMessage(self.request).addStatusMessage(msg, "info")
            if used_recovery_code:
                msg = _(
                    "You logged in with a recovery code. You have ${count} "
                    "left; make new ones on the Two-factor authentication page.",
                    mapping={"count": count_recovery_codes(user.getId())},
                )
                IStatusMessage(self.request).addStatusMessage(msg, "warning")
            context_url = self.context.absolute_url()
            redirect_url = self.request.get("next_url", context_url)
            portal_url = api.portal.get_tool("portal_url")
            if not isinstance(redirect_url, str) or not portal_url.isURLInPortal(
                redirect_url
            ):
                redirect_url = context_url
            if self.show_recovery_codes(user, redirect_url):
                return
            self.request.response.redirect(redirect_url)
        else:
            if is_locked(user.getId()):
                msg = _(
                    "Too many wrong codes. Try again in ${minutes} minutes.",
                    mapping={"minutes": LOCK_TIME // 60},
                )
            else:
                msg = _("Invalid token or token expired.")
            IStatusMessage(self.request).addStatusMessage(msg, "error")

    # Whether a recovery code is accepted instead of a code from the app.
    accept_recovery_codes = True
    token_description = _(
        "Enter the code from your authenticator app, or one of your recovery codes."
    )
    # A new set of recovery codes, rendered once instead of the form.
    recovery_codes = None

    def log_in(self, user, login):
        """Log the user in as Plone's login form does: the session cookie,
        the login time and the "user logged in" event."""
        portal = api.portal.get()
        pas = api.portal.get_tool("acl_users")
        pas.session._setupSession(login, self.request.response)
        newSecurityManager(self.request, pas.getUserById(user.getId()))
        getMultiAdapter((portal, self.request), name="login")._post_login()

    def token_accepted(self, user):
        """Called after a valid code, before the user is logged in."""

    def show_recovery_codes(self, user, next_url):
        """Return True to show the page instead of redirecting to next_url."""
        return False

    def updateFields(self, *args, **kwargs):
        """
        Here we clear the status messages to drop the "Login failed" message
        that appears because we consumed the credentials in our own
        IAuthenticationPlugin (after verifying the creds ourselves), and
        therefore none of the other auth plugins get a chance to log the
        user in.

        We will do that ourselves in the handleSubmit() above, but only once
        the user entered a valid token.
        """
        logger.debug("Landed in the token hook.")

        request = self.request
        response = request["RESPONSE"]
        response.setCookie("__ac", "", path="/")

        # Drop the "Login failed" message that appears because we consumed
        # the credentials in our authenticator plugin.
        drop_login_failed_msg(request)

        # Updating the description
        token_field = self.fields.get("token")
        if token_field:
            token_field.field.description = self.token_description

        result = super().updateFields(*args, **kwargs)
        if "remember" in self.fields and not is_remember_enabled():
            self.fields = self.fields.omit("remember")
        return result


class TokenFormAdd(TokenForm):

    fields = field.Fields(ITokenFormAdd)

    # There are no recovery codes before the setup is complete.
    accept_recovery_codes = False
    token_description = _("Enter the code from your authenticator app.")

    def token_accepted(self, user):
        # The first valid code with the new secret completes the setup, also
        # for a user who logs in for the first time with 2FA required.
        user.setMemberProperties(mapping={"two_factor_authentication_enabled": True})

    def show_recovery_codes(self, user, next_url):
        # Before continuing to the site, the user gets the recovery codes.
        codes = generate_recovery_codes(user.getId())
        navroot = api.portal.get_navigation_root(self.context)
        view = getMultiAdapter((navroot, self.request), name="tfa-recovery-codes")
        self.recovery_codes = view.render(codes, next_url=next_url)
        return True

    def updateFields(self, *args, **kwargs):
        super().updateFields(*args, **kwargs)


# View for the ``TokenForm``.
TokenFormView = wrap_form(TokenForm)


# View for the token Addform with Barcode
class TokenFormAddView(FormWrapper):

    form = TokenFormAdd

    index = ViewPageTemplateFile("templates/tokenform-add.pt")

    @property
    def barcode(self):
        # Only show the secret to someone who just passed the password step:
        # the login redirect signs the URL for that user.
        login = self.request.get("login", "")
        user = api.user.get(username=login) if login else None
        if user is None or not validate_user_data(self.request, user).result:
            msg = translate(
                _("This link is invalid or has expired. Please log in again."),
                context=self.request,
            )
            return f'<p class="alert alert-danger">{html.escape(msg)}</p>'

        secret = get_or_create_secret(user, prefix="temp-")

        return f"""<div><img src="data:image/png;base64,{get_barcode_image(
            user.getId(),
            get_domain_name(self.request),
            secret,
        )}" alt="QR Code" /></div>"""
