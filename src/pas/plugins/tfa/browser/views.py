from AccessControl.SecurityManagement import newSecurityManager
from pas.plugins.tfa import _
from pas.plugins.tfa import logger
from pas.plugins.tfa import PMF
from pas.plugins.tfa.account import pending_secret
from pas.plugins.tfa.login import CODE
from pas.plugins.tfa.login import complete_second_factor
from pas.plugins.tfa.login import INVALID_LINK
from pas.plugins.tfa.login import LOCKED
from pas.plugins.tfa.login import Outcome
from pas.plugins.tfa.login import SETUP
from pas.plugins.tfa.policy import is_remember_enabled
from pas.plugins.tfa.properties import has_tfa
from pas.plugins.tfa.recovery import count_recovery_codes
from pas.plugins.tfa.signing import validate_user_data
from pas.plugins.tfa.throttle import LOCK_TIME
from pas.plugins.tfa.totp import get_barcode_image
from pas.plugins.tfa.totp import get_domain_name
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


def drop_login_failed_msg(request):
    """
    Drop an eventual "Login failed..." status message from the request,
    but keep all other messages by re-adding them.

    Because what ends up in the request is the message translated in the
    user's language, we have to first translate the "Login failed" message
    using the same request(i.e. language), and then filter out the status
    message based on that.

    :param ZPublisher.HTTPRequest request:
    """
    login_failed = (
        "Login failed. Both login name and password are case "
        "sensitive, check that caps lock is not enabled."
    )
    login_failed_translated = translate(login_failed, domain="plone", context=request)
    status_messages = IStatusMessage(request)
    msgs = status_messages.show()
    for msg in msgs:
        if msg.message == login_failed_translated:
            # Drop the "Login failed" message
            continue
        status_messages.add(msg.message, msg.type)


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
        """Check the code step (``login.complete_second_factor``) and log
        the user in, or show why not."""
        data, errors = self.extractData()
        if errors:
            return False

        username = self.request.get("login", "")
        user = api.user.get(username=username) if isinstance(username, str) else None
        if user is not None and has_tfa(user) == (self.kind == SETUP):
            # The page of a setup is not for a user with 2FA, and the other
            # way round.
            user = None
        outcome = (
            complete_second_factor(
                user,
                self.request,
                data.get("token", ""),
                remember=data.get("remember"),
                request=self.request,
            )
            if user is not None
            else Outcome(False, INVALID_LINK)
        )
        if not outcome.ok:
            if outcome.error == INVALID_LINK:
                # Only after the password step, with its signed link.
                msg = _("This link is invalid or has expired. Log in again.")
            elif outcome.error == LOCKED:
                msg = _(
                    "Too many wrong codes. Try again in ${minutes} minutes.",
                    mapping={"minutes": LOCK_TIME // 60},
                )
            else:
                msg = _("Invalid token or token expired.")
            IStatusMessage(self.request).addStatusMessage(msg, "error")
            return

        self.log_in(user, username)
        IStatusMessage(self.request).addStatusMessage(
            PMF("Welcome! You are now logged in."), "info"
        )
        if outcome.used_recovery:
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
        if outcome.recovery_codes:
            # 2FA was just set up: before continuing to the site, the user
            # gets the recovery codes.
            navroot = api.portal.get_navigation_root(self.context)
            view = getMultiAdapter((navroot, self.request), name="tfa-recovery-codes")
            self.recovery_codes = view.render(
                outcome.recovery_codes, next_url=redirect_url
            )
            return
        self.request.response.redirect(redirect_url)

    # The code step of a user with 2FA (CODE), or of a setup (SETUP).
    kind = CODE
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

    # There are no recovery codes before the setup is complete. A reset is
    # confirmed on the setup page, not here.
    kind = SETUP
    token_description = _("Enter the code from your authenticator app.")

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
        # A user with 2FA has no setup at login: the signed link of their
        # code step must not show the secret of a reset.
        login = self.request.get("login", "")
        user = api.user.get(username=login) if login else None
        valid = user is not None and validate_user_data(self.request, user).result
        secret = pending_secret(user) if valid and not has_tfa(user) else None
        if secret is None:
            msg = translate(
                _("This link is invalid or has expired. Please log in again."),
                context=self.request,
            )
            return f'<p class="alert alert-danger">{html.escape(msg)}</p>'

        return f"""<div><img src="data:image/png;base64,{get_barcode_image(
            user.getId(),
            get_domain_name(),
            secret,
        )}" alt="QR Code" /></div>"""
