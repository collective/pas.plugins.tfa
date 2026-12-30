"""After login, warn users without 2FA that it is not enabled yet.

The login sets a cookie; the next page shows the warning below the status
messages ("Welcome! You are now logged in.") and removes the cookie. A status
message can't be used for this: it can't hold the link to the setup page.
"""

from pas.plugins.tfa.helpers import has_tfa
from pas.plugins.tfa.helpers import is_tfa_required
from pas.plugins.tfa.interfaces import IPasPluginsOtpLayer
from pas.plugins.tfa.interfaces import ITFASettings
from plone import api
from plone.app.layout.viewlets.common import ViewletBase
from Products.Five.browser.pagetemplatefile import ViewPageTemplateFile
from zope.globalrequest import getRequest

COOKIE_NAME = "__tfa_warn"


def should_warn(user):
    enabled = api.portal.get_registry_record(
        "warn_without_tfa", interface=ITFASettings, default=False
    )
    return bool(enabled) and not is_tfa_required() and not has_tfa(user)


def warn_after_login(event):
    """Subscriber for IUserLoggedInEvent (login form and login popup)."""
    request = getRequest()
    if request is None or not IPasPluginsOtpLayer.providedBy(request):
        return
    if request.getHeader("Accept") == "application/json":
        return
    user = api.user.get(userid=event.object.getId())
    if user is not None and should_warn(user):
        request.response.setCookie(COOKIE_NAME, "1", path="/", http_only=True)


class TFAWarningViewlet(ViewletBase):
    index = ViewPageTemplateFile("templates/warning.pt")

    def update(self):
        super().update()
        self.show = False
        if not self.request.cookies.get(COOKIE_NAME):
            return
        self.request.response.expireCookie(COOKIE_NAME, path="/")
        if api.user.is_anonymous():
            return
        self.show = should_warn(api.user.get_current())
        self.setup_url = f"{self.navigation_root_url}/@@tfa-setup"

    def render(self):
        return self.index() if self.show else ""
