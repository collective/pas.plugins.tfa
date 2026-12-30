from plone import api
from Products.Five.browser import BrowserView
from Products.Five.browser.pagetemplatefile import ViewPageTemplateFile


class RecoveryCodesView(BrowserView):
    """Shows a new set of recovery codes, once.

    ``render`` is called by the page that made the codes; the codes are not
    stored as text, so they can't be shown again. The "Continue" button of
    that page leads here, and this view only redirects to ``next_url``.
    """

    template = ViewPageTemplateFile("templates/recovery-codes.pt")

    def __call__(self):
        portal_url = api.portal.get_tool("portal_url")
        next_url = self.request.form.get("next_url", "")
        if not next_url or not portal_url.isURLInPortal(next_url):
            next_url = api.portal.get_navigation_root(self.context).absolute_url()
        self.request.response.redirect(next_url)
        return ""

    def render(self, codes, next_url):
        self.codes = codes
        self.next_url = next_url
        return self.template()

    @property
    def text(self):
        return "\n".join(self.codes)
