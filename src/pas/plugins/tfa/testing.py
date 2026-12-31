from plone.app.robotframework.testing import REMOTE_LIBRARY_BUNDLE_FIXTURE
from plone.app.testing import applyProfile
from plone.app.testing import FunctionalTesting
from plone.app.testing import IntegrationTesting
from plone.app.testing import PLONE_FIXTURE
from plone.app.testing import PloneSandboxLayer
from plone.testing.zope import WSGI_SERVER_FIXTURE

import os
import pyotp
import time

# Seconds of its 30 second time step that must be left when a test makes a
# code: a code made at the very end is refused when the request reaches the
# server in the next time step.
CODE_MARGIN = 3


def _now_with_time_left(totp, *args, **kwargs):
    while totp.interval - time.time() % totp.interval < CODE_MARGIN:
        time.sleep(0.5)
    return _now(totp, *args, **kwargs)


_now = pyotp.TOTP.now


class PasPluginsOtpLayer(PloneSandboxLayer):
    defaultBases = (PLONE_FIXTURE,)

    def setUpZope(self, app, configurationContext):
        # Load any other ZCML that is required for your tests.
        # The z3c.autoinclude feature is disabled in the Plone fixture base
        # layer.

        import pas.plugins.tfa
        import plone.restapi

        # Compile the .po files, as zest.pocompile does for a release.
        os.environ["zope_i18n_compile_mo_files"] = "true"
        try:
            self.loadZCML(package=pas.plugins.tfa)
        finally:
            del os.environ["zope_i18n_compile_mo_files"]
        self.loadZCML(package=plone.restapi)

    def setUpPloneSite(self, portal):
        applyProfile(portal, "plone.restapi:default")
        applyProfile(portal, "pas.plugins.tfa:default")

    def setUp(self):
        super().setUp()
        # Tests make codes with TOTP.now(); the add-on itself doesn't.
        pyotp.TOTP.now = _now_with_time_left

    def tearDown(self):
        pyotp.TOTP.now = _now
        super().tearDown()


PAS_PLUGINS_OTP_FIXTURE = PasPluginsOtpLayer()


PAS_PLUGINS_OTP_INTEGRATION_TESTING = IntegrationTesting(
    bases=(PAS_PLUGINS_OTP_FIXTURE,),
    name="PasPluginsOtpLayer:IntegrationTesting",
)


PAS_PLUGINS_OTP_FUNCTIONAL_TESTING = FunctionalTesting(
    bases=(PAS_PLUGINS_OTP_FIXTURE, WSGI_SERVER_FIXTURE),
    name="PasPluginsOtpLayer:FunctionalTesting",
)


PAS_PLUGINS_OTP_ACCEPTANCE_TESTING = FunctionalTesting(
    bases=(
        PAS_PLUGINS_OTP_FIXTURE,
        REMOTE_LIBRARY_BUNDLE_FIXTURE,
        WSGI_SERVER_FIXTURE,
    ),
    name="PasPluginsOtpLayer:AcceptanceTesting",
)
