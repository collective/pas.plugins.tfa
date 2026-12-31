"""The translations are registered and complete."""

from pas.plugins.tfa import _
from pas.plugins.tfa.testing import PAS_PLUGINS_OTP_INTEGRATION_TESTING
from zope.i18n import translate

import unittest

LANGUAGES = ["de", "es", "fr", "it", "nl", "pt"]


class TestTranslations(unittest.TestCase):
    layer = PAS_PLUGINS_OTP_INTEGRATION_TESTING

    def test_title_translated(self):
        msg = _("Two-factor authentication")
        translations = {
            lang: translate(msg, target_language=lang) for lang in LANGUAGES
        }
        self.assertEqual(translations["nl"], "Tweefactorauthenticatie")
        self.assertEqual(translations["de"], "Zwei-Faktor-Authentifizierung")
        for lang, text in translations.items():
            self.assertNotEqual(text, "Two-factor authentication", lang)

    def test_variables_filled_in(self):
        msg = _(
            "Too many wrong codes. Try again in ${minutes} minutes.",
            mapping={"minutes": 15},
        )
        for lang in LANGUAGES:
            text = translate(msg, target_language=lang)
            self.assertIn("15", text, lang)
            self.assertNotIn("Too many", text, lang)
