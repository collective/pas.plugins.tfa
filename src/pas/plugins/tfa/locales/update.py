"""Rebuild the .pot file and sync the .po files of all languages.

Run ``make i18n``. To add a language, create its folder first, for example
``mkdir locales/sv``: this creates ``sv/LC_MESSAGES/pas.plugins.tfa.po``.
"""

from pathlib import Path

import shutil
import subprocess

domain = "pas.plugins.tfa"
locale_path = Path(__file__).parent
target_path = locale_path.parent
# Leave out files that aren't templates or that i18ndude can't parse.
excludes = "*.html *json-schema*.xml"
PO_HEADER = """\
msgid ""
msgstr ""
"Content-Type: text/plain; charset=utf-8\\n"
"Content-Transfer-Encoding: 8bit\\n"
"Plural-Forms: nplurals=2; plural=(n != 1);\\n"
"Language-Code: {language}\\n"
"Language-Name: {language}\\n"
"Preferred-Encodings: utf-8\\n"
"Domain: {domain}\\n"
"Language: {language}\\n"
"""


def i18ndude(*args):
    command = shutil.which("i18ndude")
    command = [command] if command else ["uvx", "i18ndude"]
    subprocess.run([*command, *args], check=True)


def update_locale():
    pot = locale_path / f"{domain}.pot"
    i18ndude(
        "rebuild-pot",
        "--pot",
        str(pot),
        "--exclude",
        excludes,
        "--create",
        domain,
        str(target_path),
    )
    languages = sorted(
        path
        for path in locale_path.iterdir()
        if path.is_dir() and not path.name.startswith("_")
    )
    po_files = []
    for language in languages:
        po = language / "LC_MESSAGES" / f"{domain}.po"
        if not po.exists():
            # i18ndude sync only updates existing files.
            po.parent.mkdir(exist_ok=True)
            po.write_text(PO_HEADER.format(language=language.name, domain=domain))
        po_files.append(str(po))
    i18ndude("sync", "--pot", str(pot), *po_files)


if __name__ == "__main__":
    update_locale()
