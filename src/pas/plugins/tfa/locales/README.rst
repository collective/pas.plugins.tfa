Translations
============

After changing messages in the code or templates, run ``make i18n`` in the
root of the repository. It rebuilds ``pas.plugins.tfa.pot`` and updates the
``.po`` file of every language. Then fill in the new ``msgstr`` lines.

To add a language, create its folder first, for example:

.. code-block:: console

    $ mkdir src/pas/plugins/tfa/locales/sv
    $ make i18n

Releases include the compiled ``.mo`` files (zest.pocompile). To see the
translations in a development instance, set the environment variable
``zope_i18n_compile_mo_files=true``.
