"""Installer for the pas.plugins.tfa package."""

from setuptools import find_namespace_packages
from setuptools import setup

long_description = "\n\n".join(
    [
        open("README.md").read(),
        open("CONTRIBUTORS.md").read(),
        open("CHANGES.md").read(),
    ]
)


setup(
    name="pas.plugins.tfa",
    version="1.0a1",
    description="An add-on for Plone",
    long_description=long_description,
    long_description_content_type="text/markdown",
    # Get more from https://pypi.org/classifiers/
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Environment :: Web Environment",
        "Framework :: Plone",
        "Framework :: Plone :: Addon",
        "Framework :: Plone :: 6.0",
        "Framework :: Plone :: 6.1",
        "Framework :: Plone :: 6.2",
        "Programming Language :: Python",
        "Programming Language :: Python :: 3 :: Only",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Operating System :: OS Independent",
    ],
    keywords="Python Plone CMS",
    author="mamico",
    author_email="mauro.amico@gmail.com",
    url="https://github.com/collective/pas.plugins.tfa",
    project_urls={
        "PyPI": "https://pypi.python.org/pypi/pas.plugins.tfa",
        "Source": "https://github.com/collective/pas.plugins.tfa",
        "Tracker": "https://github.com/collective/pas.plugins.tfa/issues",
        # 'Documentation': 'https://pas.plugins.tfa.readthedocs.io/en/latest/',
    },
    license_expression="GPL-2.0-only",
    packages=find_namespace_packages("src", exclude=["ez_setup"]),
    package_dir={"": "src"},
    include_package_data=True,
    zip_safe=False,
    python_requires=">=3.10",
    install_requires=[
        "plone.api",
        "plone.restapi",
        "pyotp",
        "Products.GenericSetup",
        "Products.PlonePAS",
        "Products.PluggableAuthService",
        "Products.statusmessages",
        "plone.app.layout",
        "plone.app.registry",
        "plone.app.users",
        "plone.autoform",
        "plone.base",
        "plone.protect",
        "plone.supermodel",
        "plone.rest",
        "plone.keyring",
        "Zope",
        "z3c.form",
        "qrcode",
        "webauthn>=2.4",
    ],
    extras_require={
        "test": [
            "plone.testing>=5.0.0",
            "plone.app.testing",
            "plone.testing",
            "plone.browserlayer",
            "plone.base",
            "plone.app.robotframework[debug]",
            "requests",
            # A software passkey in test_passkeys.
            "cbor2",
            "cryptography",
        ],
    },
    entry_points="""
    [z3c.autoinclude.plugin]
    target = plone
    [console_scripts]
    update_locale = pas.plugins.tfa.locales.update:update_locale
    """,
)
