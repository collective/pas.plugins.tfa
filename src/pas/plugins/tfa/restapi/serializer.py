"""Users without the 2FA key: with it, anyone can make valid codes."""

from pas.plugins.tfa.restapi.services.update import SECRETS
from plone.restapi.serializer.user import SerializeUserToJson as BaseSerializeUserToJson
from plone.restapi.serializer.user import (
    SerializeUserToJsonSummary as BaseSerializeUserToJsonSummary,
)


def without_secrets(data):
    for name in SECRETS:
        data.pop(name, None)
    return data


class SerializeUserToJson(BaseSerializeUserToJson):
    def __call__(self):
        return without_secrets(super().__call__())


class SerializeUserToJsonSummary(BaseSerializeUserToJsonSummary):
    def __call__(self):
        return without_secrets(super().__call__())
