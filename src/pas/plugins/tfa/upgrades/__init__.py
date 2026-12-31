"""Upgrade steps of the default profile."""

from pas.plugins.tfa.constants import PLUGIN_ID
from pas.plugins.tfa.storage import create_trees
from pas.plugins.tfa.storage import USED_CHALLENGES
from plone import api

import logging

logger = logging.getLogger("pas.plugins.tfa.upgrades")

# Used passkey challenges before 1001: challenge -> expiry time.
OLD_USED_CHALLENGES = "_passkey_challenges"


def create_storage(context):
    """Give the plugin all its trees, and move the used passkey challenges
    to a tree ordered by expiry."""
    plugin = api.portal.get_tool("acl_users")._getOb(PLUGIN_ID, None)
    if plugin is None:
        return
    create_trees(plugin)
    old = plugin.__dict__.get(OLD_USED_CHALLENGES)
    if old is not None:
        used = getattr(plugin, USED_CHALLENGES)
        for challenge, expires in old.items():
            used[(expires, challenge)] = None
        delattr(plugin, OLD_USED_CHALLENGES)
    logger.info("Created the storage on %s.", PLUGIN_ID)
