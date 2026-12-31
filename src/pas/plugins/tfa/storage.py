"""The data that 2FA keeps on its PAS plugin, outside the member properties.

The plugin gets all trees when it is made (at install), and sites that
installed an older version get them with the upgrade step to 1001.
"""

from .constants import PLUGIN_ID
from Acquisition import aq_base
from BTrees.OOBTree import OOBTree
from plone import api

# user id -> (salt, hashes of the codes left); see recovery.py
RECOVERY_CODES = "_recovery_codes"
# user id -> (wrong codes in a row, time of the last one); see throttle.py
FAILED_CODES = "_failed_codes"
# user id -> (fingerprint of the secret, last used time step); see helpers.py
USED_TIMECODES = "_used_timecodes"
# credential id -> the passkey; see passkeys.py
PASSKEYS = "_passkeys"
# user id -> credential ids of the user's passkeys; see passkeys.py
PASSKEY_USERS = "_passkey_users"
# (expiry time, challenge) -> None, for each used passkey challenge until it
# expires; ordered by expiry. See passkeys.py.
USED_CHALLENGES = "_passkey_used_challenges"

TREES = (
    RECOVERY_CODES,
    FAILED_CODES,
    USED_TIMECODES,
    PASSKEYS,
    PASSKEY_USERS,
    USED_CHALLENGES,
)


def create_trees(plugin):
    """Give the plugin the trees it doesn't have yet."""
    for name in TREES:
        if getattr(aq_base(plugin), name, None) is None:
            setattr(plugin, name, OOBTree())


def get_tree(name, create=False):
    """The tree, or None when the plugin is not installed.

    Until the upgrade step to 1001 has run, a tree can be missing: it is
    then None, or made when ``create`` is true (for a write), so reading
    never writes.
    """
    plugin = api.portal.get_tool("acl_users")._getOb(PLUGIN_ID, None)
    if plugin is None:
        return None
    tree = getattr(aq_base(plugin), name, None)
    if tree is None and create:
        tree = OOBTree()
        setattr(plugin, name, tree)
    return tree
