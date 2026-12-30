"""A limit on wrong codes: after ``MAX_FAILURES`` wrong codes in a row, all
codes of the user are refused for ``LOCK_TIME`` seconds, valid ones too.

Without it, the 6 digits of a code can be guessed by trying them all. The
counter is kept per user on the PAS plugin, like the recovery codes. Locking
a user out needs the password (the signature of the password step) or a
session of the user.
"""

from BTrees.OOBTree import OOBTree
from plone import api

import time

MAX_FAILURES = 5
LOCK_TIME = 15 * 60


def _storage(create=False):
    from .setuphandlers import PLUGIN_ID

    plugin = api.portal.get_tool("acl_users")._getOb(PLUGIN_ID, None)
    if plugin is None:
        return None
    storage = getattr(plugin, "_failed_codes", None)
    if storage is None and create:
        storage = plugin._failed_codes = OOBTree()
    return storage


def _failures(user_id, now):
    """The number of wrong codes in a row that still count."""
    storage = _storage()
    if not storage or user_id not in storage:
        return 0
    count, last = storage[user_id]
    if last + LOCK_TIME < now:
        # The last wrong code is old: start counting again.
        return 0
    return count


def is_locked(user_id):
    """Whether codes of the user are refused for now."""
    return _failures(user_id, time.time()) >= MAX_FAILURES


def record_failure(user_id):
    now = time.time()
    count = _failures(user_id, now)
    _storage(create=True)[user_id] = (count + 1, now)


def reset_failures(user_id):
    storage = _storage()
    if storage is not None and user_id in storage:
        del storage[user_id]
