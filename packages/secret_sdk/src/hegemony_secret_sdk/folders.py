# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Folders inside item names, for stores that have no folders of their own.

Some stores keep a secret as a named item in a flat container (a 1Password vault, a
Bitwarden collection). Reading a ``/`` in an item name as a folder separator lets
``list`` browse such a container like a tree, the way Hegemony's discovery walk and
the UI expect: the items ``acme/secrets/db`` and ``acme/secrets/snmp`` list as
``acme/`` at the top, then ``secrets/``, then the two items.
"""

from __future__ import annotations

from collections.abc import Iterable


def folder_children(titles: Iterable[str], folder: str) -> list[str]:
    """The immediate children of ``folder`` among the item names ``titles`` of one container.

    A title with more segments below ``folder`` contributes its next segment as a
    container entry, with a trailing ``"/"``; a title directly in ``folder`` is a
    leaf. Each entry is listed once, in the order the titles first produce it. A
    title with an empty segment anywhere (``a//b``, ``a/``) cannot be reached
    segment by segment, so it adds nothing, not even its first folder.
    """
    prefix = f"{folder}/" if folder else ""
    children: list[str] = []
    seen: set[str] = set()
    for title in titles:
        if not title.startswith(prefix):
            continue
        segments = title[len(prefix) :].split("/")
        if "" in segments:
            continue
        entry = f"{segments[0]}/" if len(segments) > 1 else segments[0]
        if entry not in seen:
            seen.add(entry)
            children.append(entry)
    return children
