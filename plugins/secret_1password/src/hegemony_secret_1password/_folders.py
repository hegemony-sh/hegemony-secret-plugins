# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Folders inside 1Password item titles, so a vault can be browsed like a tree.

1Password has vaults and items, nothing in between. A Hegemony path splits on its
first ``/`` into vault and item title, so ``orgs/acme/secrets/db`` is the item
``acme/secrets/db`` in the vault ``orgs``. Reading the ``/`` in a title as a folder
separator gives ``list`` the same shape as on Vault: ``list("orgs")`` returns
``acme/``, ``list("orgs/acme")`` returns ``secrets/``, and so on down to the item.
"""

from __future__ import annotations

from collections.abc import Iterable


def split_list_path(path: str) -> tuple[str, str]:
    """Split a ``list`` path into its vault and the folder inside it.

    ``"orgs/acme/secrets"`` gives ``("orgs", "acme/secrets")``; a bare vault gives
    an empty folder; ``""`` gives ``("", "")``, the root listing the vaults.
    """
    vault, _, folder = path.strip("/").partition("/")
    return vault, folder.strip("/")


def folder_children(titles: Iterable[str], folder: str) -> list[str]:
    """The immediate children of ``folder`` among the item ``titles`` of one vault.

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
