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

from hegemony_secret_sdk.folders import folder_children

__all__ = ["folder_children", "split_list_path"]


def split_list_path(path: str) -> tuple[str, str]:
    """Split a ``list`` path into its vault and the folder inside it.

    ``"orgs/acme/secrets"`` gives ``("orgs", "acme/secrets")``; a bare vault gives
    an empty folder; ``""`` gives ``("", "")``, the root listing the vaults.
    """
    vault, _, folder = path.strip("/").partition("/")
    return vault, folder.strip("/")
