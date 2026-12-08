# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The SDK's folders-in-item-names helper, shared by the 1Password and Bitwarden plugins."""

from __future__ import annotations

from hegemony_secret_sdk import folder_children


def test_lists_the_next_segment_once_and_keeps_the_order():
    names = ["acme/secrets/db", "acme/secrets/snmp", "acme/lab", "globex/db", "shared"]
    assert folder_children(names, "") == ["acme/", "globex/", "shared"]
    assert folder_children(names, "acme") == ["secrets/", "lab"]
    assert folder_children(names, "acme/secrets") == ["db", "snmp"]


def test_a_name_prefix_that_is_not_a_whole_segment_is_not_a_folder():
    assert folder_children(["acme-corp/db"], "acme") == []


def test_folder_listing_skips_names_with_empty_segments():
    # No phantom folder: "a//b" alone must not make "a/" appear.
    assert folder_children(["a//b", "trailing/", "/lead", "x"], "") == ["x"]
    assert folder_children(["a//b", "a/c"], "") == ["a/"]
    assert folder_children(["a//b", "a/c"], "a") == ["c"]
    assert folder_children(["a/b//c"], "a") == []
