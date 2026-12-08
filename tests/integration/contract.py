# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""What the Hegemony UI does with a secret backend, replayed against a live one.

Every backend's integration module subclasses :class:`SecretBackendContract`, so
every backend runs the same flows. The helpers below make the calls the platform
API makes, in the same order (``apps/api/routers/secrets.py`` in the platform
repository): a create reads first and refuses an occupied path, an update reads,
merges and writes the whole mapping back, discovery walks ``list`` breadth-first.
A plugin that passes here works for every secret operation the UI offers.

The values follow the API's own rules: keys are identifiers, values are non-empty
strings, and folders the UI creates use letters, digits, ``_``, ``-``, ``.`` and
``/``. A claimed path only has to be safe, so it may hold a space.

A subclass provides two fixtures and declares what its backend can do:

- ``backend``: the backend instance under test
- ``area``: a path no other test uses, under which the test writes; it must be
  listable, so discovery can start from it
- ``supports_data_key_wrapping``: whether the backend wraps data keys (Vault
  Transit). Declared, not detected, so a plugin that loses the ability fails.
- ``max_value_bytes`` (optional): the longest value, in UTF-8 bytes, the store
  keeps in one key, when that is less than the 4096 the long-value test writes.

Tests that only make sense for one backend stay in that backend's module.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

import pytest

# A multi-line value, shaped like the SSH keys and certificates network automation
# stores, but plainly not a key (CONTRIBUTING.md, "Test fixtures").
MULTILINE = "-----BEGIN TEST DATA-----\nbm90LWEta2V5\nYWxzby1ub3Qta2V5\n-----END TEST DATA-----\n"

SPECIAL_VALUES = {
    "multiline": MULTILINE,
    "unicode": "Příliš žluťoučký kůň úpěl ďábelské ódy 🐎",
    "quotes": 'it\'s "quoted" and `ticked` \\ back\\slashed',
    "json_like": '{"user": "admin", "list": [1, 2]}',
    "spaces": "  leading and trailing  ",
    "symbols": "!@#$%^&*()[]{}<>?/|~=+;:,.",
    "long": "x" * 4096,
}


# --- The platform API's calls, step by step ----------------------------------------


def ui_create(backend: Any, path: str, values: Mapping[str, str]) -> None:
    """Create a secret: refuse an occupied path, then write."""
    if backend.read(path):
        raise AssertionError(f"create refused: {path} already holds unmanaged data")
    backend.write(path, dict(values))


def ui_claim(backend: Any, path: str) -> list[str]:
    """Claim data Hegemony did not write: it must exist; nothing is written."""
    data = backend.read(path)
    if not data:
        raise AssertionError(f"claim refused: nothing at {path}")
    return sorted(data)


def ui_update(
    backend: Any,
    path: str,
    values: Mapping[str, str] | None = None,
    keys_to_delete: tuple[str, ...] = (),
) -> None:
    """Change values, add keys and remove keys: read, merge, write back."""
    existing = backend.read(path) or {}
    missing = [key for key in keys_to_delete if key not in existing]
    if missing:
        raise AssertionError(f"update refused: {missing} not in the secret")
    merged = {**existing, **(values or {})}
    for key in keys_to_delete:
        merged.pop(key, None)
    if not merged:
        raise AssertionError("update refused: a secret cannot lose all its keys")
    backend.write(path, merged)


def ui_discover(backend: Any, root: str, max_depth: int = 6) -> list[str]:
    """Discovery: walk ``list`` breadth-first from ``root`` and return the leaves."""
    leaves: list[str] = []
    queue: list[tuple[str, int]] = [(root, 0)]
    while queue:
        path, depth = queue.pop(0)
        for entry in backend.list(path):
            name = str(entry)
            child = f"{path}/{name.rstrip('/')}" if path else name.rstrip("/")
            if name.endswith("/"):
                if depth + 1 <= max_depth:
                    queue.append((child, depth + 1))
            else:
                leaves.append(child)
    return leaves


# --- The contract ------------------------------------------------------------------


class SecretBackendContract:
    """The flows every backend must support. Not collected itself: no ``Test`` prefix."""

    supports_data_key_wrapping: ClassVar[bool]
    max_value_bytes: ClassVar[int | None] = None

    def test_connection_check_passes(self, backend: Any) -> None:
        backend.test()

    def test_create_then_reveal(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/router-admin"
        ui_create(backend, path, {"username": "admin", "password": "hunter2"})

        assert backend.read(path) == {"username": "admin", "password": "hunter2"}

    def test_create_refuses_an_occupied_path(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/taken"
        backend.write(path, {"password": "not-ours"})

        with pytest.raises(AssertionError, match="already holds"):
            ui_create(backend, path, {"password": "ours"})
        assert backend.read(path) == {"password": "not-ours"}

    def test_update_rotates_a_value_and_keeps_the_others(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/rotate"
        ui_create(backend, path, {"username": "admin", "password": "hunter2"})

        ui_update(backend, path, {"password": "rotated"})

        assert backend.read(path) == {"username": "admin", "password": "rotated"}

    def test_update_adds_a_key(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/add-key"
        ui_create(backend, path, {"username": "admin"})

        ui_update(backend, path, {"enable_secret": "hunter3"})

        assert backend.read(path) == {"username": "admin", "enable_secret": "hunter3"}

    def test_update_removes_a_key(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/remove-key"
        ui_create(backend, path, {"username": "admin", "password": "hunter2", "old": "x"})

        ui_update(backend, path, keys_to_delete=("old",))

        assert backend.read(path) == {"username": "admin", "password": "hunter2"}

    def test_update_changes_and_removes_in_one_save(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/both"
        ui_create(backend, path, {"a": "1", "b": "2", "c": "3"})

        ui_update(backend, path, {"a": "changed", "d": "4"}, keys_to_delete=("b",))

        assert backend.read(path) == {"a": "changed", "c": "3", "d": "4"}

    def test_many_updates_in_a_row(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/many"
        ui_create(backend, path, {"password": "v0"})

        for version in range(1, 4):
            ui_update(backend, path, {"password": f"v{version}"})

        assert backend.read(path) == {"password": "v3"}

    def test_delete_removes_the_secret(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/gone"
        ui_create(backend, path, {"password": "hunter2"})

        backend.delete(path)

        assert backend.read(path) is None
        assert "gone" not in backend.list(f"{area}/orgs/acme/secrets")
        backend.delete(path)  # deleting twice is not an error

    def test_create_again_after_delete(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/reborn"
        ui_create(backend, path, {"password": "first", "extra": "x"})
        backend.delete(path)

        ui_create(backend, path, {"password": "second"})

        assert backend.read(path) == {"password": "second"}

    def test_claim_reads_data_written_outside_hegemony(self, backend: Any, area: str) -> None:
        # Claimed paths only pass the API's safety checks, so a space is allowed.
        path = f"{area}/legacy store/core switch"
        backend.write(path, {"community": "public", "password": "hunter2"})

        assert ui_claim(backend, path) == ["community", "password"]
        assert backend.read(path) == {"community": "public", "password": "hunter2"}

    def test_claim_refuses_an_empty_path(self, backend: Any, area: str) -> None:
        with pytest.raises(AssertionError, match="nothing at"):
            ui_claim(backend, f"{area}/legacy/nothing-here")

    def test_discovery_finds_every_secret(self, backend: Any, area: str) -> None:
        expected = {
            f"{area}/orgs/acme/secrets/db",
            f"{area}/orgs/acme/secrets/snmp",
            f"{area}/orgs/acme/secrets/lab/router-1",
            f"{area}/orgs/globex/secrets/db",
            f"{area}/shared",
        }
        for path in expected:
            backend.write(path, {"value": path.rsplit("/", 1)[-1]})

        found = set(ui_discover(backend, area))

        assert found == expected
        for path in found:
            assert backend.read(path) == {"value": path.rsplit("/", 1)[-1]}

    def test_listing_one_folder(self, backend: Any, area: str) -> None:
        backend.write(f"{area}/orgs/acme/secrets/db", {"value": "1"})
        backend.write(f"{area}/orgs/acme/secrets/lab/router-1", {"value": "2"})

        assert sorted(backend.list(f"{area}/orgs/acme/secrets")) == ["db", "lab/"]
        assert backend.list(f"{area}/orgs/nobody") == []

    def test_missing_secret(self, backend: Any, area: str) -> None:
        assert backend.read(f"{area}/orgs/acme/secrets/never-written") is None
        backend.delete(f"{area}/orgs/acme/secrets/never-written")

    def test_values_survive_a_roundtrip(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme/secrets/special-values"
        longest = min(
            len(SPECIAL_VALUES["long"]), self.max_value_bytes or len(SPECIAL_VALUES["long"])
        )
        values = {**SPECIAL_VALUES, "long": "x" * longest}
        ui_create(backend, path, values)

        assert backend.read(path) == values

        ui_update(backend, path, {"multiline": MULTILINE + "more\n"})
        assert backend.read(path) == {**values, "multiline": MULTILINE + "more\n"}

    def test_folder_names_the_ui_allows(self, backend: Any, area: str) -> None:
        path = f"{area}/orgs/acme-corp/secrets/lab_1/router.example-2"
        ui_create(backend, path, {"api_token": "tok", "SNMP_v3_auth": "hunter2"})

        assert backend.read(path) == {"api_token": "tok", "SNMP_v3_auth": "hunter2"}
        assert backend.list(f"{area}/orgs/acme-corp/secrets/lab_1") == ["router.example-2"]

    def test_data_key_wrapping(self, backend: Any, area: str) -> None:
        from hegemony_secret_sdk import DataKeyWrappingSecretBackend

        if not self.supports_data_key_wrapping:
            assert not isinstance(backend, DataKeyWrappingSecretBackend)
            pytest.skip("this backend has no key-wrapping service")

        assert isinstance(backend, DataKeyWrappingSecretBackend)
        # Transit key names allow no "/": derive one from the area.
        key_name = area.replace("/", "-") + "-tf-state"
        plaintext, wrapped = backend.wrap_data_key(key_name)
        plaintext2, wrapped2 = backend.wrap_data_key(key_name)

        assert len(plaintext) == 32
        assert plaintext != plaintext2
        assert backend.unwrap_data_key(key_name, wrapped) == plaintext
        assert backend.unwrap_data_key(key_name, wrapped2) == plaintext2
