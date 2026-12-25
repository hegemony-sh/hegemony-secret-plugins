# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Bitwarden backend's logic, against an in-memory stand-in for ``bw serve``.

The process handling lives in ``test_bitwarden_cli.py``; a real Vaultwarden server
and the real CLI are exercised by ``tests/integration/test_bitwarden_integration.py``.
"""

from __future__ import annotations

import copy
import itertools
from collections.abc import Mapping
from typing import Any

import pytest

from hegemony_secret_bitwarden import (
    BitwardenBackend,
    BitwardenCliError,
    BitwardenConfig,
    backend as backend_module,
    build_bitwarden_backend,
    register,
)
from hegemony_secret_bitwarden.backend import split_candidates

ORG = "11111111-1111-4111-8111-111111111111"
OTHER_ORG = "22222222-2222-4222-8222-222222222222"
NETWORK = "c0000000-0000-4000-8000-000000000001"
CORE = "c0000000-0000-4000-8000-000000000002"
FOREIGN = "c0000000-0000-4000-8000-000000000003"

CONFIG = {
    "server_url": "https://vault.example.test",
    "client_id": "user.00000000-0000-4000-8000-000000000000",
    "client_secret": "test-client-secret",
    "master_password": "test-master-password",
    "organization": "Acme",
}


class FakeCli:
    """The part of ``bw serve`` the backend uses, over in-memory data."""

    def __init__(self) -> None:
        self.organizations: list[dict[str, Any]] = [
            {"object": "organization", "id": ORG, "name": "Acme", "status": 2},
            {"object": "organization", "id": OTHER_ORG, "name": "Globex", "status": 2},
        ]
        self.collections: list[dict[str, Any]] = [
            {"id": NETWORK, "organizationId": ORG, "name": "Network"},
            {"id": CORE, "organizationId": ORG, "name": "Network/Core"},
            {"id": FOREIGN, "organizationId": OTHER_ORG, "name": "Network"},
        ]
        self.items: list[dict[str, Any]] = []
        self.calls: list[tuple[str, str]] = []
        self.restarts = 0
        self.closed = False
        self.refuse_writes = False
        # Older CLIs, for a user who may only view an item: the update reports
        # success but the server keeps the item as it was.
        self.ignore_updates = False
        # The CLI can list the vault as it was before a change for a while: the
        # next ``lag`` item listings after each change show the old items.
        self.lag = 0
        self._stale: list[dict[str, Any]] = []
        self._stale_left = 0
        # The CLI can list a new item before its fields: the next
        # ``fields_lag`` listings after a create show the new item without them.
        self.fields_lag = 0
        self._bare: dict[str, int] = {}
        self._ids = (f"i0000000-0000-4000-8000-{n:012d}" for n in itertools.count(1))

    def add(self, name: str, collections: list[str], **extra: Any) -> str:
        item = {
            "object": "item",
            "id": next(self._ids),
            "organizationId": ORG,
            "collectionIds": collections,
            "type": 2,
            "name": name,
            "notes": None,
            "secureNote": {"type": 0},
            "fields": [],
            **extra,
        }
        self.items.append(item)
        return item["id"]

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | None = None,
        body: Any = None,
    ) -> Any:
        self.calls.append((method, path))
        org = (query or {}).get("organizationid")
        if (method, path) == ("POST", "/sync"):
            return {"object": "message", "title": "Syncing complete."}
        if (method, path) == ("GET", "/list/object/organizations"):
            return {"object": "list", "data": copy.deepcopy(self.organizations)}
        if (method, path) == ("GET", "/list/object/collections"):
            data = [c for c in self.collections if c["organizationId"] == org]
            return {"object": "list", "data": copy.deepcopy(data)}
        if (method, path) == ("GET", "/list/object/items"):
            items = self.items
            if self._stale_left:
                self._stale_left -= 1
                items = self._stale
            data = copy.deepcopy(
                [i for i in items if i["organizationId"] == org and not i.get("deletedDate")]
            )
            for item in data:
                if self._bare.get(item["id"]):
                    self._bare[item["id"]] -= 1
                    item["fields"] = []
            return {"object": "list", "data": data}
        if self.refuse_writes and method in ("POST", "PUT", "DELETE"):
            raise BitwardenCliError("Bitwarden CLI: You do not have permission to edit this.")
        if self.lag and method in ("POST", "PUT", "DELETE") and not self._stale_left:
            self._stale = copy.deepcopy(self.items)
            self._stale_left = self.lag
        if (method, path) == ("POST", "/object/item"):
            item = {**copy.deepcopy(body), "id": next(self._ids), "object": "item"}
            self.items.append(item)
            if self.fields_lag:
                self._bare[item["id"]] = self.fields_lag
            return item
        if path.startswith("/object/item/"):
            item_id = path.rsplit("/", 1)[1]
            index = next((n for n, i in enumerate(self.items) if i["id"] == item_id), None)
            if index is None or self.items[index].get("deletedDate"):
                raise BitwardenCliError("Bitwarden CLI: Not found.", not_found=True)
            if method == "PUT":
                if self.ignore_updates:
                    return copy.deepcopy(self.items[index])
                self.items[index] = {**copy.deepcopy(body), "id": item_id}
                return self.items[index]
            if method == "DELETE":
                self.items[index]["deletedDate"] = "2026-01-01T00:00:00.000Z"
                return None
        raise AssertionError(f"unexpected request {method} {path}")

    def restart(self) -> None:
        self.restarts += 1

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def cli() -> FakeCli:
    return FakeCli()


@pytest.fixture(autouse=True)
def quick_settle(monkeypatch):
    monkeypatch.setattr(backend_module, "_SETTLE_POLL_SECONDS", 0.001)


def make(cli: FakeCli, *, settle_timeout: float = 5.0, **overrides: Any) -> BitwardenBackend:
    return BitwardenBackend(
        BitwardenConfig.from_dict({**CONFIG, **overrides}),
        cli=cli,
        settle_timeout=settle_timeout,
    )


# --- registration and config -----------------------------------------------------


class FakeRegistry:
    api_version = 1

    def __init__(self) -> None:
        self.registered: dict[str, dict[str, Any]] = {}

    def register_backend_type(self, **kwargs: Any) -> None:
        self.registered[kwargs["backend_type"]] = kwargs


def test_register_adds_the_bitwarden_backend_type():
    registry = FakeRegistry()
    register(registry)
    info = registry.registered["bitwarden"]
    assert info["factory"] is build_bitwarden_backend
    schema = info["config_schema"]
    assert schema["required"] == [
        "server_url",
        "client_id",
        "client_secret",
        "master_password",
        "organization",
    ]
    secret_refs = {k for k, v in schema["properties"].items() if v.get("x_secret_ref")}
    assert secret_refs == {"client_secret", "master_password"}


def test_factory_builds_without_starting_the_cli():
    # Building must be cheap: the host builds backends it may never use.
    backend = build_bitwarden_backend(dict(CONFIG))
    assert isinstance(backend, BitwardenBackend)
    backend.close()


def test_config_defaults_and_normalization():
    config = BitwardenConfig.from_dict(
        {**CONFIG, "server_url": " https://vault.example.test/ ", "bw_path": " ", "timeout": "5"}
    )
    assert config.server_url == "https://vault.example.test"
    assert config.bw_path == "bw"
    assert config.timeout == 5
    assert config.cache_ttl_seconds == 30
    assert config.ca_cert_file is None


def test_config_repr_does_not_print_credentials():
    text = repr(BitwardenConfig.from_dict(CONFIG))
    assert "test-client-secret" not in text
    assert "test-master-password" not in text


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"server_url": "http://vault.example.test"}, "https://"),
        ({"server_url": "https://user:pw@vault.example.test"}, "without credentials"),
        ({"server_url": "https\n://vault.example.test"}, "https://"),
        ({"server_url": "https://vault.exa\tmple.test"}, "https://"),
        ({"server_url": ""}, "missing server_url"),
        ({"client_id": "organization.abc"}, "personal API key"),
        ({"master_password": ""}, "missing master_password"),
        ({"organization": " "}, "missing organization"),
        ({"timeout": "soon"}, "non-numeric timeout"),
        ({"timeout": 0}, "at least 1"),
        ({"cache_ttl_seconds": -1}, "at least 0"),
        ({"cache_ttl_seconds": True}, "non-numeric"),
    ],
)
def test_config_rejects_bad_values(overrides, message):
    with pytest.raises(ValueError, match=message):
        BitwardenConfig.from_dict({**CONFIG, **overrides})


def test_an_address_the_url_parser_rejects_does_not_leak_its_credentials():
    # urlsplit's own error quotes the whole netloc, user and password included.
    with pytest.raises(ValueError, match="https://") as caught:
        BitwardenConfig.from_dict({**CONFIG, "server_url": "https://user:pw@vault.test\uff0fx"})
    assert "pw" not in str(caught.value)
    assert caught.value.__context__ is None or "pw" not in str(caught.value.__context__)


def test_the_longest_value_is_the_longest_the_server_accepts():
    # Bitwarden's limit is on the encrypted form: "2.<iv>|<data>|<mac>" in base64.
    assert backend_module.MAX_VALUE_BYTES == 3695
    assert backend_module._encrypted_length("x" * 3695) <= 5000
    assert backend_module._encrypted_length("x" * 3696) > 5000
    # The 4096 characters that Bitwarden's cloud refused came to 5556.
    assert backend_module._encrypted_length("x" * 4096) == 5556


def test_a_value_too_long_for_bitwarden_is_refused_before_sending(cli):
    cli.add("db", [NETWORK], notes="built-in")
    backend = make(cli)
    # Built-in notes hold more than a custom field.
    backend.write("Network/db", {"k": "x" * 3695, "notes": "n" * 7439})
    assert backend.read("Network/db") == {"k": "x" * 3695, "notes": "n" * 7439}
    calls = len(cli.calls)

    # A new item keeps "notes" in a custom field, so the field limit applies.
    with pytest.raises(ValueError, match="'notes' is too long.*at most 3695 bytes"):
        backend.write("Network/new", {"notes": "n" * 3696})
    assert [i["name"] for i in cli.items] == ["db"]

    with pytest.raises(ValueError, match="value for key 'k' is too long") as caught:
        backend.write("Network/db", {"k": "s3cret" * 700})
    assert "s3cret" not in str(caught.value)
    # Multi-byte characters count as their UTF-8 bytes.
    with pytest.raises(ValueError, match="at most 3695 bytes"):
        backend.write("Network/db", {"k": "ž" * 1848})
    with pytest.raises(ValueError, match="at most 7439 bytes"):
        backend.write("Network/db", {"notes": "n" * 7440})
    with pytest.raises(ValueError, match="key is too long"):
        backend.write("Network/db", {"k" * 3696: "v"})
    # No change was sent: only the lookups that decide where "notes" goes.
    assert not [c for c in cli.calls[calls:] if c[0] in ("POST", "PUT") and c[1] != "/sync"]


def test_master_password_keeps_its_whitespace():
    config = BitwardenConfig.from_dict({**CONFIG, "master_password": " spaced "})
    assert config.master_password == " spaced "


# --- paths -------------------------------------------------------------------------


def test_split_candidates_prefers_the_longest_collection():
    collections = {NETWORK: "Network", CORE: "Network/Core"}
    assert split_candidates("Network/Core/db", collections) == [
        (CORE, "db"),
        (NETWORK, "Core/db"),
    ]
    assert split_candidates(f"{NETWORK}/db", collections) == [(NETWORK, "db")]
    assert split_candidates("Elsewhere/db", collections) == []


@pytest.mark.parametrize("path", ["", "db", "/db", "Network/", "Network"])
def test_split_candidates_rejects_malformed_paths(path):
    with pytest.raises(ValueError, match="<collection>/<item>"):
        split_candidates(path, {NETWORK: "Network"})


# --- read --------------------------------------------------------------------------


def test_read_returns_login_fields_and_custom_fields_but_never_the_totp_seed(cli):
    cli.add(
        "Core Switch",
        [NETWORK],
        type=1,
        notes="rack 12",
        login={"username": "admin", "password": "hunter2", "totp": "JBSWY3DPEHPK3PXP"},
        fields=[{"type": 0, "name": "enable", "value": "hunter3"}],
    )
    assert make(cli).read("Network/Core Switch") == {
        "username": "admin",
        "password": "hunter2",
        "notes": "rack 12",
        "enable": "hunter3",
    }


def test_read_field_rules(cli):
    cli.add(
        "rules",
        [NETWORK],
        type=1,
        login={"username": "admin", "password": "builtin"},
        fields=[
            {"type": 1, "name": "password", "value": "custom wins"},
            {"type": 0, "name": "dup", "value": "first"},
            {"type": 0, "name": "dup", "value": "second"},
            {"type": 2, "name": "flag", "value": True},
            {"type": 3, "name": "linked", "value": None, "linkedId": 100},
            {"type": 0, "name": "", "value": "nameless"},
            {"type": 0, "name": "empty", "value": None},
        ],
    )
    assert make(cli).read("Network/rules") == {
        "username": "admin",
        "password": "custom wins",
        "dup": "first",
        "flag": "true",
    }


def test_read_ssh_key_item(cli):
    cli.add(
        "jump host",
        [NETWORK],
        type=5,
        sshKey={
            "privateKey": "PRIVATE",
            "publicKey": "ssh-ed25519 AAAA",
            "keyFingerprint": "SHA256:x",
        },
    )
    assert make(cli).read("Network/jump host") == {
        "private_key": "PRIVATE",
        "public_key": "ssh-ed25519 AAAA",
        "fingerprint": "SHA256:x",
    }


def test_read_missing_returns_none_and_malformed_raises(cli):
    backend = make(cli)
    assert backend.read("Network/missing") is None
    assert backend.read("Nowhere/item") is None
    with pytest.raises(ValueError, match="<collection>/<item>"):
        backend.read("no-slash")


def test_read_ignores_trash_and_other_organizations(cli):
    cli.add("trashed", [NETWORK], deletedDate="2026-01-01T00:00:00.000Z")
    foreign = cli.add("foreign", [FOREIGN])
    cli.items[-1]["organizationId"] = OTHER_ORG
    backend = make(cli)
    assert backend.read("Network/trashed") is None
    assert backend.read("Network/foreign") is None
    assert backend.read(f"Network/{foreign}") is None


def test_read_requires_the_item_to_be_in_the_named_collection(cli):
    cli.add("db", [CORE], fields=[{"type": 1, "name": "k", "value": "v"}])
    backend = make(cli)
    assert backend.read("Network/Core/db") == {"k": "v"}
    assert backend.read("Network/db") is None


def test_ambiguous_names_are_an_error_and_ids_resolve_them(cli):
    first = cli.add("twin", [NETWORK], fields=[{"type": 1, "name": "n", "value": "1"}])
    cli.add("twin", [NETWORK], fields=[{"type": 1, "name": "n", "value": "2"}])
    backend = make(cli)
    with pytest.raises(ValueError, match="ambiguous"):
        backend.read("Network/twin")
    assert backend.read(f"Network/{first}") == {"n": "1"}
    assert backend.read(f"{NETWORK}/{first}") == {"n": "1"}


def test_a_path_matching_through_two_splits_is_ambiguous(cli):
    cli.add("db", [CORE])
    cli.add("Core/db", [NETWORK])
    with pytest.raises(ValueError, match="ambiguous"):
        make(cli).read("Network/Core/db")


def test_one_item_in_two_matching_collections_is_not_ambiguous(cli):
    cli.add("db", [CORE, NETWORK], fields=[{"type": 1, "name": "k", "value": "v"}])
    assert make(cli).read("Network/Core/db") == {"k": "v"}


# --- caching -----------------------------------------------------------------------


def _syncs(cli: FakeCli) -> int:
    return cli.calls.count(("POST", "/sync"))


def test_reads_share_one_sync_within_the_ttl(cli):
    cli.add("db", [NETWORK], fields=[{"type": 1, "name": "k", "value": "v"}])
    backend = make(cli)
    for _ in range(3):
        assert backend.read("Network/db") == {"k": "v"}
    assert _syncs(cli) == 1


def test_a_miss_on_a_cached_copy_syncs_once_more(cli):
    backend = make(cli)
    assert backend.read("Network/db") is None
    cli.add("db", [NETWORK], fields=[{"type": 1, "name": "k", "value": "new"}])
    assert backend.read("Network/db") == {"k": "new"}
    assert _syncs(cli) == 2


def test_ttl_zero_syncs_on_every_read(cli):
    cli.add("db", [NETWORK])
    backend = make(cli, cache_ttl_seconds=0)
    backend.read("Network/db")
    backend.read("Network/db")
    assert _syncs(cli) == 2


def test_the_ttl_expires(cli, monkeypatch):
    cli.add("db", [NETWORK])
    clock = [1000.0]
    monkeypatch.setattr("hegemony_secret_bitwarden.backend.time.monotonic", lambda: clock[0])
    backend = make(cli, cache_ttl_seconds=10)
    backend.read("Network/db")
    clock[0] += 9
    backend.read("Network/db")
    assert _syncs(cli) == 1
    clock[0] += 2
    backend.read("Network/db")
    assert _syncs(cli) == 2


# --- write -------------------------------------------------------------------------


def test_write_creates_a_secure_note_with_hidden_fields(cli):
    backend = make(cli)
    backend.write("Network/db", {"user": "svc", "port": 5432})
    (item,) = cli.items
    assert item["type"] == 2
    assert item["organizationId"] == ORG
    assert item["collectionIds"] == [NETWORK]
    assert item["name"] == "db"
    assert item["fields"] == [
        {"type": 1, "name": "user", "value": "svc", "linkedId": None},
        {"type": 1, "name": "port", "value": "5432", "linkedId": None},
    ]
    assert backend.read("Network/db") == {"user": "svc", "port": "5432"}


def test_write_puts_a_new_item_in_the_most_specific_collection(cli):
    make(cli).write("Network/Core/db", {"k": "v"})
    assert cli.items[0]["collectionIds"] == [CORE]
    assert cli.items[0]["name"] == "db"


def test_write_replaces_the_fields_of_an_existing_secure_note(cli):
    item_id = cli.add(
        "db",
        [NETWORK],
        notes="kept",
        favorite=True,
        fields=[{"type": 1, "name": "old", "value": "x"}],
    )
    backend = make(cli)
    backend.write("Network/db", {"notes": "kept", "new": "y"})
    (item,) = cli.items
    assert item["id"] == item_id
    # The built-in notes stay built-in while the "notes" key is kept.
    assert item["notes"] == "kept"
    assert item["fields"] == [{"type": 1, "name": "new", "value": "y", "linkedId": None}]
    assert item["favorite"] is True
    assert item["collectionIds"] == [NETWORK]
    assert backend.read("Network/db") == {"notes": "kept", "new": "y"}

    backend.write("Network/db", {"notes": "changed", "new": "y"})
    assert cli.items[0]["notes"] == "changed"
    assert backend.read("Network/db") == {"notes": "changed", "new": "y"}


def test_write_without_the_notes_key_removes_the_notes(cli):
    cli.add("db", [NETWORK], notes="old text", fields=[{"type": 1, "name": "a", "value": "1"}])
    backend = make(cli)

    backend.write("Network/db", {"a": "1"})

    assert cli.items[0]["notes"] is None
    assert backend.read("Network/db") == {"a": "1"}


def test_a_notes_custom_field_stays_a_custom_field(cli):
    cli.add(
        "db",
        [NETWORK],
        notes="hidden under the field",
        fields=[{"type": 1, "name": "notes", "value": "field"}],
    )
    backend = make(cli)
    assert backend.read("Network/db") == {"notes": "field"}

    backend.write("Network/db", {"notes": "new"})
    assert cli.items[0]["notes"] is None
    assert backend.read("Network/db") == {"notes": "new"}

    backend.write("Network/db", {"other": "x"})
    assert backend.read("Network/db") == {"other": "x"}


def test_write_refuses_items_that_are_not_secure_notes(cli):
    cli.add("router", [NETWORK], type=1, login={"username": "admin", "password": "hunter2"})
    with pytest.raises(ValueError, match="Login item"):
        make(cli).write("Network/router", {"password": "x"})
    assert cli.items[0]["login"]["password"] == "hunter2"


def test_write_errors(cli):
    backend = make(cli)
    with pytest.raises(ValueError, match="collection not found"):
        backend.write("Nowhere/db", {"k": "v"})
    with pytest.raises(ValueError, match="non-empty strings"):
        backend.write("Network/db", {"": "v"})
    assert cli.items == []


def test_write_starts_from_a_fresh_sync_and_a_refusal_surfaces(cli):
    backend = make(cli)
    backend.read("Network/db")
    syncs = _syncs(cli)
    cli.refuse_writes = True
    with pytest.raises(BitwardenCliError, match="permission"):
        backend.write("Network/db", {"k": "v"})
    assert _syncs(cli) == syncs + 1


def test_update_the_server_silently_ignored_is_an_error(cli):
    backend = make(cli, settle_timeout=0.05)
    backend.write("Network/db", {"password": "orig"})
    cli.ignore_updates = True

    with pytest.raises(BitwardenCliError, match="did not save the change to 'db'") as caught:
        backend.write("Network/db", {"password": "changed"})

    assert "changed" not in str(caught.value)
    assert backend.read("Network/db") == {"password": "orig"}


def test_create_refuses_two_collections_with_the_same_name(cli):
    twin = "c0000000-0000-4000-8000-000000000009"
    cli.collections.append({"id": twin, "organizationId": ORG, "name": "Network"})
    backend = make(cli)

    with pytest.raises(ValueError, match="'Network' is ambiguous"):
        backend.write("Network/db", {"password": "x"})
    assert cli.items == []

    backend.write(f"{twin}/db", {"password": "x"})
    assert cli.items[0]["collectionIds"] == [twin]


def test_a_create_the_cli_has_not_listed_yet_is_not_hidden_by_the_cache(cli):
    backend = make(cli, settle_timeout=0.01, cache_ttl_seconds=3600)
    cli.lag = 1_000_000
    backend.write("Network/db", {"password": "x"})
    cli._stale_left = 0  # bw catches up

    assert "db" in backend.list("Network")


def test_reads_see_each_change_while_the_cli_lists_old_data(cli):
    cli.lag = 3
    backend = make(cli)

    backend.write("Network/db", {"user": "admin", "password": "orig"})
    assert backend.read("Network/db") == {"user": "admin", "password": "orig"}

    backend.write("Network/db", {"user": "admin", "password": "rotated"})
    assert backend.read("Network/db") == {"user": "admin", "password": "rotated"}

    backend.delete("Network/db")
    assert backend.read("Network/db") is None

    backend.write("Network/db", {"password": "again"})
    assert backend.read("Network/db") == {"password": "again"}
    assert len(cli.items) == 2  # the trashed one and the new one, no duplicate


def test_a_create_waits_until_the_cli_lists_the_new_fields(cli):
    cli.fields_lag = 3
    backend = make(cli)

    backend.write("Network/db", {"username": "admin", "old": "x"})

    assert backend.read("Network/db") == {"username": "admin", "old": "x"}


def test_a_change_the_cli_never_lists_only_warns(cli, caplog):
    backend = make(cli, settle_timeout=0.05)
    backend.write("Network/old", {"password": "orig"})
    cli.lag = 1_000_000

    backend.write("Network/new", {"password": "orig"})
    backend.delete("Network/old")

    assert "did not list the new item 'new'" in caplog.text
    assert "still lists the deleted item 'old'" in caplog.text


def test_write_drops_the_cached_copy(cli):
    backend = make(cli)
    backend.write("Network/db", {"k": "1"})
    backend.write("Network/db", {"k": "2"})
    assert backend.read("Network/db") == {"k": "2"}


# --- delete ------------------------------------------------------------------------


def test_delete_moves_the_item_to_the_trash(cli):
    cli.add("db", [NETWORK])
    backend = make(cli)
    backend.delete("Network/db")
    assert cli.items[0]["deletedDate"]
    assert backend.read("Network/db") is None


def test_delete_of_a_missing_item_is_not_an_error(cli):
    make(cli).delete("Network/db")
    assert ("DELETE", "/object/item/") not in cli.calls


def test_delete_tolerates_a_concurrent_delete_but_not_other_failures(cli, monkeypatch):
    cli.add("db", [NETWORK])
    backend = make(cli)
    original = cli.request

    def gone(method: str, path: str, **kwargs: Any) -> Any:
        if method == "DELETE":
            raise BitwardenCliError("Bitwarden CLI: Not found.", not_found=True)
        return original(method, path, **kwargs)

    monkeypatch.setattr(cli, "request", gone)
    backend.delete("Network/db")

    cli.refuse_writes = True
    monkeypatch.setattr(cli, "request", original)
    with pytest.raises(BitwardenCliError, match="permission"):
        backend.delete("Network/db")


# --- list --------------------------------------------------------------------------


def test_list_walks_collection_names_and_item_names_as_a_tree(cli):
    cli.add("Core Switch", [NETWORK])
    cli.add("acme/secrets/db", [NETWORK])
    cli.add("acme/secrets/snmp", [NETWORK])
    cli.add("acme/lab/router-1", [NETWORK])
    cli.add("db", [CORE])
    backend = make(cli)
    assert backend.list("") == ["Network/"]
    assert backend.list("Network") == ["Core/", "acme/", "Core Switch"]
    assert backend.list("Network/") == ["Core/", "acme/", "Core Switch"]
    assert backend.list("Network/acme") == ["lab/", "secrets/"]
    assert backend.list("Network/acme/secrets") == ["db", "snmp"]
    assert backend.list("Network/Core") == ["db"]
    # By id: the collection's own items; nested collections hang off names only.
    assert backend.list(NETWORK) == ["acme/", "Core Switch"]
    assert backend.list("Network/nobody") == []
    assert backend.list("Elsewhere") == []


def test_list_follows_the_platform_discovery_walk(cli):
    # The host walks list() breadth-first: entries ending in "/" are containers.
    for name in ("acme/secrets/db", "acme/secrets/lab/router-1", "shared"):
        cli.add(name, [NETWORK])
    cli.add("db", [CORE])
    backend = make(cli)
    found, queue = set(), [""]
    while queue:
        prefix = queue.pop()
        for entry in backend.list(prefix):
            full = f"{prefix}/{entry}" if prefix else entry
            if entry.endswith("/"):
                queue.append(full.rstrip("/"))
            else:
                found.add(full)
    assert found == {
        "Network/acme/secrets/db",
        "Network/acme/secrets/lab/router-1",
        "Network/shared",
        "Network/Core/db",
    }
    for path in found:
        assert backend.read(path) is not None


# --- organization and test() -------------------------------------------------------


def test_organization_by_name_or_id(cli):
    cli.add("db", [NETWORK])
    assert make(cli, organization=ORG).read("Network/db") is not None
    with pytest.raises(ValueError, match="not found"):
        make(cli, organization="Initech").read("Network/db")
    cli.organizations.append({"id": "33333333-3333-4333-8333-333333333333", "name": "Acme"})
    with pytest.raises(ValueError, match="ambiguous"):
        make(cli).read("Network/db")


def test_unconfirmed_membership_is_reported(cli):
    cli.organizations[0]["status"] = 1
    with pytest.raises(ValueError, match="not\\s+confirmed"):
        make(cli).test()


def test_test_starts_the_cli_afresh_and_reads_the_organization(cli):
    backend = make(cli)
    backend.test()
    assert cli.restarts == 1
    assert ("GET", "/list/object/items") in cli.calls


def test_check_health_reads_like_a_secret_read_and_keeps_the_cli_running(cli, monkeypatch):
    cli.add("db", [NETWORK])
    backend = make(cli)
    backend.read("Network/db")
    calls = list(cli.calls)
    backend.check_health()
    assert (cli.calls, cli.restarts) == (calls, 0)

    # Once the cached vault is too old it takes a sync, and a failing one is reported.
    backend = make(cli, cache_ttl_seconds=0)
    backend.check_health()
    assert cli.calls.count(("POST", "/sync")) == 2

    def down(*_args, **_kwargs):
        raise BitwardenCliError("server unreachable")

    monkeypatch.setattr(cli, "request", down)
    with pytest.raises(BitwardenCliError, match="unreachable"):
        backend.check_health()
    assert cli.restarts == 0


def test_close_stops_the_cli(cli):
    backend = make(cli)
    backend.close()
    assert cli.closed
