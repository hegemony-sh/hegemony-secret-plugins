# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bitwarden secret backend: organization collections as folders, items as secrets.

A reference path is ``"<collection>/<item>"``. Both parts are names, or ids when a name
is not unique. Collection names may themselves contain ``/`` (that is how Bitwarden
nests collections), so a path can split in more than one place; see
:func:`split_candidates`. A ``/`` in an item name is browsed as a folder.

The backend works on a snapshot of one organization's collections and items, taken
from the Bitwarden CLI after a vault sync. Reads reuse a snapshot for
``cache_ttl_seconds``; writes and deletes always start from a fresh one.

Right after a change, the CLI can still list the vault as it was before (seen with
``bw`` 2026.6 on a slow machine). Every write and delete therefore waits until a fresh
snapshot shows its own change, so a read that follows sees it.
"""

from __future__ import annotations

import builtins
import logging
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from hegemony_secret_sdk import folder_children

from ._bw import BitwardenCliError, BwServe

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_CACHE_TTL_SECONDS = 30
DEFAULT_BW_PATH = "bw"
# How long a write waits for the CLI to list its own change, and how often it looks.
DEFAULT_SETTLE_TIMEOUT_SECONDS = 15.0
_SETTLE_POLL_SECONDS = 0.25

# The Bitwarden server refuses a custom field whose name or value is longer than
# 5000 characters once encrypted, and notes longer than 10000. Vaultwarden does
# not check, but a secret should fit wherever it may be moved.
_MAX_ENCRYPTED_FIELD = 5000
_MAX_ENCRYPTED_NOTES = 10000


def _check_length(name: str, value: str, limit: int) -> None:
    if _encrypted_length(value) > limit:
        # Never the value itself: it is the secret.
        raise ValueError(
            f"Bitwarden secret value for key {name!r} is too long: Bitwarden "
            f"stores at most {_max_plain_bytes(limit)} bytes (UTF-8) in it"
        )


def _check_lengths(fields: Mapping[str, str]) -> None:
    """Refuse a custom field value Bitwarden would not store."""
    for name, value in fields.items():
        _check_length(name, value, _MAX_ENCRYPTED_FIELD)


def _encrypted_length(text: str) -> int:
    """How long ``text`` is once encrypted: ``2.<iv>|<data>|<mac>``, each in base64.

    AES-CBC pads the UTF-8 bytes to the next 16-byte block; the IV is 16 bytes and
    the HMAC 32.
    """
    padded = (len(text.encode()) // 16 + 1) * 16
    return len("2.") + 24 + len("|") + 4 * -(-padded // 3) + len("|") + 44


def _max_plain_bytes(limit: int) -> int:
    """The longest UTF-8 text, in bytes, whose encrypted form fits in ``limit``."""
    size = 0
    while _encrypted_length("x" * (size + 1)) <= limit:
        size += 1
    return size


#: The longest secret value, in UTF-8 bytes, Bitwarden stores in one field.
MAX_VALUE_BYTES = _max_plain_bytes(_MAX_ENCRYPTED_FIELD)

_ITEM_LOGIN = 1
_ITEM_SECURE_NOTE = 2
_ITEM_SSH_KEY = 5
_ITEM_TYPE_NAMES = {
    1: "Login",
    2: "Secure Note",
    3: "Card",
    4: "Identity",
    5: "SSH key",
}

_FIELD_HIDDEN = 1
_FIELD_LINKED = 3

_MEMBERSHIP_CONFIRMED = 2

_PATH_FORMAT = "Bitwarden secret path must be '<collection>/<item>'"


def _normalize_int(name: str, value: Any, default: int, minimum: int) -> int:
    """Coerce a configured integer, or raise a clear error."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(str(value).strip())
    except ValueError:
        raise ValueError(f"Bitwarden backend config has a non-numeric {name}") from None
    if number < minimum:
        raise ValueError(f"Bitwarden backend config {name} must be at least {minimum}")
    return number


def _required(config: Mapping[str, Any], name: str) -> str:
    value = config.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Bitwarden backend config is missing {name}")
    return value


def _optional(config: Mapping[str, Any], name: str) -> str | None:
    value = config.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else None


@dataclass(frozen=True, repr=False)
class BitwardenConfig:
    """Configuration for a Bitwarden backend.

    Attributes:
        server_url: Base address of the server (e.g. "https://vault.bitwarden.com")
        client_id: Personal API key id of the service user ("user.<uuid>")
        client_secret: Personal API key secret of the service user
        master_password: Master password of the service user; unlocks the vault
        organization: Name or id of the organization whose collections are used
        cache_ttl_seconds: How long reads reuse a snapshot (0 disables)
        timeout: Per-request timeout in seconds
        bw_path: The Bitwarden CLI executable
        ca_cert_file: Optional path to a CA certificate bundle the CLI trusts
    """

    server_url: str
    client_id: str
    client_secret: str
    master_password: str
    organization: str
    cache_ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS
    timeout: int = DEFAULT_TIMEOUT_SECONDS
    bw_path: str = DEFAULT_BW_PATH
    ca_cert_file: str | None = None

    def __repr__(self) -> str:
        # The dataclass default would print the API key secret and the master password.
        return f"BitwardenConfig(server_url={self.server_url!r}, <credentials redacted>)"

    @classmethod
    def from_dict(cls, config: Mapping[str, Any]) -> BitwardenConfig:
        """Create a :class:`BitwardenConfig` from a dictionary resolved by the host.

        Raises:
            ValueError: If a required value is missing or a value is malformed.
        """
        server_url = _required(config, "server_url").strip().rstrip("/")
        try:
            parts = urlsplit(server_url)
        except ValueError:
            # The parser's message quotes the address, credentials included.
            parts = None
        if (
            parts is None
            # urlsplit drops tabs and newlines before it parses, but the address is
            # used as given: refuse any whitespace or control character in it.
            or any(character.isspace() or not character.isprintable() for character in server_url)
            or parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
        ):
            # The CLI itself refuses http:// addresses.
            raise ValueError(
                "Bitwarden backend config server_url must be an https:// address "
                "without credentials, query or fragment, e.g. https://vault.bitwarden.com"
            )
        client_id = _required(config, "client_id").strip()
        if not client_id.startswith("user."):
            raise ValueError(
                "Bitwarden backend config client_id must be a personal API key id "
                "('user.<id>'). An organization API key cannot unlock vault items."
            )
        return cls(
            server_url=server_url,
            client_id=client_id,
            client_secret=_required(config, "client_secret").strip(),
            # Not stripped: surrounding whitespace is a legal part of a master password.
            master_password=_required(config, "master_password"),
            organization=_required(config, "organization").strip(),
            cache_ttl_seconds=_normalize_int(
                "cache_ttl_seconds", config.get("cache_ttl_seconds"), DEFAULT_CACHE_TTL_SECONDS, 0
            ),
            timeout=_normalize_int("timeout", config.get("timeout"), DEFAULT_TIMEOUT_SECONDS, 1),
            bw_path=_optional(config, "bw_path") or DEFAULT_BW_PATH,
            ca_cert_file=_optional(config, "ca_cert_file"),
        )


def split_candidates(path: str, collections: Mapping[str, str]) -> list[tuple[str, str]]:
    """Every way ``path`` splits into a known collection and an item reference.

    Args:
        path: Reference path in ``"<collection>/<item>"`` form.
        collections: Mapping of collection id to collection name.

    Returns:
        ``(collection_id, item)`` pairs, longest collection prefix first. A collection
        matches by name or by id. Empty when no collection is a prefix of ``path``.

    Raises:
        ValueError: If ``path`` is not two non-empty parts separated by ``/``.
    """
    head, separator, tail = path.partition("/")
    if not separator or not head or not tail:
        raise ValueError(f"{_PATH_FORMAT}, got: {path!r}")
    found: dict[tuple[str, str], int] = {}
    for collection_id, name in collections.items():
        for prefix in (name, collection_id):
            if prefix and len(path) > len(prefix) + 1 and path.startswith(prefix + "/"):
                pair = (collection_id, path[len(prefix) + 1 :])
                found[pair] = max(found.get(pair, 0), len(prefix))
    return sorted(found, key=lambda pair: (-found[pair], pair))


class Cli(Protocol):
    """What the backend needs from ``bw serve`` (see :class:`BwServe`)."""

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | None = None,
        body: Any = None,
    ) -> Any:
        """Send one request to ``bw serve`` and return its ``data`` member."""

    def restart(self) -> None:
        """Stop the CLI process and start it again on the next request."""

    def close(self) -> None:
        """Stop the CLI process and remove its private directory."""


@dataclass(frozen=True, repr=False)
class _Item:
    id: str
    name: str
    type: int
    collection_ids: frozenset[str]
    raw: Mapping[str, Any]


@dataclass(frozen=True, repr=False)
class _Snapshot:
    fetched_at: float
    organization_id: str
    collections: Mapping[str, str]
    items: tuple[_Item, ...]


def _text(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


class BitwardenBackend:
    """Secrets backend for a Bitwarden or Vaultwarden organization, through the CLI.

    Example:
        config = BitwardenConfig.from_dict({
            "server_url": "https://vault.bitwarden.com",
            "client_id": "user.00000000-0000-0000-0000-000000000000",
            "client_secret": "...",
            "master_password": "...",
            "organization": "Acme",
        })
        backend = BitwardenBackend(config)

        # Read a secret
        data = backend.read("Network/Core Switch")
        password = data["password"]
    """

    def __init__(
        self,
        config: BitwardenConfig,
        *,
        cli: Cli | None = None,
        settle_timeout: float = DEFAULT_SETTLE_TIMEOUT_SECONDS,
    ) -> None:
        """Initialize the backend. Nothing starts until the first call.

        Args:
            config: Bitwarden backend configuration
            cli: Optional ``bw serve`` handle, for tests
            settle_timeout: Seconds a write waits for the CLI to list its change
        """
        self._config = config
        self._settle_timeout = settle_timeout
        self._cli: Cli = cli or BwServe(
            bw_path=config.bw_path,
            server_url=config.server_url,
            client_id=config.client_id,
            client_secret=config.client_secret,
            master_password=config.master_password,
            ca_cert_file=config.ca_cert_file,
            timeout=config.timeout,
        )
        # Reentrant: write/delete hold it across their own snapshot refresh.
        self._lock = threading.RLock()
        self._snapshot: _Snapshot | None = None

    def close(self) -> None:
        """Stop the Bitwarden CLI process. The next call starts it again."""
        with self._lock:
            self._snapshot = None
            self._cli.close()

    # --- snapshot ---------------------------------------------------------------

    def _organization_id(self) -> str:
        wanted = self._config.organization
        organizations = self._cli.request("GET", "/list/object/organizations")
        listed = _mapping(organizations).get("data")
        matches = [
            org
            for org in (listed if isinstance(listed, list) else [])
            if isinstance(org, Mapping) and wanted in (org.get("id"), org.get("name"))
        ]
        if not matches:
            raise ValueError(
                f"Bitwarden organization {wanted!r} not found: the user is not a "
                "member of an organization with that name or id"
            )
        if len(matches) > 1:
            raise ValueError(
                f"Bitwarden organization name {wanted!r} is ambiguous "
                f"({len(matches)} organizations); use the organization id instead"
            )
        organization = matches[0]
        status = organization.get("status")
        if status is not None and status != _MEMBERSHIP_CONFIRMED:
            raise ValueError(
                f"The user's membership of Bitwarden organization {wanted!r} is not "
                "confirmed yet; an organization admin must confirm it"
            )
        return str(organization.get("id"))

    def _refresh(self) -> _Snapshot:
        """Sync the vault and read the organization's collections and items."""
        with self._lock:
            self._cli.request("POST", "/sync")
            organization_id = self._organization_id()
            query = {"organizationid": organization_id}

            collections: dict[str, str] = {}
            listed = _mapping(self._cli.request("GET", "/list/object/collections", query=query))
            for collection in listed.get("data") or []:
                collection = _mapping(collection)
                collection_id, name = collection.get("id"), collection.get("name")
                if (
                    collection.get("organizationId") == organization_id
                    and isinstance(collection_id, str)
                    and isinstance(name, str)
                ):
                    collections[collection_id] = name

            items: list[_Item] = []
            listed = _mapping(self._cli.request("GET", "/list/object/items", query=query))
            for raw in listed.get("data") or []:
                raw = _mapping(raw)
                item_id, name, item_type = raw.get("id"), raw.get("name"), raw.get("type")
                if (
                    raw.get("organizationId") != organization_id
                    or not isinstance(item_id, str)
                    or not isinstance(name, str)
                    # Items in the trash are gone as far as secret resolution goes.
                    or raw.get("deletedDate")
                ):
                    continue
                collection_ids = raw.get("collectionIds")
                items.append(
                    _Item(
                        id=item_id,
                        name=name,
                        type=item_type if isinstance(item_type, int) else 0,
                        collection_ids=frozenset(
                            c
                            for c in (collection_ids if isinstance(collection_ids, list) else [])
                            if isinstance(c, str)
                        ),
                        raw=raw,
                    )
                )

            self._snapshot = _Snapshot(
                fetched_at=time.monotonic(),
                organization_id=organization_id,
                collections=collections,
                items=tuple(items),
            )
            return self._snapshot

    def _wait_until(self, settled: Callable[[_Snapshot], bool]) -> bool:
        """Refresh until ``settled`` holds for the snapshot; ``False`` on timeout."""
        deadline = time.monotonic() + self._settle_timeout
        while True:
            if settled(self._refresh()):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(_SETTLE_POLL_SECONDS)

    def _current(self) -> tuple[_Snapshot, bool]:
        """A snapshot no older than the cache TTL, and whether it was just fetched."""
        with self._lock:
            snapshot = self._snapshot
            if (
                snapshot is not None
                and time.monotonic() - snapshot.fetched_at < self._config.cache_ttl_seconds
            ):
                return snapshot, False
            return self._refresh(), True

    # --- lookup -----------------------------------------------------------------

    @staticmethod
    def _find(snapshot: _Snapshot, path: str) -> _Item | None:
        """The one live item ``path`` names, or ``None``.

        Raises:
            ValueError: If ``path`` is malformed, or names more than one item
                (silently picking one could read or overwrite the wrong secret).
        """
        matches: dict[str, _Item] = {}
        for collection_id, reference in split_candidates(path, snapshot.collections):
            for item in snapshot.items:
                if collection_id in item.collection_ids and reference in (item.name, item.id):
                    matches[item.id] = item
        if len(matches) > 1:
            raise ValueError(
                f"Bitwarden secret path {path!r} is ambiguous ({len(matches)} items "
                "match); use the item id instead of its name"
            )
        return next(iter(matches.values()), None)

    @staticmethod
    def _fields(item: _Item) -> dict[str, str]:
        """One item as the mapping a secret reference's key is looked up in."""
        raw = item.raw
        builtin: dict[str, str | None] = {}
        if item.type == _ITEM_LOGIN:
            login = _mapping(raw.get("login"))
            builtin["username"] = _text(login.get("username"))
            builtin["password"] = _text(login.get("password"))
            # login.totp is the one-time-password *seed*; it is never exposed.
        elif item.type == _ITEM_SSH_KEY:
            ssh_key = _mapping(raw.get("sshKey"))
            builtin["private_key"] = _text(ssh_key.get("privateKey"))
            builtin["public_key"] = _text(ssh_key.get("publicKey"))
            builtin["fingerprint"] = _text(ssh_key.get("keyFingerprint"))
        builtin["notes"] = _text(raw.get("notes"))

        custom: dict[str, str] = {}
        fields = raw.get("fields")
        for field in fields if isinstance(fields, list) else []:
            field = _mapping(field)
            if field.get("type") == _FIELD_LINKED:
                # A linked field points at a built-in field; it holds no value.
                continue
            name = _text(field.get("name"))
            value = _text(field.get("value"))
            # First one wins when a name repeats, as the item shows them in order.
            if name and value is not None and name not in custom:
                custom[name] = value

        # Custom fields win over built-ins: what Hegemony writes (always custom
        # fields) reads back unchanged, whatever the item also carries.
        result = {name: value for name, value in builtin.items() if value is not None}
        result.update(custom)
        return result

    # --- SecretBackend ----------------------------------------------------------

    def read(self, path: str) -> dict[str, str] | None:
        """Read a Bitwarden item's fields.

        Args:
            path: Reference path in ``"<collection>/<item>"`` form.

        Returns:
            Mapping of field name to value (``username``, ``password`` and ``notes``
            where the item has them, plus every custom field), or ``None`` if no
            collection and item match.

        Raises:
            ValueError: If ``path`` is malformed or ambiguous.
        """
        snapshot, fresh = self._current()
        item = self._find(snapshot, path)
        if item is None and not fresh:
            # Not in the cached copy: it may have been created since.
            item = self._find(self._refresh(), path)
        return self._fields(item) if item is not None else None

    def write(self, path: str, data: Mapping[str, Any]) -> None:
        """Create or update the Bitwarden item at ``path`` with ``data`` as its fields.

        A new item is created as a Secure Note whose hidden custom fields are the
        ``data`` keys; an existing Secure Note has its custom fields replaced with
        ``data`` (replace, not merge — the host implements key deletion by writing the
        reduced mapping). Items of any other type (Login, ...) are refused: Hegemony
        does not manage them, and their secrets live in built-in fields this method
        does not write.

        Args:
            path: Reference path in ``"<collection>/<item>"`` form.
            data: Mapping of field name to value.

        Raises:
            ValueError: If ``path`` is malformed or ambiguous, no collection matches,
                a key is not a non-empty string, a key or value is longer than
                Bitwarden stores (:data:`MAX_VALUE_BYTES`), or the existing item is
                not a Secure Note.
            BitwardenCliError: If Bitwarden refuses the change, or does not save it
                (read-only access).
        """
        for name, value in data.items():
            if not isinstance(name, str) or not name:
                raise ValueError("Bitwarden secret keys must be non-empty strings")
            if _encrypted_length(name) > _MAX_ENCRYPTED_FIELD:
                raise ValueError(
                    f"Bitwarden secret key is too long: at most {MAX_VALUE_BYTES} bytes"
                )
            # The longest any value may be; once it is known whether "notes" goes
            # to the built-in notes or a custom field, _check_lengths decides.
            _check_length(name, str(value), _MAX_ENCRYPTED_NOTES)
        with self._lock:
            snapshot = self._refresh()
            item = self._find(snapshot, path)
            try:
                if item is None:
                    self._create(snapshot, path, data)
                else:
                    self._update(item, data)
            except BaseException:
                self._snapshot = None
                raise
            # On success the snapshot is the one that showed the change: keep it.

    def _create(self, snapshot: _Snapshot, path: str, data: Mapping[str, Any]) -> None:
        # A new item keeps every key, "notes" included, in a custom field.
        _check_lengths({name: str(value) for name, value in data.items()})
        candidates = split_candidates(path, snapshot.collections)
        if not candidates:
            raise ValueError(
                f"Bitwarden collection not found for path {path!r}: no collection "
                "the user can see is a prefix of it"
            )
        # Longest collection name first: the most specific collection gets the item.
        collection_id, name = candidates[0]
        tied = [c for c, item in candidates if item == name]
        if len(tied) > 1:
            # Same prefix, so same name: the collections may grant different access.
            prefix = path[: -len(name) - 1]
            raise ValueError(
                f"Bitwarden collection name {prefix!r} is ambiguous ({len(tied)} "
                "collections); use the collection id instead of its name"
            )
        created = self._cli.request(
            "POST",
            "/object/item",
            body={
                "type": _ITEM_SECURE_NOTE,
                "organizationId": snapshot.organization_id,
                "collectionIds": [collection_id],
                "folderId": None,
                "favorite": False,
                "reprompt": 0,
                "name": name,
                "notes": None,
                "secureNote": {"type": 0},
                "fields": self._custom_fields(data),
            },
        )
        item_id = _mapping(created).get("id")
        written = {name: str(value) for name, value in data.items()}

        # The CLI can list a new item before it lists all its fields: wait for both.
        def listed(snapshot: _Snapshot) -> bool:
            current = next((i for i in snapshot.items if i.id == item_id), None)
            return current is not None and self._custom_values(current) == written

        if isinstance(item_id, str) and not self._wait_until(listed):
            logger.warning(
                "Bitwarden CLI did not list the new item %r within %g s",
                name,
                self._settle_timeout,
            )
            # That snapshot lacks the item: do not let list() serve it.
            self._snapshot = None

    def _update(self, item: _Item, data: Mapping[str, Any]) -> None:
        if item.type != _ITEM_SECURE_NOTE:
            kind = _ITEM_TYPE_NAMES.get(item.type, f"type {item.type}")
            raise ValueError(
                f"Bitwarden item {item.name!r} is a {kind} item, not a "
                "Hegemony-managed Secure Note; refusing to replace its fields. "
                "Update it in Bitwarden directly."
            )
        # A read shows the built-in notes as the "notes" key, so they are part of the
        # mapping being replaced: they stay where they are while that key does, and
        # go when it goes. Everything else but the custom fields is sent back as is.
        custom = {name: str(value) for name, value in data.items()}
        notes = None
        if (
            custom.get("notes")
            and "notes" not in self._custom_values(item)
            and _text(item.raw.get("notes"))
        ):
            notes = custom.pop("notes")
        _check_lengths(custom)
        self._cli.request(
            "PUT",
            f"/object/item/{item.id}",
            body={**item.raw, "notes": notes, "fields": self._custom_fields(custom)},
        )

        # For a user who may only view the item, older CLIs save just its folder and
        # favourite flag, and still report success. Read it back to be sure, giving
        # the CLI time to list the change.
        def saved(snapshot: _Snapshot) -> bool:
            current = next((i for i in snapshot.items if i.id == item.id), None)
            return (
                current is not None
                and self._custom_values(current) == custom
                and (_text(current.raw.get("notes")) or None) == notes
            )

        if not self._wait_until(saved):
            raise BitwardenCliError(
                f"Bitwarden did not save the change to {item.name!r}: the user may only "
                "view this item. Give it Can edit access to the item's collection."
            )

    @staticmethod
    def _custom_values(item: _Item) -> dict[str, str]:
        """The item's custom fields, as Hegemony writes them."""
        fields = item.raw.get("fields")
        values: dict[str, str] = {}
        for field in fields if isinstance(fields, list) else []:
            field = _mapping(field)
            name = _text(field.get("name"))
            if name and field.get("type") != _FIELD_LINKED and name not in values:
                values[name] = _text(field.get("value")) or ""
        return values

    @staticmethod
    def _custom_fields(data: Mapping[str, Any]) -> builtins.list[dict[str, Any]]:
        return [
            {"type": _FIELD_HIDDEN, "name": name, "value": str(value), "linkedId": None}
            for name, value in data.items()
        ]

    def delete(self, path: str) -> None:
        """Move the Bitwarden item at ``path`` to the trash; a missing one is not an error.

        The item stays restorable from the organization's trash until the server
        purges it.

        Args:
            path: Reference path in ``"<collection>/<item>"`` form.

        Raises:
            ValueError: If ``path`` is malformed or ambiguous.
        """
        with self._lock:
            item = self._find(self._refresh(), path)
            if item is None:
                return
            item_id = item.id
            # Whatever happens next, the snapshot that lists the item is out of date.
            self._snapshot = None
            try:
                self._cli.request("DELETE", f"/object/item/{item_id}")
            except BitwardenCliError as exc:
                # Another caller can remove the item after the successful lookup.
                if not exc.not_found:
                    raise
            else:
                if not self._wait_until(
                    lambda snapshot: all(i.id != item_id for i in snapshot.items)
                ):
                    logger.warning(
                        "Bitwarden CLI still lists the deleted item %r after %g s",
                        item.name,
                        self._settle_timeout,
                    )
                    self._snapshot = None

    # builtins.list because the method name shadows the builtin in class scope.
    def list(self, path: str = "") -> builtins.list[str]:
        """List what sits directly under ``path``.

        Collection names are ``/``-separated paths, as the Bitwarden apps show them,
        and so are item names inside a collection.

        Args:
            path: ``""`` for the top level, or a collection name (or id), optionally
                followed by folders inside its item names.

        Returns:
            Folders (with a trailing ``"/"``: sub-collections and item-name folders)
            followed by item names, each once; ``[]`` for a path that leads nowhere.
        """
        snapshot, _ = self._current()
        normalized = path.strip("/")
        prefix = f"{normalized}/" if normalized else ""
        containers: set[str] = set()
        leaves: set[str] = set()
        for name in snapshot.collections.values():
            if name.startswith(prefix) and name != normalized:
                segment = name[len(prefix) :].split("/", 1)[0]
                if segment:
                    containers.add(f"{segment}/")
        if normalized:
            for collection_id, name in snapshot.collections.items():
                for reference in (name, collection_id):
                    if normalized == reference:
                        folder = ""
                    elif normalized.startswith(f"{reference}/"):
                        folder = normalized[len(reference) + 1 :]
                    else:
                        continue
                    names = (
                        item.name for item in snapshot.items if collection_id in item.collection_ids
                    )
                    for entry in folder_children(names, folder):
                        (containers if entry.endswith("/") else leaves).add(entry)
        return sorted(containers) + sorted(leaves)

    def test(self) -> None:
        """Verify the CLI, the API key, the master password and the organization.

        Starts the CLI afresh (login and unlock) and reads the organization, which
        fails unless every configured credential is right.

        Raises:
            Exception: If the connectivity/authentication check fails.
        """
        with self._lock:
            self._cli.restart()
            self._refresh()

    def check_health(self) -> None:
        """Verify that secrets can be read now, without starting the CLI afresh.

        For a check that repeats, such as the platform health page: :meth:`test` ends
        the running CLI and signs in again, which takes seconds and holds up every
        read meanwhile. This reads as :meth:`read` does: a vault synced within
        ``cache_ttl_seconds`` answers at once, otherwise the running CLI syncs, which
        fails when the server is down or refuses the session. Only :meth:`test` tries
        the configured credentials themselves.

        Raises:
            Exception: If the vault cannot be read.
        """
        self._current()
