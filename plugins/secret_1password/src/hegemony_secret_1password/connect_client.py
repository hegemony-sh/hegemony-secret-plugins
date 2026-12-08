# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""1Password Connect secrets backend client.

This module provides a client for 1Password Connect server, authenticating with a
static Connect API token. It resolves ``"<vault>/<item>"`` references to the field
values of a 1Password item.

A Connect server answers reads from its own local copy of the vaults, which catches
up with each write a moment later. So after every create, update and delete the
client waits until that copy shows the change: a read straight after a write (the
host's "update" reads, then writes) then sees it, instead of the old state.
"""

from __future__ import annotations

import builtins
import logging
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

from ._folders import folder_children, split_list_path

logger = logging.getLogger(__name__)

# The Connect SDK's title-based lookups embed the HTTP status only in the exception
# message ("Unable to retrieve items. Received 401 ..."); ``status_code`` is attached
# solely by id-based lookups. Pure lookup misses/ambiguities carry no status at all
# ("Found 0 items in vault ...", "Found 2 vaults with name ...").
_RECEIVED_STATUS_PATTERN = re.compile(r"\bReceived (\d{3})\b")
_FOUND_COUNT_PATTERN = re.compile(r"\bFound (\d+) (?:items|vaults)\b")

# How long to wait for the Connect server's local copy to show a write, and how often
# to look. The sync usually takes well under a second.
DEFAULT_SETTLE_TIMEOUT_SECONDS = 15.0
_SETTLE_POLL_SECONDS = 0.25
# What a settle check sees when its lookup failed: neither the item nor its absence.
_UNKNOWN = object()


def _extract_status_code(exc: Exception) -> int | None:
    """Best-effort HTTP status carried by a Connect SDK exception, or ``None``."""
    status = getattr(exc, "status_code", None)
    if isinstance(status, int):
        return status
    match = _RECEIVED_STATUS_PATTERN.search(str(exc))
    return int(match.group(1)) if match else None


def _is_not_found(exc: Exception) -> bool:
    """Whether an SDK lookup failure means "does not exist" rather than a real error.

    The SDK raises ``FailedToRetrieveItemException`` for *any* failure — a missing
    item/vault, but also 401/403/5xx responses and ambiguous titles ("Found 2 items").
    Treating those alike would surface an expired Connect token — or a duplicated
    title — as "secret not found", so only a 404 or a status-less zero-match lookup
    counts as not-found.
    """
    status = _extract_status_code(exc)
    if status is not None:
        return status == 404
    match = _FOUND_COUNT_PATTERN.search(str(exc))
    # A multi-match ("Found 2 items") is an ambiguous title — a real error, not a miss.
    if match is None:
        return True
    # Only distinguish zero/one from many. Converting an unbounded count
    # can hit Python's integer-string limit; each Unicode decimal digit
    # matched by the regex is safe to convert on its own.
    count = 0
    for digit in match.group(1):
        count = count * 10 + int(digit)
        if count > 1:
            return False
    return True


def _field_values(item: Any) -> dict[str, Any] | None:
    """What :meth:`OnePasswordConnectBackend.read` returns for ``item``, or ``None``."""
    fields = getattr(item, "fields", None)
    if item is None or item is _UNKNOWN or not isinstance(fields, list):
        return None
    return {field.label: field.value for field in fields if field.value is not None}


def _split_path(path: str) -> tuple[str, str]:
    """Split a ``"<vault>/<item>"`` reference path into its two parts.

    Args:
        path: Reference path in ``"<vault>/<item>"`` form.

    Returns:
        A ``(vault, item)`` tuple.

    Raises:
        ValueError: If ``path`` does not contain exactly two non-empty parts.
    """
    parts = path.split("/", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError(f"1Password secret path must be '<vault>/<item>', got: {path!r}")
    return parts[0], parts[1]


@dataclass
class OnePasswordConnectConfig:
    """Configuration for a 1Password Connect backend.

    Attributes:
        connect_host: 1Password Connect server address (e.g., "https://connect.example.com")
        connect_token: Connect API token used to authenticate requests
    """

    connect_host: str
    connect_token: str

    @classmethod
    def from_dict(cls, config: dict) -> OnePasswordConnectConfig:
        """Create an :class:`OnePasswordConnectConfig` from a dictionary.

        Args:
            config: Dictionary with config values, as resolved by the host.

        Returns:
            OnePasswordConnectConfig instance
        """
        return cls(
            connect_host=config["connect_host"],
            connect_token=config["connect_token"],
        )


class OnePasswordConnectBackend:
    """1Password secrets backend using a Connect server.

    Example:
        config = OnePasswordConnectConfig(
            connect_host="https://connect.example.com",
            connect_token="eyJhbGciOi...",
        )
        backend = OnePasswordConnectBackend(config)

        # Read a secret
        data = backend.read("Engineering/Database")
        password = data["password"]
    """

    def __init__(
        self,
        config: OnePasswordConnectConfig,
        *,
        settle_timeout: float = DEFAULT_SETTLE_TIMEOUT_SECONDS,
    ):
        """Initialize the 1Password Connect backend.

        Args:
            config: 1Password Connect backend configuration
            settle_timeout: Seconds to wait, after a write, for the Connect server's
                local copy to show it.

        Raises:
            ImportError: If the onepasswordconnectsdk library is not installed
        """
        try:
            from onepasswordconnectsdk.client import Client, new_client
        except ImportError as e:
            raise ImportError(
                "onepasswordconnectsdk library is required for 1Password Connect "
                "integration. Install with: pip install onepasswordconnectsdk"
            ) from e

        self._config = config
        self._settle_timeout = settle_timeout
        # `new_client(..., is_async=False)` (the default) always returns a synchronous
        # `Client`; the SDK's declared return type is a broader union only because the
        # same function also supports building an `AsyncClient`.
        self._client = cast(Client, new_client(config.connect_host, config.connect_token))

    def read(self, path: str) -> dict[str, Any] | None:
        """Read a 1Password item's fields via Connect.

        Args:
            path: Reference path in ``"<vault>/<item>"`` form (vault title/id and
                item title/id, split on the first ``/``).

        Returns:
            Mapping of field label to field value, or ``None`` if the item is not
            found.

        Raises:
            ValueError: If ``path`` is not exactly two non-empty parts.
            FailedToRetrieveItemException: If the lookup fails for any reason other
                than the vault/item not existing (e.g. auth or server errors).
        """
        from onepasswordconnectsdk.errors import FailedToRetrieveItemException

        vault, item = _split_path(path)

        try:
            result = self._client.get_item(item, vault)
        except FailedToRetrieveItemException as exc:
            if _is_not_found(exc):
                return None
            raise

        return {
            field.label: field.value for field in result.fields or [] if field.value is not None
        }

    def write(self, path: str, data: Mapping[str, Any]) -> None:
        """Create or update the 1Password item at ``path`` with ``data`` as its fields.

        A new item is created as a Secure Note whose concealed custom fields are the
        ``data`` keys; an existing Secure Note has its fields replaced with ``data``
        (replace, not merge — the host implements key deletion by writing the reduced
        mapping). Items of any other category (LOGIN, ...) are refused: replacing
        their fields would destroy built-in username/password fields and sections of
        an item Hegemony does not manage.

        Args:
            path: Reference path in ``"<vault>/<item>"`` form.
            data: Mapping of field label to value.

        Raises:
            ValueError: If ``path`` is malformed, the vault cannot be found, or the
                existing item is not a Secure Note.
        """
        from onepasswordconnectsdk.errors import FailedToRetrieveItemException
        from onepasswordconnectsdk.models import Field, Item, ItemVault

        vault, item_name = _split_path(path)
        vault_id = self._resolve_vault_id(vault)
        if vault_id is None:
            raise ValueError(f"1Password vault not found: {vault!r}")

        fields = [
            Field(label=key, value=str(value), type="CONCEALED") for key, value in data.items()
        ]

        try:
            existing = self._client.get_item(item_name, vault_id)
        except FailedToRetrieveItemException as exc:
            if not _is_not_found(exc):
                raise
            existing = None

        if existing is None:
            created = self._client.create_item(
                vault_id,
                Item(
                    title=item_name,
                    category="SECURE_NOTE",
                    vault=ItemVault(id=vault_id),
                    fields=fields,
                ),
            )
            self._wait_until(
                lambda: getattr(self._find(item_name, vault_id), "id", None) == created.id,
                f"the new item {item_name!r}",
            )
            return

        if (existing.category or "").upper() != "SECURE_NOTE":
            raise ValueError(
                f"1Password item {item_name!r} is a {existing.category} item, not a "
                "Hegemony-managed Secure Note; refusing to replace its fields. "
                "Update it in 1Password directly."
            )

        expected = {field.label: field.value for field in fields}
        if _field_values(existing) == expected:
            # Nothing to change. Sending it anyway would make a new version that the
            # wait below could not tell from the current one, and the next write
            # could then send this stale version, which Connect refuses.
            return
        existing.fields = fields
        self._client.update_item(existing.id, vault_id, existing)
        # Wait for the values themselves: the server's answer to an update does not
        # tell which version its local copy will show.
        self._wait_until(
            lambda: _field_values(self._find(existing.id, vault_id)) == expected,
            f"the change to {item_name!r}",
        )

    def delete(self, path: str) -> None:
        """Delete the 1Password item at ``path``; a missing vault or item is not an error.

        Args:
            path: Reference path in ``"<vault>/<item>"`` form.

        Raises:
            ValueError: If ``path`` is malformed.
        """
        from onepasswordconnectsdk.errors import FailedToRetrieveItemException

        vault, item_name = _split_path(path)
        vault_id = self._resolve_vault_id(vault)
        if vault_id is None:
            return
        try:
            existing = self._client.get_item(item_name, vault_id)
        except FailedToRetrieveItemException as exc:
            if _is_not_found(exc):
                return
            raise
        try:
            self._client.delete_item(existing.id, vault_id)
        except FailedToRetrieveItemException as exc:
            # Another caller can remove the item after the successful lookup.
            if _extract_status_code(exc) != 404:
                raise
        self._wait_until(
            lambda: self._find(existing.id, vault_id) is None,
            f"the removal of {item_name!r}",
        )

    def _find(self, item: str, vault_id: str) -> Any:
        """The item by title or id; ``None`` if the server says it does not exist.

        Only for checking that a write has settled, so a failed lookup (a server
        error, a dropped connection) gives :data:`_UNKNOWN` instead of raising: the
        write itself has already succeeded. Callers keep waiting on it.
        """
        from onepasswordconnectsdk.errors import FailedToRetrieveItemException

        try:
            return self._client.get_item(item, vault_id)
        except FailedToRetrieveItemException as exc:
            return None if _is_not_found(exc) else _UNKNOWN
        except Exception:  # noqa: BLE001 - transport errors escape the SDK unwrapped
            return _UNKNOWN

    def _wait_until(self, settled: Callable[[], bool], what: str) -> None:
        """Wait until the Connect server's local copy shows a write.

        The write itself has already succeeded, so running out of time only logs a
        warning: a read right away may still see the old state.
        """
        deadline = time.monotonic() + self._settle_timeout
        while not settled():
            if time.monotonic() >= deadline:
                logger.warning(
                    "1Password Connect did not show %s within %.0f s; "
                    "a read right away may still see the old state",
                    what,
                    self._settle_timeout,
                )
                return
            time.sleep(_SETTLE_POLL_SECONDS)

    # builtins.list because the method name shadows the builtin in class scope.
    def list(self, path: str = "") -> builtins.list[str]:
        """List vaults (empty ``path``), or the folders and items inside a vault.

        A ``/`` in an item title is read as a folder separator (see ``_folders``),
        so the item ``acme/secrets/db`` in vault ``orgs`` is reached by listing
        ``orgs``, then ``orgs/acme``, then ``orgs/acme/secrets``.

        Args:
            path: ``""`` to list vault names, or ``"<vault>[/<folder>...]"``.

        Returns:
            The immediate children under ``path``: vaults and folders end with
            ``"/"``, items do not. ``[]`` for an unknown vault or folder.
        """
        vault, folder = split_list_path(path)
        if not vault:
            return [f"{entry.name}/" for entry in self._client.get_vaults() or []]

        vault_id = self._resolve_vault_id(vault)
        if vault_id is None:
            return []
        titles = (item.title or "" for item in self._client.get_items(vault_id) or [])
        return folder_children(titles, folder)

    def _resolve_vault_id(self, vault: str) -> str | None:
        """Resolve a vault title or id to its id; return ``None`` if not found.

        Raises:
            ValueError: If more than one vault matches the title (silently picking
                one could read or write the wrong vault's secrets).
        """
        matches = [
            candidate.id
            for candidate in self._client.get_vaults() or []
            if candidate.name == vault or candidate.id == vault
        ]
        if len(matches) > 1:
            raise ValueError(
                f"1Password vault title {vault!r} is ambiguous ({len(matches)} vaults); "
                "use the vault id instead"
            )
        return matches[0] if matches else None

    def test(self) -> None:
        """Verify connectivity and authentication against the Connect server.

        Performs a lightweight check: lists vaults reachable by the configured token.

        Raises:
            Exception: If the connectivity/authentication check fails.
        """
        self._client.get_vaults()
