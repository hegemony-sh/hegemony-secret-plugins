# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Bitwarden Secrets Manager backend: one secret per Hegemony path, in one project.

See :mod:`._mapping` for how paths and mappings become secrets, and :mod:`._bws`
for how the ``bws`` CLI is run.

Every call starts from a fresh ``bws secret list <project>``, which returns the
project's secrets with their values: a read is that one command, a write adds one
``create`` or ``edit``, a delete one ``delete``. Nothing is cached.
"""

from __future__ import annotations

import builtins
import logging
import re
import threading
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from hegemony_secret_sdk import folder_children

from . import _mapping
from ._bws import (
    MIN_BWS_VERSION,
    BitwardenSmError,
    BitwardenSmNotFoundError,
    Bws,
)

logger = logging.getLogger(__name__)

DEFAULT_SERVER_URL = "https://vault.bitwarden.com"
DEFAULT_BWS_PATH = "bws"
DEFAULT_TIMEOUT_SECONDS = 30

# version "." access token id "." client secret ":" encryption key (base64)
_ACCESS_TOKEN_RE = re.compile(r"\d+\.[0-9A-Fa-f-]{36}\.[^\s.:]+:[A-Za-z0-9+/]+=*")


def _normalize_int(name: str, value: Any, default: int, minimum: int) -> int:
    """Coerce a configured integer, or raise a clear error."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(str(value).strip())
    except ValueError:
        raise ValueError(
            f"Bitwarden Secrets Manager backend config has a non-numeric {name}"
        ) from None
    if number < minimum:
        raise ValueError(
            f"Bitwarden Secrets Manager backend config {name} must be at least {minimum}"
        )
    return number


def _required(config: Mapping[str, Any], name: str) -> str:
    value = config.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Bitwarden Secrets Manager backend config is missing {name}")
    return value.strip()


def _optional(config: Mapping[str, Any], name: str) -> str | None:
    value = config.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else None


def check_server_url(server_url: str) -> str:
    """The server address without a trailing ``/``.

    Raises:
        ValueError: Unless it is an ``https://`` address without credentials,
            query, fragment, whitespace or control characters.
    """
    server_url = server_url.rstrip("/")
    try:
        parts = urlsplit(server_url)
        hostname = parts.hostname
    except ValueError:
        # The parser's message quotes the address, credentials included.
        parts, hostname = None, None
    if (
        parts is None
        # urlsplit drops tabs and newlines before it parses, but the address is
        # used as given: refuse any whitespace or control character in it.
        or any(character.isspace() or not character.isprintable() for character in server_url)
        or parts.scheme != "https"
        or not hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            "Bitwarden Secrets Manager backend config server_url must be an https:// "
            "address without credentials, query or fragment, e.g. https://vault.bitwarden.com"
        )
    return server_url


def check_project_id(project_id: str) -> str:
    """The project id in canonical form (lower-case UUID).

    Raises:
        ValueError: If it is not a UUID.
    """
    try:
        return str(uuid.UUID(project_id))
    except ValueError:
        raise ValueError(
            "Bitwarden Secrets Manager backend config project_id must be a project's id "
            "(a UUID, shown in the project's URL in the web app)"
        ) from None


def check_access_token(access_token: str) -> str:
    """The access token, if it is shaped like one.

    Raises:
        ValueError: If it is not; the message never quotes it.
    """
    if not _ACCESS_TOKEN_RE.fullmatch(access_token):
        raise ValueError(
            "Bitwarden Secrets Manager backend config access_token is not a machine "
            "account access token (0.<id>.<secret>:<key>)"
        )
    return access_token


def _is_path(relative: str) -> bool:
    """Whether a key (below ``base_path``) is one a Hegemony path can name.

    A key made elsewhere may hold a ``.`` or ``..`` segment, a control character
    or a leading ``/``; listing it would offer an entry that reads and lists
    nothing, so it is left out, like a key with an empty segment.
    """
    try:
        return _mapping.folder_key("", relative) == relative
    except ValueError:
        return False


@dataclass(frozen=True, repr=False)
class BitwardenSmConfig:
    """Configuration for a Bitwarden Secrets Manager backend.

    Attributes:
        access_token: A machine account's access token
        project_id: Id of the project the secrets live in
        server_url: Base address of the server ("https://vault.bitwarden.com",
            "https://vault.bitwarden.eu", or a self-hosted server)
        base_path: Key prefix every Hegemony path lives under ("" for none)
        bws_path: The ``bws`` executable
        timeout: How long one ``bws`` command may take, in seconds
    """

    access_token: str
    project_id: str
    server_url: str = DEFAULT_SERVER_URL
    base_path: str = ""
    bws_path: str = DEFAULT_BWS_PATH
    timeout: int = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        # from_dict checks these too; repeat it for a config built directly, and
        # keep the canonical (lower-case) project id the responses are matched to.
        check_server_url(self.server_url)
        object.__setattr__(self, "project_id", check_project_id(self.project_id))

    def __repr__(self) -> str:
        # The dataclass default would print the access token.
        return (
            f"BitwardenSmConfig(server_url={self.server_url!r}, "
            f"project_id={self.project_id!r}, base_path={self.base_path!r}, "
            "<access token redacted>)"
        )

    @classmethod
    def from_dict(cls, config: Mapping[str, Any]) -> BitwardenSmConfig:
        """Create a :class:`BitwardenSmConfig` from a dictionary resolved by the host.

        Raises:
            ValueError: If a required value is missing or a value is malformed.
        """
        return cls(
            access_token=check_access_token(_required(config, "access_token")),
            project_id=check_project_id(_required(config, "project_id")),
            server_url=check_server_url(_optional(config, "server_url") or DEFAULT_SERVER_URL),
            base_path=_mapping.parse_base_path(config.get("base_path")),
            bws_path=_optional(config, "bws_path") or DEFAULT_BWS_PATH,
            timeout=_normalize_int("timeout", config.get("timeout"), DEFAULT_TIMEOUT_SECONDS, 1),
        )


class Cli(Protocol):
    """What the backend needs from ``bws`` (see :class:`~._bws.Bws`)."""

    def run(self, args: Any, *, name: str, sensitive: Any = (), parse: bool = True) -> Any:
        """Run one ``bws`` command and return its JSON output (its text, unless ``parse``)."""

    def version(self) -> tuple[int, int, int] | None:
        """The installed CLI's version."""

    def close(self) -> None:
        """Remove the CLI's private directory."""


@dataclass(frozen=True, repr=False)
class _Secret:
    id: str
    key: str
    value: Any
    note: Any


class BitwardenSmBackend:
    """Secrets backend for one Bitwarden Secrets Manager project, through ``bws``.

    Example:
        config = BitwardenSmConfig.from_dict({
            "access_token": "0.<id>.<secret>:<key>",
            "project_id": "00000000-0000-0000-0000-000000000000",
        })
        backend = BitwardenSmBackend(config)
        password = backend.read("network/core-switch")["password"]
    """

    def __init__(self, config: BitwardenSmConfig, *, cli: Cli | None = None) -> None:
        """Initialize the backend. Nothing runs until the first call.

        Args:
            config: Backend configuration
            cli: Optional ``bws`` runner, for tests
        """
        self._config = config
        self._cli: Cli = cli or Bws(
            bws_path=config.bws_path,
            server_url=config.server_url,
            access_token=config.access_token,
            timeout=config.timeout,
        )
        # A write's list and its create must not interleave with another write's.
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        return f"BitwardenSmBackend({self._config!r})"

    def close(self) -> None:
        """Remove the CLI's private directory. The next call makes a new one."""
        self._cli.close()

    # --- lookup -----------------------------------------------------------------

    def _secrets(self) -> builtins.list[_Secret]:
        """Every secret of the project, with its value."""
        listed = self._cli.run(["secret", "list", self._config.project_id], name="secret list")
        if not isinstance(listed, builtins.list):
            raise BitwardenSmError("bws secret list printed something other than a list")
        secrets: builtins.list[_Secret] = []
        for entry in listed:
            if not isinstance(entry, Mapping):
                continue
            secret_id, key = entry.get("id"), entry.get("key")
            project_id = entry.get("projectId")
            if not isinstance(secret_id, str) or not isinstance(key, str):
                continue
            # The CLI lists by project; check anyway, a write must not land elsewhere.
            if isinstance(project_id, str) and project_id.lower() != self._config.project_id:
                continue
            secrets.append(_Secret(secret_id, key, entry.get("value"), entry.get("note")))
        return secrets

    def _find(self, key: str) -> _Secret | None:
        """The one secret with ``key``, or ``None``.

        Raises:
            ValueError: If more than one secret has the key: Secrets Manager allows
                that, and silently picking one could read or overwrite the wrong one.
        """
        matches = [secret for secret in self._secrets() if secret.key == key]
        if len(matches) > 1:
            ids = ", ".join(sorted(secret.id for secret in matches))
            raise ValueError(
                f"Bitwarden Secrets Manager project has {len(matches)} secrets with the "
                f"key {key!r} ({ids}); keep one and delete or rename the others"
            )
        return matches[0] if matches else None

    # --- SecretBackend ----------------------------------------------------------

    def read(self, path: str) -> dict[str, str] | None:
        """Read the secret at ``path``.

        Returns:
            The mapping Hegemony wrote, or ``{"value": <value>}`` for a secret made
            in Bitwarden, or ``None`` if the project has no secret with that key.

        Raises:
            ValueError: If ``path`` is malformed, more than one secret has its key, or
                a secret Hegemony wrote holds no JSON object.
            BitwardenSmError: If ``bws`` fails.
        """
        key = _mapping.secret_key(self._config.base_path, path)
        secret = self._find(key)
        if secret is None:
            return None
        return _mapping.decode_value(secret.value, secret.note)

    def write(self, path: str, data: Mapping[str, Any]) -> None:
        """Create or replace the secret at ``path`` with ``data``.

        Replace, not merge: the host removes a key by writing the reduced mapping.

        Raises:
            ValueError: If ``path`` is malformed, the mapping is too large, more than
                one secret has the key, or the secret there was not written by
                Hegemony (it is never overwritten).
            BitwardenSmError: If ``bws`` fails, e.g. the machine account may only
                read the project.
        """
        key = _mapping.secret_key(self._config.base_path, path)
        value = _mapping.encode_value(data)
        with self._lock:
            secret = self._find(key)
            if secret is None:
                # "--" ends the options, so a key that starts with "-" stays a key.
                created = self._run_change(
                    [
                        "secret",
                        "create",
                        f"--note={_mapping.NOTE}",
                        "--",
                        key,
                        value,
                        self._config.project_id,
                    ],
                    "secret create",
                    value,
                )
                if not isinstance(created, Mapping) or created.get("key") != key:
                    raise BitwardenSmError("bws secret create printed an unexpected secret")
                return
            if not _mapping.is_managed(secret.note):
                raise ValueError(
                    f"Bitwarden Secrets Manager secret {key!r} was not written by Hegemony; "
                    "refusing to overwrite it. Change it in Bitwarden, or pick another path."
                )
            self._run_change(
                ["secret", "edit", f"--value={value}", f"--note={_mapping.NOTE}", secret.id],
                "secret edit",
                value,
            )

    def _run_change(self, args: builtins.list[str], name: str, value: str) -> Any:
        try:
            return self._cli.run(args, name=name, sensitive=(value,))
        except BitwardenSmNotFoundError as exc:
            # Bitwarden answers "not found" to a machine account that may only read.
            raise BitwardenSmNotFoundError(
                f"{exc}: the project or secret is gone, or the machine account may only "
                "read this project (give it Can read, write access)"
            ) from None

    def delete(self, path: str) -> None:
        """Delete the secret at ``path``; a missing one is not an error.

        Bitwarden moves it to the organization's Secrets Manager trash, where an
        administrator can restore it.

        Raises:
            ValueError: If ``path`` is malformed, more than one secret has its key,
                or the secret was not written by Hegemony.
            BitwardenSmError: If ``bws`` fails.
        """
        key = _mapping.secret_key(self._config.base_path, path)
        with self._lock:
            secret = self._find(key)
            if secret is None:
                return
            if not _mapping.is_managed(secret.note):
                raise ValueError(
                    f"Bitwarden Secrets Manager secret {key!r} was not written by Hegemony; "
                    "refusing to delete it. Delete it in Bitwarden."
                )
            try:
                # It prints a sentence, not JSON, whatever the output format.
                self._cli.run(["secret", "delete", secret.id], name="secret delete", parse=False)
            except BitwardenSmNotFoundError:
                # Someone else deleted it after the list.
                logger.info("Bitwarden Secrets Manager secret was already gone")

    # builtins.list because the method name shadows the builtin in class scope.
    def list(self, path: str = "") -> builtins.list[str]:
        """List what sits directly under ``path``: folders (ending in ``/``), then secrets.

        A ``/`` in a key (under ``base_path``) is a folder separator. A path that
        leads nowhere, or is malformed, lists as ``[]``.
        """
        try:
            folder = _mapping.folder_key("", path)
        except ValueError:
            return []
        keys = (
            relative
            for secret in self._secrets()
            if (relative := _mapping.relative_key(self._config.base_path, secret.key))
            and _is_path(relative)
        )
        entries = folder_children(keys, folder)
        return sorted(e for e in entries if e.endswith("/")) + sorted(
            e for e in entries if not e.endswith("/")
        )

    def test(self) -> None:
        """Check the CLI, the access token and access to the project.

        Raises:
            BitwardenSmError: If the CLI is missing or too old, the token is refused,
                or the project does not exist or is not shared with the machine account.
        """
        version = self._cli.version()
        if version is None or version < MIN_BWS_VERSION:
            found = ".".join(map(str, version)) if version else "an unknown version"
            raise BitwardenSmError(
                f"Bitwarden Secrets Manager CLI {found} is too old: the plugin needs "
                f"{'.'.join(map(str, MIN_BWS_VERSION))} or newer"
            )
        try:
            project = self._cli.run(["project", "get", self._config.project_id], name="project get")
        except BitwardenSmNotFoundError as exc:
            raise BitwardenSmNotFoundError(
                f"{exc}: the project does not exist, or is not shared with the machine account"
            ) from None
        if not isinstance(project, Mapping) or str(project.get("id", "")).lower() != (
            self._config.project_id
        ):
            raise BitwardenSmError("bws project get printed an unexpected project")
