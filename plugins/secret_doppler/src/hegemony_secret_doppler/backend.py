# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Doppler backend: one secret per Hegemony path, in one Doppler config.

See :mod:`._mapping` for how paths and mappings become secrets, and :mod:`._client`
for the HTTP side. Nothing is cached: each call sees the config as it is.

- read: ``GET /v3/configs/config/secrets`` for the one name
- write: that read, then ``POST /v3/configs/config/secrets`` with one change
  request that names the value it expects to replace
- delete: that read, then ``POST /v3/configs/config/secrets`` with one change
  request that deletes the secret only if it still holds the value read
- list and test: ``GET /v3/configs/config/secrets/names``
"""

from __future__ import annotations

import builtins
import logging
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from hegemony_secret_sdk import folder_children

from . import _mapping
from ._client import DopplerClient, DopplerError, DopplerNotFoundError

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 30
_SECRETS_PATH = "/v3/configs/config/secrets"
_NAMES_PATH = "/v3/configs/config/secrets/names"
_MAX_TOKEN_CHARS = 1_000
_MAX_SCOPE_CHARS = 256


def _normalize_int(name: str, value: Any, default: int, minimum: int) -> int:
    """Coerce a configured integer, or raise a clear error."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(str(value).strip())
    except ValueError:
        raise ValueError(f"Doppler backend config has a non-numeric {name}") from None
    if number < minimum:
        raise ValueError(f"Doppler backend config {name} must be at least {minimum}")
    return number


def _optional(config: Mapping[str, Any], name: str) -> str | None:
    value = config.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Doppler backend config {name} must be a string")
    return value.strip() or None


def check_token(token: Any) -> str:
    """The token, if it is shaped like a Doppler token (``dp.<type>.<secret>``).

    Raises:
        ValueError: If it is not; the message never quotes it.
    """
    if not isinstance(token, str) or not token.strip():
        raise ValueError("Doppler backend config is missing token")
    token = token.strip()
    if (
        not token.startswith("dp.")
        or len(token) > _MAX_TOKEN_CHARS
        or any(character.isspace() or not character.isprintable() for character in token)
    ):
        raise ValueError(
            "Doppler backend config token is not a Doppler token (it starts with dp., "
            "e.g. a service token dp.st.…)"
        )
    return token


def _check_scope(name: str, value: str | None) -> str | None:
    if value is not None and (
        len(value) > _MAX_SCOPE_CHARS
        or any(character.isspace() or not character.isprintable() for character in value)
    ):
        raise ValueError(
            f"Doppler backend config {name} must be a {name} name without spaces or "
            "control characters"
        )
    return value


@dataclass(frozen=True, repr=False)
class DopplerConfig:
    """Configuration for a Doppler backend.

    Attributes:
        token: A Doppler token. A service token belongs to one config, so
            ``project`` and ``config`` may be left out with it; other tokens
            (service account, personal) need both.
        project: The project's name (slug), or ``None`` to take it from a service token
        config: The config's name, e.g. ``prd``, or ``None`` to take it from a service token
        name_prefix: Start of every secret name Hegemony uses (``HEGEMONY``)
        timeout: Per-request timeout in seconds
    """

    token: str
    project: str | None = None
    config: str | None = None
    name_prefix: str = _mapping.DEFAULT_NAME_PREFIX
    timeout: int = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        # from_dict checks these too; repeat it for a config built directly.
        if (self.project is None) != (self.config is None):
            raise ValueError(
                "Doppler backend config needs both project and config, or neither (with a "
                "service token, which belongs to one config)"
            )
        object.__setattr__(self, "name_prefix", _mapping.parse_name_prefix(self.name_prefix))

    def __repr__(self) -> str:
        # The dataclass default would print the token.
        return (
            f"DopplerConfig(project={self.project!r}, config={self.config!r}, "
            f"name_prefix={self.name_prefix!r}, <token redacted>)"
        )

    @classmethod
    def from_dict(cls, config: Mapping[str, Any]) -> DopplerConfig:
        """Create a :class:`DopplerConfig` from a dictionary resolved by the host.

        Raises:
            ValueError: If a required value is missing or a value is malformed.
        """
        return cls(
            token=check_token(config.get("token")),
            project=_check_scope("project", _optional(config, "project")),
            config=_check_scope("config", _optional(config, "config")),
            name_prefix=_mapping.parse_name_prefix(config.get("name_prefix")),
            timeout=_normalize_int("timeout", config.get("timeout"), DEFAULT_TIMEOUT_SECONDS, 1),
        )


class DopplerBackend:
    """Secrets backend for one Doppler config, through Doppler's REST API.

    Example:
        backend = DopplerBackend(DopplerConfig.from_dict({"token": "dp.st.prd.…"}))
        password = backend.read("network/core-switch")["password"]
    """

    def __init__(self, config: DopplerConfig, *, client: DopplerClient | None = None) -> None:
        """Initialize the backend. Nothing is sent until the first call.

        Args:
            config: Backend configuration
            client: Optional client, for tests
        """
        self._config = config
        self._client = client or DopplerClient(token=config.token, timeout=config.timeout)
        # A write's read and its change must not interleave with another write's.
        self._lock = threading.RLock()

    def __repr__(self) -> str:
        return f"DopplerBackend({self._config!r})"

    def close(self) -> None:
        """Close the HTTP connection pool."""
        self._client.close()

    # --- requests ---------------------------------------------------------------

    def _scope(self) -> dict[str, str]:
        if self._config.project is None or self._config.config is None:
            return {}
        return {"project": self._config.project, "config": self._config.config}

    def _where(self) -> str:
        if self._config.project is None:
            return "the service token's config"
        return f"config {self._config.config!r} of project {self._config.project!r}"

    def _not_found(self, exc: DopplerNotFoundError) -> DopplerNotFoundError:
        return DopplerNotFoundError(
            f"{exc}: {self._where()} does not exist, or the token cannot see it",
            status=exc.status,
        )

    def _raw(self, name: str) -> tuple[bool, Any, Any]:
        """Whether the secret ``name`` exists, and its raw and computed values."""
        params = {
            **self._scope(),
            "secrets": name,
            "include_dynamic_secrets": "false",
            "include_managed_secrets": "false",
        }
        try:
            body = self._client.request("GET", _SECRETS_PATH, params=params, what="read secrets")
        except DopplerNotFoundError as exc:
            raise self._not_found(exc) from None
        secrets = body.get("secrets")
        if not isinstance(secrets, Mapping):
            raise DopplerError("Doppler returned secrets in an unexpected shape")
        entry = secrets.get(name)
        if entry is None:
            return False, None, None
        if not isinstance(entry, Mapping):
            raise DopplerError("Doppler returned a secret in an unexpected shape")
        return True, entry.get("raw"), entry.get("computed")

    def _names(self) -> builtins.list[str]:
        params = {
            **self._scope(),
            "include_dynamic_secrets": "false",
            "include_managed_secrets": "false",
        }
        try:
            body = self._client.request("GET", _NAMES_PATH, params=params, what="list secrets")
        except DopplerNotFoundError as exc:
            raise self._not_found(exc) from None
        names = body.get("names")
        if not isinstance(names, builtins.list):
            raise DopplerError("Doppler returned secret names in an unexpected shape")
        return [name for name in names if isinstance(name, str)]

    @staticmethod
    def _check_owned(name: str, raw: Any, refusal: str) -> None:
        """Refuse to change a secret whose value the token cannot read, or Hegemony did not write."""
        if not isinstance(raw, str):
            raise DopplerError(
                f"Doppler secret {name} has no value the token may read (restricted visibility?)"
            )
        if not _mapping.is_hegemony_value(raw):
            raise ValueError(
                f"Doppler secret {name} holds a value Hegemony did not write; refusing to "
                f"{refusal}."
            )

    # --- SecretBackend ----------------------------------------------------------

    def read(self, path: str) -> dict[str, str] | None:
        """Read the secret at ``path``.

        Returns:
            The mapping Hegemony wrote, or ``{"value": <value>}`` for a secret whose
            value is not a JSON object of text (one a person made in Doppler, read
            with Doppler's references resolved), or ``None`` if there is none.

        Raises:
            ValueError: If ``path`` is malformed.
            DopplerError: If Doppler fails, or hides the value from the token.
        """
        name = _mapping.secret_name(self._config.name_prefix, path)
        exists, raw, computed = self._raw(name)
        if not exists:
            return None
        mapping = _mapping.decode_mapping(raw)
        if mapping is not None:
            return mapping
        value = computed if isinstance(computed, str) else raw
        if not isinstance(value, str):
            raise DopplerError(
                f"Doppler secret {name} has no value the token may read (restricted visibility?)"
            )
        return {"value": value}

    def write(self, path: str, data: Mapping[str, Any]) -> None:
        """Create or replace the secret at ``path`` with ``data``.

        Replace, not merge: the host removes a key by writing the reduced mapping.
        A change to an existing secret names the value it replaces, so Doppler
        refuses it when someone changed the secret in between. Creating a secret
        cannot name one: the read just before checks the name is free.

        Raises:
            ValueError: If ``path`` is malformed, or the secret there holds a value
                Hegemony does not write (it is never overwritten).
            DopplerError: If Doppler fails, e.g. the token may only read.
        """
        name = _mapping.secret_name(self._config.name_prefix, path)
        value = _mapping.encode_value(data)
        with self._lock:
            exists, raw, _ = self._raw(name)
            if exists:
                self._check_owned(
                    name, raw, "overwrite it. Change it in Doppler, or pick another path"
                )
                if raw == value:
                    return
                change = {
                    "name": name,
                    "originalName": name,
                    "value": value,
                    "originalValue": raw,
                }
                body: dict[str, Any] = {"change_requests": [change]}
            else:
                # Doppler takes a change request only for a secret that exists: it
                # wants originalName as text, and the name a new secret does not
                # have yet is no original. A new secret goes in the plain form.
                body = {"secrets": {name: value}}
            # Mask in errors the values as sent and each field on its own.
            sent = [value, *_mapping.field_values(data), *_mapping.field_values(raw)]
            try:
                self._client.request(
                    "POST",
                    _SECRETS_PATH,
                    json={**self._scope(), **body},
                    what="change secrets",
                    sent_values=sent,
                )
            except DopplerNotFoundError as exc:
                raise self._not_found(exc) from None

    def delete(self, path: str) -> None:
        """Delete the secret at ``path``; a missing one is not an error.

        The change names the value the read found, so Doppler refuses it when
        someone changed the secret in between: a value saved meanwhile, plain or
        not, is never deleted.

        Raises:
            ValueError: If ``path`` is malformed, or the secret holds a value Hegemony
                does not write.
            DopplerError: If Doppler fails.
        """
        name = _mapping.secret_name(self._config.name_prefix, path)
        with self._lock:
            exists, raw, _ = self._raw(name)
            if not exists:
                return
            self._check_owned(name, raw, "delete it. Delete it in Doppler")
            change = {
                "name": name,
                "originalName": name,
                "value": raw,
                "originalValue": raw,
                "shouldDelete": True,
            }
            try:
                self._client.request(
                    "POST",
                    _SECRETS_PATH,
                    json={**self._scope(), "change_requests": [change]},
                    what="delete a secret",
                    sent_values=_mapping.field_values(raw),
                )
            except DopplerError as exc:
                # Gone since the read (someone else deleted it) is success. Anything
                # else, the config out of the token's reach included, is not.
                exists, _, _ = self._raw(name)
                if exists:
                    if isinstance(exc, DopplerNotFoundError):
                        raise self._not_found(exc) from None
                    raise
                logger.info("Doppler secret was already gone")

    # builtins.list because the method name shadows the builtin in class scope.
    def list(self, path: str = "") -> builtins.list[str]:
        """List what sits directly under ``path``: folders (ending in ``/``), then secrets.

        Only names under the prefix that decode to a path are listed. A path that
        leads nowhere, or is malformed, lists as ``[]``.
        """
        try:
            folder = "/".join(_mapping.segments(path))
        except ValueError:
            return []
        paths = (
            decoded
            for name in self._names()
            if (decoded := _mapping.decode_name(self._config.name_prefix, name)) is not None
        )
        entries = folder_children(paths, folder)
        return sorted(e for e in entries if e.endswith("/")) + sorted(
            e for e in entries if not e.endswith("/")
        )

    def test(self) -> None:
        """Check the token and that it may read the config.

        It cannot check write access without writing.

        Raises:
            DopplerError: If the token is refused or the config cannot be read.
        """
        self._names()
