# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Infisical secret backend: folders as secrets, the secrets in a folder as its keys.

A Hegemony reference path names an Infisical folder under ``base_path`` in one
project environment, and the secret is the mapping of the secret names in that
folder (not below it) to their values. See :mod:`._mapping` for how path
segments, keys and values that Infisical would refuse or change are stored.

- ``read`` lists the folder's secrets, without expanding secret references or
  imports, so a value reads back exactly as it was written.
- ``write`` makes the folder hold exactly the mapping: it creates, updates and
  deletes secrets with Infisical's batch endpoints, and creates missing folders,
  marking each one it creates in its description.
- ``delete`` deletes the folder's secrets, then every folder on the way up to
  ``base_path`` that Hegemony created and that is now empty.
- ``list`` returns sub-folders that hold folders (``name/``) and sub-folders
  that hold secrets (``name``); a folder that holds both is listed both ways.
"""

from __future__ import annotations

import builtins
import contextlib
import logging
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from ._client import (
    InfisicalClient,
    InfisicalError,
    InfisicalNotFoundError,
    InfisicalPermissionError,
)
from ._mapping import (
    check_secret_name,
    decode_segment,
    decode_value,
    encode_value,
    folder_path,
    parse_base_path,
    secret_folder_path,
)

logger = logging.getLogger(__name__)

DEFAULT_SITE_URL = "https://app.infisical.com"
DEFAULT_TIMEOUT_SECONDS = 30
#: Most secrets sent in one batch request. Self-hosted servers may set a limit
#: (MAX_SECRETS_PER_BATCH_REQUEST); none is set by default.
BATCH_SIZE = 100
#: The description of every folder the backend creates. ``delete`` removes only
#: folders that carry it, and only once they are empty.
FOLDER_DESCRIPTION = "Created by Hegemony; removed by Hegemony once it is empty."

_SECRETS_PATH = "/api/v4/secrets"
_BATCH_PATH = "/api/v4/secrets/batch"
_FOLDERS_PATH = "/api/v2/folders"


# --- configuration -----------------------------------------------------------------


def _normalize_int(name: str, value: Any, default: int, minimum: int) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(str(value).strip())
    except ValueError:
        raise ValueError(f"Infisical backend config has a non-numeric {name}") from None
    if number < minimum:
        raise ValueError(f"Infisical backend config {name} must be at least {minimum}")
    return number


def _normalize_bool(name: str, value: Any, default: bool) -> bool:
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    raise ValueError(f"Infisical backend config {name} must be true or false")


def _required(config: Mapping[str, Any], name: str) -> str:
    value = config.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Infisical backend config is missing {name}")
    return value.strip()


def _optional(config: Mapping[str, Any], name: str) -> str | None:
    value = config.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _is_plain_token(value: str) -> bool:
    """No whitespace, control character or ``/``: safe as an id or slug in a request."""
    return bool(value) and all(c.isprintable() and not c.isspace() and c != "/" for c in value)


def _check_site_url(site_url: str, allow_insecure_http: bool) -> str:
    site_url = site_url.rstrip("/")
    try:
        parts = urlsplit(site_url)
    except ValueError:
        # The parser's message quotes the address, credentials included.
        parts = None
    schemes = ("https", "http") if allow_insecure_http else ("https",)
    if (
        parts is None
        # urlsplit drops tabs and newlines before it parses, but the address is
        # used as given: refuse any whitespace or control character in it.
        or any(character.isspace() or not character.isprintable() for character in site_url)
        or parts.scheme not in schemes
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        if parts is not None and parts.scheme == "http" and not allow_insecure_http:
            raise ValueError(
                "Infisical backend config site_url is not HTTPS: the client secret and "
                "every secret value would cross the network in cleartext. Use an "
                "https:// address, or set allow_insecure_http to accept the risk."
            )
        raise ValueError(
            "Infisical backend config site_url must be an https:// address without "
            "credentials, query or fragment, e.g. https://app.infisical.com"
        )
    return site_url


@dataclass(frozen=True, repr=False)
class InfisicalConfig:
    """Configuration for an Infisical backend.

    Attributes:
        site_url: Base address (``https://app.infisical.com``, ``https://eu.infisical.com``
            or a self-hosted server)
        client_id: Universal Auth client id of the machine identity
        client_secret: Universal Auth client secret of the machine identity
        project_id: Id of the Infisical project
        environment: Slug of the project environment (e.g. ``prod``)
        base_path: Infisical folder every Hegemony path lives under (``/`` by default)
        ca_cert_file: Optional CA bundle to trust in addition to the system ones
        timeout: Per-request timeout in seconds
        allow_insecure_http: Accept an ``http://`` site_url
    """

    site_url: str
    client_id: str
    client_secret: str
    project_id: str
    environment: str
    base_path: str = "/"
    ca_cert_file: str | None = None
    timeout: int = DEFAULT_TIMEOUT_SECONDS
    allow_insecure_http: bool = False

    def __post_init__(self) -> None:
        # from_dict checks this too; repeat it for a config built directly, so an
        # http:// address never carries credentials without the explicit opt-in.
        _check_site_url(self.site_url, self.allow_insecure_http)

    def __repr__(self) -> str:
        # The dataclass default would print the client secret.
        return (
            f"InfisicalConfig(site_url={self.site_url!r}, project_id={self.project_id!r}, "
            f"environment={self.environment!r}, base_path={self.base_path!r}, "
            "<credentials redacted>)"
        )

    @classmethod
    def from_dict(cls, config: Mapping[str, Any]) -> InfisicalConfig:
        """Create an :class:`InfisicalConfig` from a dictionary resolved by the host.

        Raises:
            ValueError: If a required value is missing or a value is malformed.
        """
        allow_insecure_http = _normalize_bool(
            "allow_insecure_http", config.get("allow_insecure_http"), False
        )
        site_url = _check_site_url(
            _optional(config, "site_url") or DEFAULT_SITE_URL, allow_insecure_http
        )
        project_id = _required(config, "project_id")
        environment = _required(config, "environment")
        for name, value in (("project_id", project_id), ("environment", environment)):
            if not _is_plain_token(value):
                raise ValueError(
                    f"Infisical backend config {name} must not contain whitespace or '/'"
                )
        base_path = config.get("base_path")
        if base_path is not None and not isinstance(base_path, str):
            raise ValueError("Infisical backend config base_path must be a string")
        return cls(
            site_url=site_url,
            client_id=_required(config, "client_id"),
            client_secret=_required(config, "client_secret"),
            project_id=project_id,
            environment=environment,
            base_path=parse_base_path(base_path),
            ca_cert_file=_optional(config, "ca_cert_file"),
            timeout=_normalize_int("timeout", config.get("timeout"), DEFAULT_TIMEOUT_SECONDS, 1),
            allow_insecure_http=allow_insecure_http,
        )


# --- the backend -------------------------------------------------------------------


def _chunks(items: builtins.list[Any], size: int = BATCH_SIZE) -> Iterable[builtins.list[Any]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _parent(folder: str) -> tuple[str, str]:
    """``("/a/b", "c")`` for ``/a/b/c``; ``("/", "a")`` for ``/a``."""
    head, _, name = folder.rpartition("/")
    return head or "/", name


def _join(parent: str, name: str) -> str:
    return f"/{name}" if parent == "/" else f"{parent}/{name}"


class InfisicalBackend:
    """Secrets backend for one environment of an Infisical project.

    Example:
        config = InfisicalConfig.from_dict({
            "client_id": "00000000-0000-0000-0000-000000000000",
            "client_secret": "...",
            "project_id": "00000000-0000-0000-0000-000000000001",
            "environment": "prod",
            "base_path": "/hegemony",
        })
        backend = InfisicalBackend(config)

        backend.write("orgs/acme/router", {"username": "admin", "password": "..."})
        backend.read("orgs/acme/router")["password"]
    """

    def __init__(
        self,
        config: InfisicalConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Any = time.sleep,
    ) -> None:
        """Initialize the backend. Nothing is sent until the first call.

        Args:
            config: Infisical backend configuration
            transport: Optional httpx transport, for tests
            sleep: Optional replacement for :func:`time.sleep`, for tests
        """
        self._config = config
        self._client = InfisicalClient(
            site_url=config.site_url,
            client_id=config.client_id,
            client_secret=config.client_secret,
            timeout=config.timeout,
            ca_cert_file=config.ca_cert_file,
            transport=transport,
            sleep=sleep,
        )

    def __repr__(self) -> str:
        return f"InfisicalBackend({self._config!r})"

    def close(self) -> None:
        """Close the HTTP connections. The backend cannot be used after this."""
        self._client.close()

    # --- requests ---------------------------------------------------------------

    def _scope(self) -> dict[str, str]:
        return {"projectId": self._config.project_id, "environment": self._config.environment}

    def _list_secrets(
        self, folder: str, *, values: bool, recursive: bool = False
    ) -> builtins.list[Mapping[str, Any]] | None:
        """The shared secrets in ``folder``; ``None`` if the folder does not exist."""
        params = {
            **self._scope(),
            "secretPath": folder,
            "viewSecretValue": "true" if values else "false",
            # Values as stored: no ${...} reference expansion, no imported secrets.
            "expandSecretReferences": "false",
            "includeImports": "false",
            "includePersonalOverrides": "false",
            "recursive": "true" if recursive else "false",
        }
        try:
            body = self._client.request(
                "GET", _SECRETS_PATH, params=params, what=f"list the secrets in {folder}"
            )
        except InfisicalNotFoundError:
            # A missing folder is a 404, and so is a missing environment: tell them apart.
            self._check_environment()
            return None
        secrets = body.get("secrets")
        if not isinstance(secrets, list):
            raise InfisicalError(f"Infisical listed the secrets in {folder} without a list")
        return [
            secret
            for secret in secrets
            if isinstance(secret, Mapping)
            and isinstance(secret.get("secretKey"), str)
            and secret.get("type", "shared") == "shared"
        ]

    def _list_folders(
        self, parent: str, *, recursive: bool = False
    ) -> builtins.list[Mapping[str, Any]]:
        """The folders in ``parent`` (``[]`` if it does not exist)."""
        params = {**self._scope(), "path": parent}
        if recursive:
            params["recursive"] = "true"
        body = self._client.request(
            "GET", _FOLDERS_PATH, params=params, what=f"list the folders in {parent}"
        )
        folders = body.get("folders")
        if not isinstance(folders, list):
            raise InfisicalError(f"Infisical listed the folders in {parent} without a list")
        return [f for f in folders if isinstance(f, Mapping) and isinstance(f.get("name"), str)]

    def _check_environment(self) -> None:
        """Raise unless the project and environment exist and the identity can see them."""
        try:
            self._list_folders("/")
        except InfisicalNotFoundError as exc:
            raise InfisicalNotFoundError(
                f"Infisical project {self._config.project_id!r} has no environment "
                f"{self._config.environment!r}, or the machine identity cannot see it",
                status=exc.status,
            ) from None

    def _batch(
        self, method: str, folder: str, secrets: builtins.list[dict[str, str]], what: str
    ) -> None:
        sent = [s["secretValue"] for s in secrets if "secretValue" in s]
        for chunk in _chunks(secrets):
            body = self._client.request(
                method,
                _BATCH_PATH,
                json={**self._scope(), "secretPath": folder, "secrets": chunk},
                what=f"{what} secrets in {folder}",
                sent_values=sent,
            )
            if "approval" in body:
                raise InfisicalError(
                    f"Infisical holds the change to {folder} for approval: a change "
                    "policy covers this path, so nothing is applied until someone "
                    "approves it in Infisical. Exempt the machine identity from the "
                    "policy, or use a path no policy covers."
                )

    # --- folders ----------------------------------------------------------------

    def _create_folder(self, parent: str, name: str) -> None:
        try:
            self._client.request(
                "POST",
                _FOLDERS_PATH,
                json={
                    **self._scope(),
                    "path": parent,
                    "name": name,
                    "description": FOLDER_DESCRIPTION,
                },
                what=f"create the folder {_join(parent, name)}",
            )
        except InfisicalError as exc:
            # Another writer may have created it since we looked.
            if exc.status != 400 or not any(
                f.get("name") == name for f in self._list_folders(parent)
            ):
                raise

    def _ensure_folder(self, folder: str) -> None:
        """Create ``folder`` and any missing parent, each marked as Hegemony's."""
        parent = "/"
        creating = False
        for name in [part for part in folder.split("/") if part]:
            if creating or not any(f.get("name") == name for f in self._list_folders(parent)):
                creating = True
                self._create_folder(parent, name)
            parent = _join(parent, name)

    def _prune(self, folder: str) -> None:
        """Delete ``folder`` and its parents while Hegemony made them and they are empty.

        Never above ``base_path``, and never a folder someone else created: it may
        carry access rules, imports or syncs. Failing here leaves an empty folder
        behind, nothing worse, so it is logged rather than raised.
        """
        base_depth = len([p for p in self._config.base_path.split("/") if p])
        try:
            while len([p for p in folder.split("/") if p]) > base_depth:
                parent, name = _parent(folder)
                entry = next((f for f in self._list_folders(parent) if f.get("name") == name), None)
                if entry is None:
                    folder = parent
                    continue
                folder_id = entry.get("id")
                if entry.get("description") != FOLDER_DESCRIPTION or not (
                    isinstance(folder_id, str) and folder_id
                ):
                    return
                if self._list_folders(folder) or self._list_secrets(folder, values=False):
                    return
                # Delete by id, not name: a folder someone else made under the same
                # name meanwhile is not the one checked. A 404: it is gone already.
                with contextlib.suppress(InfisicalNotFoundError):
                    self._client.request(
                        "DELETE",
                        f"{_FOLDERS_PATH}/{quote(folder_id, safe='')}",
                        json={**self._scope(), "path": parent, "forceDelete": False},
                        what=f"delete the empty folder {folder}",
                    )
                folder = parent
        except InfisicalError as exc:
            # A 400 here is the server refusing a folder that is no longer empty.
            logger.warning("Infisical: left the folder %s in place: %s", folder, exc)

    # --- SecretBackend ----------------------------------------------------------

    def read(self, path: str) -> dict[str, str] | None:
        """Read the secrets in the folder ``path`` names.

        Returns:
            Mapping of secret name to value, or ``None`` if the folder does not
            exist or holds no secrets.

        Raises:
            ValueError: ``path`` is malformed.
            InfisicalPermissionError: The identity may not read the values.
            InfisicalError: Any other failure.
        """
        folder = secret_folder_path(self._config.base_path, path)
        secrets = self._list_secrets(folder, values=True)
        if not secrets:
            return None
        result: dict[str, str] = {}
        for secret in secrets:
            value = secret.get("secretValue")
            if secret.get("secretValueHidden") or not isinstance(value, str):
                raise InfisicalPermissionError(
                    f"Infisical hides the secret values in {folder} from the machine "
                    "identity: give it the Read Value permission on secrets"
                )
            result[str(secret["secretKey"])] = decode_value(value)
        return result

    def write(self, path: str, data: Mapping[str, Any]) -> None:
        """Make the folder ``path`` names hold exactly ``data``.

        Secrets not in ``data`` are deleted (replace, not merge: the host removes a
        key by writing the reduced mapping); missing folders are created.

        Raises:
            ValueError: ``path`` is malformed, or a key breaks Infisical's rules.
            InfisicalError: Infisical refused a change, or holds it for approval.
        """
        wanted = {check_secret_name(key): encode_value(value) for key, value in data.items()}
        folder = secret_folder_path(self._config.base_path, path)
        listed = self._list_secrets(folder, values=True)
        if listed is None:
            self._ensure_folder(folder)
            listed = []
        existing: dict[str, str | None] = {}
        for secret in listed:
            value = secret.get("secretValue")
            hidden = secret.get("secretValueHidden") or not isinstance(value, str)
            existing[str(secret["secretKey"])] = None if hidden else value

        creates = [
            {"secretKey": key, "secretValue": value}
            for key, value in wanted.items()
            if key not in existing
        ]
        updates = [
            {"secretKey": key, "secretValue": value}
            for key, value in wanted.items()
            if key in existing and existing[key] != value
        ]
        deletes = [{"secretKey": key} for key in existing if key not in wanted]
        if creates:
            self._batch("POST", folder, creates, "create")
        if updates:
            self._batch("PATCH", folder, updates, "update")
        if deletes:
            self._batch("DELETE", folder, deletes, "delete")

    def delete(self, path: str) -> None:
        """Delete the secrets in the folder ``path`` names; a missing one is not an error.

        Then removes the folder, and its parents up to ``base_path``, where
        Hegemony created them and they are left empty. Infisical keeps deleted
        secrets in the folder's history (point-in-time recovery) where the plan
        has it.

        Raises:
            ValueError: ``path`` is malformed.
            InfisicalError: Infisical refused the deletion.
        """
        folder = secret_folder_path(self._config.base_path, path)
        for attempt in range(2):
            secrets = self._list_secrets(folder, values=False)
            if secrets is None:
                return
            keys = [{"secretKey": str(secret["secretKey"])} for secret in secrets]
            if not keys:
                break
            try:
                self._batch("DELETE", folder, keys, "delete")
                break
            except InfisicalNotFoundError:
                # Another caller deleted one of them first: look again, once.
                if attempt:
                    raise
        self._prune(folder)

    # builtins.list because the method name shadows the builtin in class scope.
    def list(self, path: str = "") -> builtins.list[str]:
        """List the folders directly under ``path``.

        Returns:
            ``name/`` for a sub-folder that holds folders and ``name`` for one that
            holds secrets (both for one that holds both), folders first; ``[]``
            for a path that does not exist. Folders that hold nothing are left out.

        Raises:
            ValueError: ``path`` is malformed.
        """
        folder = folder_path(self._config.base_path, path)
        prefix = "" if folder == "/" else folder
        containers: set[str] = set()
        leaves: set[str] = set()
        for entry in self._list_folders(folder, recursive=True):
            relative = entry.get("relativePath") or entry.get("path")
            if not isinstance(relative, str):
                continue
            parts = [part for part in relative.split("/") if part]
            if len(parts) > 1:
                containers.add(parts[0])
        secrets = self._list_secrets(folder, values=False, recursive=True) or []
        for secret in secrets:
            secret_path = secret.get("secretPath")
            if not isinstance(secret_path, str) or not secret_path.startswith(prefix + "/"):
                continue
            parts = [part for part in secret_path[len(prefix) :].split("/") if part]
            if len(parts) == 1:
                leaves.add(parts[0])
            elif parts:
                containers.add(parts[0])
        decoded_containers = {decode_segment(name) for name in containers}
        decoded_leaves = {decode_segment(name) for name in leaves}
        return sorted(f"{name}/" for name in decoded_containers if name) + sorted(
            name for name in decoded_leaves if name
        )

    def test(self) -> None:
        """Log in afresh and check the project, environment and base path can be read.

        Raises:
            InfisicalError: The login or the check failed.
        """
        self._client.login()
        self._check_environment()
        # Proves the identity may list secrets under base_path. A missing base_path
        # passes without that proof: the first write creates it.
        self._list_secrets(self._config.base_path, values=False)
