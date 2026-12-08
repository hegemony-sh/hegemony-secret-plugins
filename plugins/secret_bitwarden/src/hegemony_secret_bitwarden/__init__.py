# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Hegemony Bitwarden secret backend plugin.

Registers the ``bitwarden`` backend type under the ``hegemony.secret_backends``
entry-point group. It reads and writes the items of one organization in a Bitwarden
password vault, on bitwarden.com, a self-hosted Bitwarden server or a
`Vaultwarden <https://github.com/dani-garcia/vaultwarden>`_ server, resolving
``"<collection>/<item>"`` reference paths to a mapping of item field names to values.

It drives the official Bitwarden CLI (``bw serve``), which must be installed where the
plugin runs. Bitwarden Secrets Manager is a different product with a different API;
this plugin does not talk to it.
"""

from __future__ import annotations

from typing import Any

from hegemony_secret_sdk import SecretBackendRegistry

from ._bw import MIN_BW_VERSION, BitwardenCliError
from .backend import (
    DEFAULT_BW_PATH,
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_VALUE_BYTES,
    BitwardenBackend,
    BitwardenConfig,
)

# Fields holding raw auth material. The host UI renders these with the secret/variable
# picker rather than a plain text input, and refuses plaintext values for them.
_SECRET_REF_FIELD = {"type": "string", "x_secret_ref": True}

_CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["server_url", "client_id", "client_secret", "master_password", "organization"],
    "properties": {
        "server_url": {
            "type": "string",
            "title": "Server URL",
            "description": (
                "https://vault.bitwarden.com (US cloud), https://vault.bitwarden.eu "
                "(EU cloud), or the address of a self-hosted Bitwarden or Vaultwarden server"
            ),
            "default": "https://vault.bitwarden.com",
        },
        "client_id": {
            "type": "string",
            "title": "API key client_id",
            "description": (
                "Personal API key id of a dedicated service user, e.g. user.<id> "
                "(web vault: Settings → Security → Keys → View API key)."
            ),
        },
        "client_secret": {
            **_SECRET_REF_FIELD,
            "title": "API key client_secret",
        },
        "master_password": {
            **_SECRET_REF_FIELD,
            "title": "Master password",
            "description": (
                "Master password of the service user. The server stores only encrypted "
                "data; the password unlocks it locally and is never sent to the server."
            ),
        },
        "organization": {
            "type": "string",
            "title": "Organization",
            "description": "Name or id of the organization whose collections hold the secrets.",
        },
        "cache_ttl_seconds": {
            "type": "integer",
            "title": "Cache lifetime (seconds)",
            "description": (
                "How long reads reuse a synced copy of the vault. Every refresh syncs "
                "the whole vault; 0 refreshes on every read."
            ),
            "default": DEFAULT_CACHE_TTL_SECONDS,
            "minimum": 0,
        },
        "timeout": {
            "type": "integer",
            "title": "Request timeout (seconds)",
            "description": "How long one request to the Bitwarden CLI may take.",
            "default": DEFAULT_TIMEOUT_SECONDS,
            "minimum": 1,
        },
        "bw_path": {
            "type": "string",
            "title": "Bitwarden CLI",
            "description": (
                "The bw executable, by name on the PATH or as a full path. Version "
                f"{'.'.join(map(str, MIN_BW_VERSION))} or newer."
            ),
            "default": DEFAULT_BW_PATH,
        },
        "ca_cert_file": {
            "type": "string",
            "title": "CA certificate file",
            "description": (
                "Optional path to a CA certificate bundle the CLI trusts in addition to "
                "the public ones, for a server with a private certificate."
            ),
        },
    },
}


def build_bitwarden_backend(config: dict[str, Any]) -> BitwardenBackend:
    """Build a :class:`BitwardenBackend` from an already-resolved config dict."""
    return BitwardenBackend(BitwardenConfig.from_dict(config))


def register(registry: SecretBackendRegistry) -> None:
    """Entry point for the ``hegemony.secret_backends`` group."""
    registry.register_backend_type(
        backend_type="bitwarden",
        display_name="Bitwarden",
        description=(
            "Bitwarden password vault (bitwarden.com, self-hosted Bitwarden or "
            "Vaultwarden): the items of one organization, addressed as "
            "<collection>/<item>. Needs the Bitwarden CLI."
        ),
        factory=build_bitwarden_backend,
        config_schema=_CONFIG_SCHEMA,
    )


__all__ = [
    "MAX_VALUE_BYTES",
    "MIN_BW_VERSION",
    "BitwardenBackend",
    "BitwardenCliError",
    "BitwardenConfig",
    "build_bitwarden_backend",
    "register",
]
