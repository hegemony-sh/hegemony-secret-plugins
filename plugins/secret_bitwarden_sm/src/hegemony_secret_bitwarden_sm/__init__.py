# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Hegemony Bitwarden Secrets Manager secret backend plugin.

Registers the ``bitwarden_sm`` backend type under the ``hegemony.secret_backends``
entry-point group. It keeps each Hegemony secret as one secret of a Bitwarden
Secrets Manager project, on bitwarden.com (US or EU) or a self-hosted Bitwarden
server: the secret's key is the Hegemony path, its value the mapping as JSON.

It runs the Bitwarden Secrets Manager CLI (``bws``), which the operator installs
where the plugin runs, as a machine account with an access token. Bitwarden
Password Manager is a different product; the ``bitwarden`` plugin talks to it.
"""

from __future__ import annotations

from typing import Any

from hegemony_secret_sdk import SecretBackendRegistry

from ._bws import (
    MIN_BWS_VERSION,
    BitwardenSmAuthError,
    BitwardenSmError,
    BitwardenSmNotFoundError,
    BitwardenSmPermissionError,
    BitwardenSmRateLimitError,
)
from ._mapping import MAX_KEY_BYTES, MAX_VALUE_BYTES
from .backend import (
    DEFAULT_BWS_PATH,
    DEFAULT_SERVER_URL,
    DEFAULT_TIMEOUT_SECONDS,
    BitwardenSmBackend,
    BitwardenSmConfig,
)

_CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["access_token", "project_id"],
    "properties": {
        "server_url": {
            "type": "string",
            "title": "Server URL",
            "description": (
                "https://vault.bitwarden.com (US cloud), https://vault.bitwarden.eu "
                "(EU cloud), or the address of a self-hosted Bitwarden server"
            ),
            "default": DEFAULT_SERVER_URL,
        },
        "access_token": {
            # Raw auth material: the host renders the secret/variable picker for it
            # and refuses a plaintext value.
            "type": "string",
            "x_secret_ref": True,
            "title": "Access token",
            "description": (
                "Access token of a machine account (Secrets Manager → Machine accounts "
                "→ Access tokens)."
            ),
        },
        "project_id": {
            "type": "string",
            "title": "Project id",
            "description": (
                "Id of the project the secrets live in. The machine account needs "
                "Can read, write access to it to create and change secrets."
            ),
        },
        "base_path": {
            "type": "string",
            "title": "Base path",
            "description": (
                "Optional prefix of every secret key Hegemony uses, e.g. hegemony: "
                "the path a/b is then the key hegemony/a/b."
            ),
            "default": "",
        },
        "timeout": {
            "type": "integer",
            "title": "Command timeout (seconds)",
            "description": "How long one bws command may take.",
            "default": DEFAULT_TIMEOUT_SECONDS,
            "minimum": 1,
        },
        "bws_path": {
            "type": "string",
            "title": "Secrets Manager CLI",
            "description": (
                "The bws executable, by name on the PATH or as a full path. Version "
                f"{'.'.join(map(str, MIN_BWS_VERSION))} or newer."
            ),
            "default": DEFAULT_BWS_PATH,
        },
    },
}


def build_bitwarden_sm_backend(config: dict[str, Any]) -> BitwardenSmBackend:
    """Build a :class:`BitwardenSmBackend` from an already-resolved config dict."""
    return BitwardenSmBackend(BitwardenSmConfig.from_dict(config))


def register(registry: SecretBackendRegistry) -> None:
    """Entry point for the ``hegemony.secret_backends`` group."""
    registry.register_backend_type(
        backend_type="bitwarden_sm",
        display_name="Bitwarden Secrets Manager",
        description=(
            "Bitwarden Secrets Manager (bitwarden.com or self-hosted Bitwarden): one "
            "secret per Hegemony path in one project, as a machine account. Needs the "
            "bws CLI."
        ),
        factory=build_bitwarden_sm_backend,
        config_schema=_CONFIG_SCHEMA,
    )


__all__ = [
    "MAX_KEY_BYTES",
    "MAX_VALUE_BYTES",
    "MIN_BWS_VERSION",
    "BitwardenSmAuthError",
    "BitwardenSmBackend",
    "BitwardenSmConfig",
    "BitwardenSmError",
    "BitwardenSmNotFoundError",
    "BitwardenSmPermissionError",
    "BitwardenSmRateLimitError",
    "build_bitwarden_sm_backend",
    "register",
]
