# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Hegemony Infisical secret backend plugin.

Registers the ``infisical`` backend type under the ``hegemony.secret_backends``
entry-point group. It reads and writes the secrets of one environment of an
`Infisical <https://infisical.com>`_ project, on Infisical Cloud (US or EU) or a
self-hosted server, through Infisical's REST API, logged in as a machine identity
with Universal Auth. A reference path names a folder under ``base_path``; the
secrets in that folder are the keys of the mapping it resolves to.
"""

from __future__ import annotations

from typing import Any

from hegemony_secret_sdk import SecretBackendRegistry

from ._client import (
    InfisicalAuthError,
    InfisicalError,
    InfisicalNotFoundError,
    InfisicalPermissionError,
)
from .backend import (
    DEFAULT_SITE_URL,
    DEFAULT_TIMEOUT_SECONDS,
    InfisicalBackend,
    InfisicalConfig,
)

# Fields holding raw auth material. The host UI renders these with the secret/variable
# picker rather than a plain text input, and refuses plaintext values for them.
_SECRET_REF_FIELD = {"type": "string", "x_secret_ref": True}

_CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["client_id", "client_secret", "project_id", "environment"],
    "properties": {
        "site_url": {
            "type": "string",
            "title": "Site URL",
            "description": (
                "https://app.infisical.com (US cloud), https://eu.infisical.com (EU "
                "cloud), or the address of a self-hosted Infisical server"
            ),
            "default": DEFAULT_SITE_URL,
        },
        "client_id": {
            "type": "string",
            "title": "Universal Auth client ID",
            "description": (
                "Client ID of the machine identity's Universal Auth method "
                "(Organization → Access Control → Identities)."
            ),
        },
        "client_secret": {
            **_SECRET_REF_FIELD,
            "title": "Universal Auth client secret",
        },
        "project_id": {
            "type": "string",
            "title": "Project ID",
            "description": "ID of the Infisical project (Project Settings → Project ID).",
        },
        "environment": {
            "type": "string",
            "title": "Environment slug",
            "description": "Slug of the project environment, e.g. dev, staging or prod.",
        },
        "base_path": {
            "type": "string",
            "title": "Base folder",
            "description": (
                "Infisical folder every Hegemony secret lives under, e.g. /hegemony. "
                "Folder names: letters, digits, '-' and '_'."
            ),
            "default": "/",
        },
        "timeout": {
            "type": "integer",
            "title": "Request timeout (seconds)",
            "default": DEFAULT_TIMEOUT_SECONDS,
            "minimum": 1,
        },
        "ca_cert_file": {
            "type": "string",
            "title": "CA certificate file",
            "description": (
                "Optional path to a CA certificate bundle to trust in addition to the "
                "public ones, for a server with a private certificate."
            ),
        },
        "allow_insecure_http": {
            "type": "boolean",
            "title": "Allow plain HTTP",
            "description": (
                "Accept an http:// site URL. Off by default: plain HTTP sends the client "
                "secret and every secret value across the network in cleartext."
            ),
            "default": False,
        },
    },
}


def build_infisical_backend(config: dict[str, Any]) -> InfisicalBackend:
    """Build an :class:`InfisicalBackend` from an already-resolved config dict."""
    return InfisicalBackend(InfisicalConfig.from_dict(config))


def register(registry: SecretBackendRegistry) -> None:
    """Entry point for the ``hegemony.secret_backends`` group."""
    registry.register_backend_type(
        backend_type="infisical",
        display_name="Infisical",
        description=(
            "Infisical (Infisical Cloud or self-hosted): the secrets of one project "
            "environment, a folder per Hegemony secret, read with a machine identity "
            "(Universal Auth)."
        ),
        factory=build_infisical_backend,
        config_schema=_CONFIG_SCHEMA,
    )


__all__ = [
    "InfisicalAuthError",
    "InfisicalBackend",
    "InfisicalConfig",
    "InfisicalError",
    "InfisicalNotFoundError",
    "InfisicalPermissionError",
    "build_infisical_backend",
    "register",
]
