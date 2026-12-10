# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Hegemony Doppler secret backend plugin.

Registers the ``doppler`` backend type under the ``hegemony.secret_backends``
entry-point group. It reads and writes the secrets of one `Doppler
<https://www.doppler.com>`_ config through Doppler's REST API: one Doppler secret
per Hegemony path, named after the path under a prefix, holding the mapping as JSON.
"""

from __future__ import annotations

from typing import Any

from hegemony_secret_sdk import SecretBackendRegistry

from ._client import (
    DopplerAuthError,
    DopplerError,
    DopplerNotFoundError,
    DopplerPermissionError,
    DopplerRateLimitError,
)
from ._mapping import DEFAULT_NAME_PREFIX
from .backend import DEFAULT_TIMEOUT_SECONDS, DopplerBackend, DopplerConfig

_CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["token"],
    "properties": {
        "token": {
            # Raw auth material: the host renders the secret/variable picker for it
            # and refuses a plaintext value.
            "type": "string",
            "x_secret_ref": True,
            "title": "Token",
            "description": (
                "A service token with read/write access to one config (Project → config "
                "→ Access → Service Tokens), or a service account token with project "
                "and config set."
            ),
        },
        "project": {
            "type": "string",
            "title": "Project",
            "description": (
                "Name of the Doppler project. Leave empty with a service token: it "
                "belongs to one config."
            ),
        },
        "config": {
            "type": "string",
            "title": "Config",
            "description": "Name of the config, e.g. prd. Leave empty with a service token.",
        },
        "name_prefix": {
            "type": "string",
            "title": "Secret name prefix",
            "description": (
                "Start of every secret name Hegemony uses: the path a/b is the secret "
                "PREFIX__A__B. Upper-case letters, digits and single '_'."
            ),
            "default": DEFAULT_NAME_PREFIX,
        },
        "timeout": {
            "type": "integer",
            "title": "Request timeout (seconds)",
            "default": DEFAULT_TIMEOUT_SECONDS,
            "minimum": 1,
        },
    },
}


def build_doppler_backend(config: dict[str, Any]) -> DopplerBackend:
    """Build a :class:`DopplerBackend` from an already-resolved config dict."""
    return DopplerBackend(DopplerConfig.from_dict(config))


def register(registry: SecretBackendRegistry) -> None:
    """Entry point for the ``hegemony.secret_backends`` group."""
    registry.register_backend_type(
        backend_type="doppler",
        display_name="Doppler",
        description=(
            "Doppler: the secrets of one config, one Doppler secret per Hegemony "
            "path, read with a service token."
        ),
        factory=build_doppler_backend,
        config_schema=_CONFIG_SCHEMA,
    )


__all__ = [
    "DopplerAuthError",
    "DopplerBackend",
    "DopplerConfig",
    "DopplerError",
    "DopplerNotFoundError",
    "DopplerPermissionError",
    "DopplerRateLimitError",
    "build_doppler_backend",
    "register",
]
