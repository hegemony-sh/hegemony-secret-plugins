# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Hegemony CyberArk Conjur secret backend plugin.

Registers the ``conjur`` backend type under the ``hegemony.secret_backends``
entry-point group. It reads and writes variables in
`Conjur Open Source <https://www.conjur.org/>`_ over its REST API, as a host (machine
identity) that logs in with its API key. A Hegemony secret ``<path>`` with keys
``k1..kn`` is the variables ``<policy branch>/<path>/k1`` .. ``<path>/kn``.
"""

from __future__ import annotations

from typing import Any

from hegemony_secret_sdk import SecretBackendRegistry

from ._api import ConjurAuthError, ConjurError, ConjurPermissionError
from .backend import (
    DEFAULT_POLICY_BRANCH,
    DEFAULT_TIMEOUT_SECONDS,
    ConjurBackend,
    ConjurConfig,
)

# Fields holding raw auth material. The host UI renders these with the secret/variable
# picker rather than a plain text input, and refuses plaintext values for them.
_SECRET_REF_FIELD = {"type": "string", "x_secret_ref": True}

_CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["url", "account", "login", "api_key"],
    "properties": {
        "url": {
            "type": "string",
            "title": "Conjur URL",
            "description": "Address of the Conjur server, e.g. https://conjur.example.com",
        },
        "account": {
            "type": "string",
            "title": "Account",
            "description": "The Conjur organization account, e.g. acme.",
        },
        "login": {
            "type": "string",
            "title": "Login",
            "description": (
                "The identity Hegemony logs in as: host/<host id> for a host (machine "
                "identity), e.g. host/hegemony/app."
            ),
        },
        "api_key": {
            **_SECRET_REF_FIELD,
            "title": "API key",
            "description": "The API key of that host.",
        },
        "policy_branch": {
            "type": "string",
            "title": "Policy branch",
            "description": (
                "The policy the variables live under, e.g. hegemony or apps/hegemony; "
                "root for none. Adding and removing keys loads policy into it, which "
                "needs the create and update privileges on it."
            ),
            "default": DEFAULT_POLICY_BRANCH,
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
                "Optional path to a CA certificate bundle trusted in addition to the "
                "public ones, for a server with a private certificate."
            ),
        },
        "allow_insecure_http": {
            "type": "boolean",
            "title": "Allow plain HTTP",
            "description": (
                "Accept an http:// URL. The API key and secret values then cross the "
                "network unencrypted: dev servers only."
            ),
            "default": False,
        },
    },
}


def build_conjur_backend(config: dict[str, Any]) -> ConjurBackend:
    """Build a :class:`ConjurBackend` from an already-resolved config dict."""
    return ConjurBackend(ConjurConfig.from_dict(config))


def register(registry: SecretBackendRegistry) -> None:
    """Entry point for the ``hegemony.secret_backends`` group."""
    registry.register_backend_type(
        backend_type="conjur",
        display_name="CyberArk Conjur",
        description=(
            "CyberArk Conjur Open Source: one variable per key, under a policy branch, "
            "read and written as a host with an API key."
        ),
        factory=build_conjur_backend,
        config_schema=_CONFIG_SCHEMA,
    )


__all__ = [
    "ConjurAuthError",
    "ConjurBackend",
    "ConjurConfig",
    "ConjurError",
    "ConjurPermissionError",
    "build_conjur_backend",
    "register",
]
