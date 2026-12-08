# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The small part of the Conjur REST API the backend uses, with its authentication.

Conjur authenticates a host (a machine identity) or a user by its API key:
``POST /authn/{account}/{login}/authenticate`` answers with an access token that is
valid for 8 minutes. Every other request carries it as
``Authorization: Token token="<base64 token>"``. This client gets a token on first
use, gets a new one well before the old one expires, and once more when the server
answers 401 (a token revoked or expired early, or a clock that disagrees).

Errors never contain the API key, the token or a secret value: only the method, the
resource and Conjur's own error message, which names resources, never values.
"""

from __future__ import annotations

import logging
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote

import httpx

logger = logging.getLogger(__name__)

#: Conjur's access tokens live 8 minutes; get a new one after this many seconds.
TOKEN_REFRESH_SECONDS = 5 * 60

# Conjur's own error messages are short; anything longer is not one of them.
_MAX_MESSAGE_LENGTH = 300


class ConjurError(RuntimeError):
    """Conjur refused a request, or could not be reached.

    Attributes:
        status_code: The HTTP status Conjur answered with, or ``None`` when there was
            no answer.
    """

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ConjurAuthError(ConjurError):
    """Conjur did not accept the configured login and API key."""


class ConjurPermissionError(ConjurError):
    """The configured identity may not do what was asked (403, or 404 for a resource
    it cannot see)."""


def segment(value: str) -> str:
    """``value`` as one URL path segment: every ``/`` and other reserved character
    percent-encoded, as Conjur expects for logins and resource ids."""
    return quote(value, safe="")


def _server_message(response: httpx.Response) -> str:
    """Conjur's own error message from a response, shortened; ``""`` if it has none."""
    try:
        body = response.json()
    except (ValueError, RecursionError):  # not JSON, or nested too deeply to decode
        return ""
    error = body.get("error") if isinstance(body, Mapping) else None
    message = error.get("message") if isinstance(error, Mapping) else None
    if not isinstance(message, str):
        return ""
    message = " ".join(message.split())
    if len(message) > _MAX_MESSAGE_LENGTH:
        message = message[: _MAX_MESSAGE_LENGTH - 3] + "..."
    return message


class ConjurApi:
    """An authenticated session with one Conjur server, for one account and login.

    Thread-safe: the token is shared and renewed under a lock; ``httpx.Client`` is
    safe to share between threads.
    """

    def __init__(
        self,
        *,
        url: str,
        account: str,
        login: str,
        api_key: str,
        timeout: float,
        ca_cert_file: str | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._account = account
        self._login = login
        self._api_key = api_key
        self._clock = clock
        verify: ssl.SSLContext | bool = True
        if ca_cert_file:
            # The private CA is trusted next to the public ones, not instead of them.
            verify = ssl.create_default_context()
            verify.load_verify_locations(cafile=ca_cert_file)
        self._http = httpx.Client(
            base_url=url,
            timeout=timeout,
            verify=verify,
            # The token travels in a header. Never follow a redirect: the next host
            # would get the token, or the API key on an authn request.
            follow_redirects=False,
            transport=transport,
        )
        self._lock = threading.Lock()
        self._token: str | None = None
        self._token_at = 0.0

    @property
    def account(self) -> str:
        return self._account

    def close(self) -> None:
        self._http.close()

    # --- authentication ----------------------------------------------------------

    def _authenticate(self) -> str:
        path = f"/authn/{segment(self._account)}/{segment(self._login)}/authenticate"
        # "base64" makes Conjur answer with the token already encoded for the header.
        response = self._send(
            "POST", path, content=self._api_key.encode(), headers={"Accept-Encoding": "base64"}
        )
        if response.status_code == 401:
            raise ConjurAuthError(
                f"Conjur refused the login {self._login!r} in account {self._account!r}: "
                "the API key is wrong or was rotated, the login or account does not "
                "exist, or the authn authenticator is disabled",
                status_code=401,
            )
        self._raise_for_status(response, "authenticate as", self._login)
        token = response.text.strip()
        if not token:
            raise ConjurAuthError("Conjur answered the login with an empty access token")
        return token

    def token(self, *, renew: bool = False) -> str:
        """The current access token, or a new one when it is old or ``renew`` is set."""
        with self._lock:
            if (
                renew
                or self._token is None
                or self._clock() - self._token_at >= TOKEN_REFRESH_SECONDS
            ):
                self._token = None
                token = self._authenticate()
                self._token, self._token_at = token, self._clock()
            return self._token

    # --- requests ----------------------------------------------------------------

    def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self._http.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            # httpx's messages name the address and the failure, never a header.
            raise ConjurError(
                f"Conjur request {method} failed: {type(exc).__name__}: {exc}"
            ) from None
        if response.is_redirect:
            location = response.headers.get("Location", "")
            raise ConjurError(
                f"Conjur answered {method} with an HTTP {response.status_code} redirect"
                f"{f' to {location}' if location else ''}, which is not followed because "
                "the request carries credentials. Point the backend url at the Conjur "
                "server itself.",
                status_code=response.status_code,
            )
        return response

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str | int] | None = None,
        content: bytes | None = None,
    ) -> httpx.Response:
        """Send an authenticated request; renew the token once on a 401.

        A body is sent as ``application/octet-stream``. Without a type, older Conjur
        servers parse it as a form, and a value holding ``=`` or ``&`` arrives
        mangled or empty.

        Returns the response whatever its status (except 401 after a renewal, which
        raises :class:`ConjurAuthError`): callers decide what 404 means.
        """
        extra = {} if content is None else {"Content-Type": "application/octet-stream"}
        headers = {"Authorization": f'Token token="{self.token()}"', **extra}
        response = self._send(method, path, params=params, content=content, headers=headers)
        if response.status_code == 401:
            logger.debug("Conjur answered 401; getting a new access token")
            headers = {"Authorization": f'Token token="{self.token(renew=True)}"', **extra}
            response = self._send(method, path, params=params, content=content, headers=headers)
            if response.status_code == 401:
                raise ConjurAuthError(
                    f"Conjur refused a fresh access token for {self._login!r} on {method}",
                    status_code=401,
                )
        return response

    @staticmethod
    def _raise_for_status(response: httpx.Response, action: str, resource: str) -> None:
        status = response.status_code
        if 200 <= status < 300:
            return
        message = _server_message(response)
        detail = f": {message}" if message else ""
        text = f"Conjur could not {action} {resource!r} (HTTP {status}){detail}"
        if status in (403, 404):
            raise ConjurPermissionError(text, status_code=status)
        raise ConjurError(text, status_code=status)

    def check(self, response: httpx.Response, action: str, resource: str) -> httpx.Response:
        """Raise for a non-2xx ``response``; ``action`` and ``resource`` say what failed."""
        self._raise_for_status(response, action, resource)
        return response
