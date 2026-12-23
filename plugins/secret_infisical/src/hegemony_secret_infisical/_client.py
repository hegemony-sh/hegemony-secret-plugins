# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A small HTTP client for Infisical's REST API, logged in as a machine identity.

It logs in with Universal Auth (``POST /api/v1/auth/universal-auth/login``), keeps
the access token until shortly before it expires, and logs in again then, or as
soon as the server answers 401. Every other request carries the token as a bearer
token. Redirects are never followed: the token would travel with them.

Errors never carry a credential: messages from the server are cut short and
scrubbed of the client secret, the access token and any value the request sent.
"""

from __future__ import annotations

import email.utils
import json
import logging
import math
import ssl
import threading
import time
from collections.abc import Iterable, Mapping
from datetime import UTC
from typing import Any

import httpx

logger = logging.getLogger(__name__)

LOGIN_PATH = "/api/v1/auth/universal-auth/login"
# A token is renewed this long before it expires, or half its lifetime when shorter.
TOKEN_RENEW_MARGIN_SECONDS = 60.0
# A 429 is retried this often, waiting what Retry-After says, capped.
MAX_RATE_LIMIT_RETRIES = 3
MAX_RETRY_AFTER_SECONDS = 10.0
# Longest server message an error quotes.
_MAX_MESSAGE_LENGTH = 300


class InfisicalError(Exception):
    """A request to Infisical failed.

    ``status`` is the HTTP status, or ``None`` when no answer came back.
    """

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class InfisicalAuthError(InfisicalError):
    """Infisical refused the machine identity's credentials or its access token."""


class InfisicalPermissionError(InfisicalError):
    """The machine identity may not do this (HTTP 403, or values hidden from it)."""


class InfisicalNotFoundError(InfisicalError):
    """Infisical answered 404: a folder, environment or project does not exist."""


def scrub(text: str, secrets: Iterable[str]) -> str:
    """``text`` cut to a readable length, with every one of ``secrets`` masked."""
    # Each secret as sent, and as it reads inside the JSON a structured error is
    # turned into (quotes, backslashes and newlines escaped; non-ASCII as-is or
    # as \u escapes), longest first so no part of a longer one is left.
    forms: set[str] = set()
    for secret in secrets:
        if secret:
            forms.add(secret)
            forms.add(json.dumps(secret, ensure_ascii=False)[1:-1])
            forms.add(json.dumps(secret)[1:-1])
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, "***")
    text = " ".join(text.split())
    if len(text) > _MAX_MESSAGE_LENGTH:
        text = text[: _MAX_MESSAGE_LENGTH - 3] + "..."
    return text


def parse_json(response: httpx.Response) -> Any:
    """The decoded JSON body, or ``None`` when it is not JSON.

    A body nested too deeply for the decoder counts as not JSON: the server, or
    something between it and us, must not be able to crash the caller.
    """
    try:
        return response.json()
    except (ValueError, RecursionError):
        return None


def server_message(response: httpx.Response) -> str:
    """The ``message`` of an Infisical error body, or a short note on what came back."""
    body = parse_json(response)
    if body is None:
        return "no JSON error body"
    if isinstance(body, Mapping):
        message = body.get("message")
        if isinstance(message, str) and message:
            return message
        if message is not None:
            # Validation errors carry a list of issues.
            return json.dumps(message, ensure_ascii=False)
        error = body.get("error")
        if isinstance(error, str) and error:
            return error
    return "unexpected error body"


def token_rejected(response: httpx.Response) -> bool:
    """Whether Infisical refused the access token itself (expired, revoked, malformed).

    An expired token is a 401; a token Infisical cannot use at all is a 403 whose
    ``error`` is ``TokenError``. Either way a fresh login may help.
    """
    if response.status_code == 401:
        return True
    if response.status_code != 403:
        return False
    body = parse_json(response)
    return isinstance(body, Mapping) and body.get("error") == "TokenError"


def retry_after(response: httpx.Response) -> float:
    """Seconds a 429 asks the client to wait, within ``[0.5, MAX_RETRY_AFTER_SECONDS]``."""
    value = response.headers.get("Retry-After", "")
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (OverflowError, TypeError, ValueError):
            seconds = 1.0
        else:
            if when.tzinfo is None:
                when = when.replace(tzinfo=UTC)
            seconds = when.timestamp() - time.time()
    if math.isnan(seconds):
        seconds = 1.0
    return min(max(seconds, 0.5), MAX_RETRY_AFTER_SECONDS)


def _token_lifetime(expires_in: Any) -> float:
    """Seconds a token is said to live, or 0.0 when the answer gives no usable number."""
    if isinstance(expires_in, bool) or not isinstance(expires_in, (int, float)):
        return 0.0
    try:
        return float(expires_in)
    except OverflowError:
        # An integer too large for a float: no usable lifetime either.
        return 0.0


class InfisicalClient:
    """Authenticated JSON requests to one Infisical instance.

    Args:
        site_url: Base address, e.g. ``https://app.infisical.com``.
        client_id: Universal Auth client id of the machine identity.
        client_secret: Universal Auth client secret.
        timeout: Per-request timeout in seconds.
        ca_cert_file: Optional CA bundle to trust in addition to the system ones.
        transport: Optional httpx transport, for tests.
        sleep: Optional replacement for :func:`time.sleep`, for tests.
    """

    def __init__(
        self,
        *,
        site_url: str,
        client_id: str,
        client_secret: str,
        timeout: float,
        ca_cert_file: str | None = None,
        transport: httpx.BaseTransport | None = None,
        sleep: Any = time.sleep,
    ) -> None:
        self._site_url = site_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._sleep = sleep
        verify: ssl.SSLContext | bool = True
        if ca_cert_file:
            verify = ssl.create_default_context()
            verify.load_verify_locations(cafile=ca_cert_file)
        self._http = httpx.Client(
            base_url=site_url,
            timeout=timeout,
            verify=verify,
            follow_redirects=False,
            transport=transport,
            headers={"Accept": "application/json"},
        )
        self._lock = threading.Lock()
        self._token: str | None = None
        self._token_renew_at = 0.0

    def __repr__(self) -> str:
        return f"InfisicalClient(site_url={self._site_url!r}, <credentials redacted>)"

    def close(self) -> None:
        """Close the connection pool and forget the access token.

        The client cannot be used after this: make a new one.
        """
        with self._lock:
            self._token = None
        self._http.close()

    # --- auth -----------------------------------------------------------------

    def _secrets(self, extra: Iterable[str] = ()) -> list[str]:
        # The token held now, and (in ``extra``) the one a failed request carried:
        # another thread may have renewed it since that request went out.
        return [self._client_secret, self._token or "", *extra]

    def _login(self) -> str:
        """Log in with Universal Auth; return the new access token. Holds no lock."""
        response = self._send(
            "POST",
            LOGIN_PATH,
            json={"clientId": self._client_id, "clientSecret": self._client_secret},
        )
        if response.status_code in (400, 401, 403, 404):
            raise InfisicalAuthError(
                "Infisical refused the Universal Auth login (HTTP "
                f"{response.status_code}): "
                f"{scrub(server_message(response), self._secrets())}. Check client_id, "
                "client_secret and that Universal Auth is configured for the identity "
                "(trusted IPs, client secret not expired or used up).",
                status=response.status_code,
            )
        self._raise_for_status(response, "Universal Auth login")
        body = self._json(response, "Universal Auth login")
        token = body.get("accessToken")
        if not isinstance(token, str) or not token:
            raise InfisicalAuthError("Infisical's Universal Auth login returned no access token")
        lifetime = _token_lifetime(body.get("expiresIn"))
        if lifetime > 0 and math.isfinite(lifetime):
            margin = min(TOKEN_RENEW_MARGIN_SECONDS, lifetime / 2)
            self._token_renew_at = time.monotonic() + lifetime - margin
        else:
            # No lifetime given: keep the token until the server refuses it.
            self._token_renew_at = float("inf")
        self._token = token
        logger.debug("Infisical Universal Auth login succeeded")
        return token

    def _current_token(self, *, refresh: bool = False) -> str:
        with self._lock:
            if refresh or self._token is None or time.monotonic() >= self._token_renew_at:
                self._token = None
                return self._login()
            return self._token

    def login(self) -> None:
        """Log in afresh, whatever token is held."""
        self._current_token(refresh=True)

    # --- requests -------------------------------------------------------------

    def _send(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        json: Any = None,
        token: str | None = None,
        sent_values: Iterable[str] = (),
    ) -> httpx.Response:
        headers = {"Authorization": f"Bearer {token}"} if token else None
        for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
            try:
                response = self._http.request(
                    method, path, params=params, json=json, headers=headers
                )
            except httpx.HTTPError as exc:
                detail = scrub(str(exc), self._secrets(sent_values))
                raise InfisicalError(
                    f"Cannot reach Infisical at {self._site_url}: {type(exc).__name__}: {detail}"
                ) from None
            if 300 <= response.status_code < 400:
                raise InfisicalError(
                    f"Infisical answered {method} {path} with an HTTP "
                    f"{response.status_code} redirect, which is not followed because the "
                    "request carries credentials. Set site_url to the address the server "
                    "is really served at.",
                    status=response.status_code,
                )
            if response.status_code != 429 or attempt == MAX_RATE_LIMIT_RETRIES:
                return response
            wait = retry_after(response)
            logger.info("Infisical rate limit hit; retrying in %.1f s", wait)
            self._sleep(wait)
        raise AssertionError("unreachable")  # pragma: no cover

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str] | None = None,
        json: Any = None,
        what: str,
        sent_values: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Send an authenticated request and return its JSON object.

        A refused access token (see :func:`token_rejected`) logs in again and
        repeats the request once.

        Raises:
            InfisicalAuthError: The login failed, or the fresh token was refused too.
            InfisicalPermissionError: HTTP 403.
            InfisicalNotFoundError: HTTP 404.
            InfisicalError: Any other failure.
        """
        values = list(sent_values)
        token = self._current_token()
        # Mask the token this request carries, whatever the client holds by the time
        # an error is formatted.
        sent = [*values, token]
        response = self._send(method, path, params=params, json=json, token=token, sent_values=sent)
        if token_rejected(response):
            logger.info("Infisical refused the access token; logging in again")
            token = self._current_token(refresh=True)
            sent = [*values, token]
            response = self._send(
                method, path, params=params, json=json, token=token, sent_values=sent
            )
            if token_rejected(response):
                raise InfisicalAuthError(
                    f"Infisical refused a fresh access token for {what}: "
                    f"{scrub(server_message(response), self._secrets(sent))}",
                    status=response.status_code,
                )
        self._raise_for_status(response, what, sent)
        return self._json(response, what)

    def _raise_for_status(
        self, response: httpx.Response, what: str, sent: Iterable[str] = ()
    ) -> None:
        status = response.status_code
        if status < 400:
            return
        message = scrub(server_message(response), self._secrets(sent))
        if status == 403:
            raise InfisicalPermissionError(
                f"The Infisical machine identity may not {what}: {message}", status=status
            )
        if status == 404:
            raise InfisicalNotFoundError(f"Infisical {what}: not found: {message}", status=status)
        raise InfisicalError(f"Infisical {what} failed (HTTP {status}): {message}", status=status)

    @staticmethod
    def _json(response: httpx.Response, what: str) -> dict[str, Any]:
        body = parse_json(response)
        if not isinstance(body, dict):
            raise InfisicalError(
                f"Infisical {what} returned an unexpected body (HTTP {response.status_code})",
                status=response.status_code,
            )
        return body
