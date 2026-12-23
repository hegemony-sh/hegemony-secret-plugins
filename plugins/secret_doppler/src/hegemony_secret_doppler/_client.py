# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A small HTTP client for Doppler's REST API (``https://api.doppler.com``).

Every request carries the configured token as a bearer token. Doppler tokens do
not expire on their own schedule the way login tokens do, so there is no login
step: a 401 means the token is wrong, revoked or expired. Redirects are never
followed: the token would travel with them. A 429 is retried after the wait
Doppler asks for, a few times.

Errors never carry a credential: messages from the server are cut short and
scrubbed of the token and of any value the request sent.
"""

from __future__ import annotations

import email.utils
import json
import logging
import math
import time
from collections.abc import Iterable, Mapping
from datetime import UTC
from typing import Any

import httpx

logger = logging.getLogger(__name__)

API_URL = "https://api.doppler.com"
# A 429 is retried this often, waiting what Retry-After says, capped.
MAX_RATE_LIMIT_RETRIES = 3
MAX_RETRY_AFTER_SECONDS = 10.0
# Longest server message an error quotes.
_MAX_MESSAGE_LENGTH = 300


class DopplerError(Exception):
    """A request to Doppler failed.

    ``status`` is the HTTP status, or ``None`` when no answer came back.
    """

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class DopplerAuthError(DopplerError):
    """Doppler refused the token (HTTP 401): wrong, revoked or expired."""


class DopplerPermissionError(DopplerError):
    """The token may not do this (HTTP 403), e.g. a read-only service token writing."""


class DopplerNotFoundError(DopplerError):
    """Doppler answered 404: the project or config does not exist or the token cannot see it."""


class DopplerRateLimitError(DopplerError):
    """Doppler kept answering 429 after the retries."""


def scrub(text: str, secrets: Iterable[str]) -> str:
    """``text`` cut to a readable length, with every one of ``secrets`` masked."""
    # Each secret as sent, and as it reads inside JSON (quotes, backslashes and
    # newlines escaped; non-ASCII as-is or as \u escapes; "$" as the plugin
    # writes it, \u0024), longest first so no part of a longer one is left.
    forms: set[str] = set()
    for secret in secrets:
        if secret:
            forms.add(secret)
            for encoded in (json.dumps(secret, ensure_ascii=False), json.dumps(secret)):
                forms.add(encoded[1:-1])
                forms.add(encoded[1:-1].replace("$", "\\u0024"))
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
    """The messages of a Doppler error body (``{"messages": [...]}``), or a short note."""
    body = parse_json(response)
    if body is None:
        return "no JSON error body"
    if isinstance(body, Mapping):
        messages = body.get("messages")
        if isinstance(messages, list):
            texts = [m for m in messages if isinstance(m, str) and m]
            if texts:
                return "; ".join(texts)
        for key in ("message", "error"):
            value = body.get(key)
            if isinstance(value, str) and value:
                return value
    return "unexpected error body"


def retry_after(response: httpx.Response) -> float | None:
    """Seconds a 429 asks the client to wait (at least 0.5), or ``None`` past the budget.

    A wait longer than ``MAX_RETRY_AFTER_SECONDS`` is not shortened: a retry
    before Doppler allows one would only be refused again, so the caller gives up.
    Without a usable ``Retry-After`` the wait is one second.
    """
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
    if seconds > MAX_RETRY_AFTER_SECONDS:
        return None
    return max(seconds, 0.5)


class DopplerClient:
    """Authenticated JSON requests to Doppler.

    Args:
        token: A Doppler token (service token, service account token or personal token).
        timeout: Per-request timeout in seconds.
        api_url: Base address; Doppler's own unless a test says otherwise.
        transport: Optional httpx transport, for tests.
        sleep: Optional replacement for :func:`time.sleep`, for tests.
    """

    def __init__(
        self,
        *,
        token: str,
        timeout: float,
        api_url: str = API_URL,
        transport: httpx.BaseTransport | None = None,
        sleep: Any = time.sleep,
    ) -> None:
        self._token = token
        self._api_url = api_url
        self._sleep = sleep
        self._http = httpx.Client(
            base_url=api_url,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
            headers={"Accept": "application/json"},
        )

    def __repr__(self) -> str:
        return f"DopplerClient(api_url={self._api_url!r}, <token redacted>)"

    def close(self) -> None:
        """Close the connection pool. The client cannot be used after this."""
        self._http.close()

    def _send(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, str] | None,
        json: Any,
        sent_values: list[str],
    ) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self._token}"}
        for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
            try:
                response = self._http.request(
                    method, path, params=params, json=json, headers=headers
                )
            except httpx.HTTPError as exc:
                detail = scrub(str(exc), [self._token, *sent_values])
                raise DopplerError(
                    f"Cannot reach Doppler at {self._api_url}: {type(exc).__name__}: {detail}"
                ) from None
            if 300 <= response.status_code < 400:
                raise DopplerError(
                    f"Doppler answered {method} {path} with an HTTP {response.status_code} "
                    "redirect, which is not followed because the request carries the token",
                    status=response.status_code,
                )
            if response.status_code != 429 or attempt == MAX_RATE_LIMIT_RETRIES:
                return response
            wait = retry_after(response)
            if wait is None:
                # Doppler asks for a longer wait than a call should block for.
                return response
            logger.info("Doppler rate limit hit; retrying in %.1f s", wait)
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
        """Send an authenticated request and return its JSON object (``{}`` for no body).

        Raises:
            DopplerAuthError: HTTP 401.
            DopplerPermissionError: HTTP 403.
            DopplerNotFoundError: HTTP 404.
            DopplerRateLimitError: HTTP 429 after the retries.
            DopplerError: Any other failure.
        """
        sent = list(sent_values)
        response = self._send(method, path, params=params, json=json, sent_values=sent)
        status = response.status_code
        if status >= 400:
            message = scrub(server_message(response), [self._token, *sent])
            if status == 401:
                raise DopplerAuthError(
                    f"Doppler refused the token for {what}: {message}. Check that the token "
                    "is right and has not been revoked or expired.",
                    status=status,
                )
            if status == 403:
                raise DopplerPermissionError(
                    f"The Doppler token may not {what}: {message}", status=status
                )
            if status == 404:
                raise DopplerNotFoundError(f"Doppler {what}: not found: {message}", status=status)
            if status == 429:
                raise DopplerRateLimitError(
                    f"Doppler kept refusing {what} for its rate limit: {message}", status=status
                )
            raise DopplerError(f"Doppler {what} failed (HTTP {status}): {message}", status=status)
        if status == 204 or not response.content:
            # A success without a body, such as the 204 of a delete.
            return {}
        body = parse_json(response)
        if not isinstance(body, dict):
            raise DopplerError(
                f"Doppler {what} returned an unexpected body (HTTP {status})", status=status
            )
        return body
