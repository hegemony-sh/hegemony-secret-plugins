# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run the Bitwarden Secrets Manager CLI (``bws``) for one backend.

``bws`` is Bitwarden's command-line client for Secrets Manager: it logs in with a
machine account's access token, decrypts and encrypts, and prints JSON. The
operator installs it; this module only runs it, one short-lived process per
command, the way the Bitwarden plugin runs ``bw``.

- The access token reaches ``bws`` only in its environment (``BWS_ACCESS_TOKEN``),
  never on its command line, where ``ps`` would show it.
- ``bws`` reads a config file and keeps a login state file (by default under
  ``~/.config/bws``). Here both live in a private directory (mode 0700) made for
  this backend, so no token-derived state lands in a shared place and no
  operator profile steers the CLI. The directory is removed when the backend is
  closed or garbage-collected, or the interpreter exits.
- Every ``BWS_*`` variable of the host process is dropped from the child's
  environment, so another token, profile or server cannot leak in.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import weakref
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: The oldest ``bws`` release the plugin uses: state files with ``state_dir`` and
#: ``BWS_CONFIG_FILE`` both exist from 1.0.0 on.
MIN_BWS_VERSION = (1, 0, 0)

_PROFILE = "hegemony"
_MAX_MESSAGE_LENGTH = 300
_VERSION_PATTERN = re.compile(r"\b(\d+)\.(\d+)\.(\d+)\b")
_STATUS_PATTERN = re.compile(r"status code (\d{3})")
# color-eyre prints the error chain as numbered lines: "   0: <message>".
_CHAIN_LINE = re.compile(r"^\s*\d+:\s+(.*\S)")
# "bws secret delete" first prints "<secret id>: <error>" for each secret it could not delete.
_ITEM_LINE = re.compile(r"^[0-9a-fA-F-]{36}:\s+(.*\S)")

_AUTH_PATTERN = re.compile(
    r"status code 401|invalid_client|invalid_grant|unauthori[sz]ed|access token|"
    r"failed to authenticate|decryption key|wrong number of parts|wrong version|"
    r"invalid identifier|base64",
    re.IGNORECASE,
)
# Bitwarden's rate limiter answers "[429 Too Many Requests] ... Try again in 1m."
# It turns a request away before the server acts on it, so a command it stops
# changed nothing and is sent again: this often, waiting what the server asks.
MAX_RATE_LIMIT_RETRIES = 2
MAX_RETRY_AFTER_SECONDS = 60.0
# Only the forms the CLI reports an HTTP status in, so that an argument it echoes
# back ("unexpected argument '429'") is not taken for one.
# The rate-limit wait, by itself so tests can replace it without touching the
# time.sleep that subprocess may use while it waits for bws.
_sleep = time.sleep
_RATE_LIMIT_PATTERN = re.compile(r"\[429 Too Many Requests\]|status code 429\b", re.IGNORECASE)
_RETRY_AFTER_PATTERN = re.compile(r"try again in (\d+(?:\.\d+)?)\s*(ms|s|m|h)?\b", re.IGNORECASE)
_PERMISSION_PATTERN = re.compile(r"status code 403|access denied|forbidden", re.IGNORECASE)
_NOT_FOUND_PATTERN = re.compile(r"status code 404|not found", re.IGNORECASE)


class BitwardenSmError(RuntimeError):
    """A ``bws`` command failed. The message never holds the token or a value."""


class BitwardenSmAuthError(BitwardenSmError):
    """Bitwarden refused the access token (wrong, revoked or expired)."""


class BitwardenSmPermissionError(BitwardenSmError):
    """The machine account may not do this."""


class BitwardenSmRateLimitError(BitwardenSmError):
    """The server kept turning requests away for sending too many."""


class BitwardenSmNotFoundError(BitwardenSmError):
    """Bitwarden answered "not found".

    Bitwarden also answers this when the machine account may not see the project
    or secret, or may only read it and tried to change it.
    """


def parse_version(text: str) -> tuple[int, int, int] | None:
    """The first ``X.Y.Z`` in ``bws --version`` output, or ``None``."""
    match = _VERSION_PATTERN.search(text)
    if match is None:
        return None
    major, minor, patch = (int(part[:6]) for part in match.groups())
    return major, minor, patch


def scrub(text: str, secrets: Iterable[str]) -> str:
    """``text`` on one line, cut to a readable length, with every one of ``secrets`` masked."""
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(secret, "***")
    text = " ".join(text.split())
    if len(text) > _MAX_MESSAGE_LENGTH:
        text = text[: _MAX_MESSAGE_LENGTH - 3] + "..."
    return text


def error_message(stderr: str) -> str:
    """The CLI's own error message from its standard error, unscrubbed.

    ``bws`` reports an error as ``Error:`` followed by the numbered chain of
    causes, then where in its source it failed; clap reports a usage error on
    one ``error:`` line. Other lines (``Location:``, backtrace hints) are noise.
    """
    lines = [line for line in stderr.splitlines() if line.strip()]
    chain = [match.group(1) for line in lines if (match := _CHAIN_LINE.match(line))]
    items = sorted({match.group(1) for line in lines if (match := _ITEM_LINE.match(line))})
    if chain:
        return ": ".join(chain) + (f" ({', '.join(items)})" if items else "")
    for line in lines:
        text = line.strip()
        if text.lower().startswith("error:"):
            text = text[len("error:") :].strip()
        if text:
            return text
    return "no output"


def classify(message: str) -> type[BitwardenSmError]:
    """The error class for a CLI error message."""
    if _RATE_LIMIT_PATTERN.search(message):
        return BitwardenSmRateLimitError
    if _AUTH_PATTERN.search(message):
        return BitwardenSmAuthError
    if _PERMISSION_PATTERN.search(message):
        return BitwardenSmPermissionError
    if _NOT_FOUND_PATTERN.search(message):
        return BitwardenSmNotFoundError
    return BitwardenSmError


def retry_after(message: str) -> float:
    """Seconds a rate-limit answer asks to wait, within ``[1, MAX_RETRY_AFTER_SECONDS]``."""
    found = _RETRY_AFTER_PATTERN.search(message)
    if not found:
        return 5.0
    unit = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}[(found.group(2) or "s").lower()]
    return min(max(float(found.group(1)) * unit, 1.0), MAX_RETRY_AFTER_SECONDS)


def _toml_string(text: str) -> str:
    """``text`` as a TOML basic string, with every character outside printable ASCII escaped.

    JSON would write a character beyond U+FFFF as two surrogate escapes, which TOML
    refuses; TOML has ``\\UXXXXXXXX`` for those.

    Raises:
        ValueError: If ``text`` holds a lone surrogate, which no TOML string can hold.
    """
    out = ['"']
    for character in text:
        code = ord(character)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("a path or address holds a character TOML cannot encode")
        if character in '"\\':
            out.append("\\" + character)
        elif 0x20 <= code < 0x7F:
            out.append(character)
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04X}")
        else:
            out.append(f"\\U{code:08X}")
    out.append('"')
    return "".join(out)


class _RateLimited(Exception):
    """A command the rate limiter turned away; ``wait`` is how long it asked for."""

    def __init__(self, wait: float) -> None:
        super().__init__(wait)
        self.wait = wait


def _cleanup(state: dict[str, Any]) -> None:
    """Remove the private directory; safe to call more than once."""
    directory = state.pop("directory", None)
    if directory:
        shutil.rmtree(directory, ignore_errors=True)


class Bws:
    """Runs ``bws`` commands as one machine account against one server.

    Thread-safe: commands run one at a time, so two never share the state file.
    """

    def __init__(
        self,
        *,
        bws_path: str,
        server_url: str,
        access_token: str,
        timeout: int,
    ) -> None:
        self._bws_path = bws_path
        self._server_url = server_url
        self._access_token = access_token
        self._timeout = timeout
        self._lock = threading.Lock()
        # Shared with the finalizer, which must not hold a reference to self.
        self._state: dict[str, Any] = {}
        self._finalizer = weakref.finalize(self, _cleanup, self._state)

    def __repr__(self) -> str:
        return f"Bws(server_url={self._server_url!r}, <access token redacted>)"

    def close(self) -> None:
        """Remove the private directory; the next command makes a new one."""
        with self._lock:
            _cleanup(self._state)

    # --- environment ----------------------------------------------------------------

    def _directory(self) -> Path:
        directory = self._state.get("directory")
        if directory and os.path.isdir(directory):
            return Path(directory)
        if not self._finalizer.alive:
            self._finalizer = weakref.finalize(self, _cleanup, self._state)
        path = Path(tempfile.mkdtemp(prefix="hegemony-bws-"))  # mode 0700
        self._state["directory"] = str(path)
        state_dir = path / "state"
        state_dir.mkdir(mode=0o700)
        config = path / "config"
        # The profile carries the server and where the login state goes; nothing
        # from the operator's own ~/.config/bws applies.
        config.write_text(
            f"[profiles.{_PROFILE}]\n"
            f"server_base = {_toml_string(self._server_url)}\n"
            f"state_dir = {_toml_string(str(state_dir))}\n",
            encoding="utf-8",
        )
        config.chmod(0o600)
        return path

    def _environment(self, directory: Path) -> dict[str, str]:
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("BWS_", "RUST_", "COLORBT_"))
        }
        env.update(
            {
                "BWS_ACCESS_TOKEN": self._access_token,
                "BWS_CONFIG_FILE": str(directory / "config"),
                "BWS_PROFILE": _PROFILE,
                "NO_COLOR": "1",
                "RUST_BACKTRACE": "0",
                "RUST_LIB_BACKTRACE": "0",
                "RUST_LOG": "error",
            }
        )
        return env

    # --- commands ---------------------------------------------------------------------

    def version(self) -> tuple[int, int, int] | None:
        """The installed CLI's version, or ``None`` when it prints none."""
        return parse_version(self._run(["--version"], name="--version", parse=False))

    def run(
        self,
        args: Sequence[str],
        *,
        name: str,
        sensitive: Sequence[str] = (),
        parse: bool = True,
    ) -> Any:
        """Run ``bws <args>`` and return its JSON output (its text, unless ``parse``).

        Args:
            args: The arguments after the global options.
            name: The command, for messages (e.g. ``"secret list"``).
            sensitive: Secret text on the command line (values). When given, the
                CLI's error text is not repeated at all, in case it echoes them.

        Raises:
            BitwardenSmError: Or a subclass, if the CLI is missing, times out,
                exits with an error or prints no JSON.
        """
        for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
            try:
                return self._run(
                    ["--output", "json", "--color", "no", *args],
                    name=name,
                    parse=parse,
                    sensitive=sensitive,
                )
            except _RateLimited as limited:
                if attempt == MAX_RATE_LIMIT_RETRIES:
                    raise BitwardenSmRateLimitError(
                        f"bws {name} failed: the server is rate limiting this machine "
                        "account; try again later"
                    ) from None
                logger.info(
                    "Bitwarden Secrets Manager rate limit hit; retrying in %.0f s", limited.wait
                )
                _sleep(limited.wait)
        raise AssertionError("unreachable")  # pragma: no cover

    def _run(
        self,
        args: Sequence[str],
        *,
        name: str,
        parse: bool,
        sensitive: Sequence[str] = (),
    ) -> Any:
        with self._lock:
            directory = self._directory()
            try:
                completed = subprocess.run(  # noqa: S603 - fixed argument list, no shell
                    [self._bws_path, *args],
                    env=self._environment(directory),
                    cwd=directory,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self._timeout,
                    check=False,
                )
            except FileNotFoundError:
                raise BitwardenSmError(
                    f"Bitwarden Secrets Manager CLI not found at {self._bws_path!r}: install "
                    f"bws {'.'.join(map(str, MIN_BWS_VERSION))} or newer, or set bws_path"
                ) from None
            except PermissionError:
                raise BitwardenSmError(
                    f"Bitwarden Secrets Manager CLI at {self._bws_path!r} is not executable"
                ) from None
            except subprocess.TimeoutExpired:
                raise BitwardenSmError(f"bws {name} did not finish in {self._timeout} s") from None
        if completed.returncode != 0:
            message = error_message(completed.stderr or "")
            kind = classify(message)
            if kind is BitwardenSmRateLimitError:
                raise _RateLimited(retry_after(message))
            if sensitive:
                # The CLI may echo an argument it rejects: report only what kind
                # of failure it was, and the HTTP status if there is one.
                status = _STATUS_PATTERN.search(message)
                text = (
                    f"HTTP {status.group(1)}" if status else f"exit status {completed.returncode}"
                )
            else:
                text = scrub(message, self._secrets())
            raise kind(f"bws {name} failed: {text}")
        if not parse:
            return completed.stdout
        try:
            return json.loads(completed.stdout)
        except (ValueError, RecursionError):
            raise BitwardenSmError(f"bws {name} printed no JSON") from None

    def _secrets(self) -> list[str]:
        token = self._access_token
        head, _, key = token.partition(":")
        parts = head.split(".")
        # The whole token, its client secret and its encryption key.
        return [token, key, *(parts[2:] if len(parts) > 2 else [])]
