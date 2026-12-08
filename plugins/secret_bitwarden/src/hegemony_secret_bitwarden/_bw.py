# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run the Bitwarden CLI's local API (``bw serve``) for one backend.

The Bitwarden CLI is the supported way for a program to use a Bitwarden password
vault: it logs in, holds the keys and does the encryption. ``bw serve`` exposes it
as a small HTTP API. This module starts one such process per backend, on first use,
and talks to it.

The unlocked API answers anyone who can connect to it, so it never listens on a
network port here: it listens on a Unix socket inside a directory only this
process's user can enter (``bw`` 2025.9.0 or newer). That directory is also the
CLI's data directory, so nothing is shared with other ``bw`` users on the machine,
and it is removed when the backend is closed or garbage-collected, or the
interpreter exits.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import weakref
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

logger = logging.getLogger(__name__)

#: The first CLI release whose ``bw serve`` listens on a Unix socket.
MIN_BW_VERSION = (2025, 9, 0)

# ``bw serve`` refuses a request whose Host header is not localhost:<port>; with no
# --port its port is 8087, even when it listens on a socket.
_SERVE_HOST = "localhost"
_SERVE_PORT = 8087

# Login and unlock derive keys from the master password, which can take seconds.
_MIN_COMMAND_TIMEOUT_SECONDS = 60
_STARTUP_TIMEOUT_SECONDS = 30
# How long bw serve may report a locked vault at start before the plugin
# unlocks it through the API (and how long between two such attempts).
_UNLOCK_AFTER_SECONDS = 2.0
_EXIT_GRACE_SECONDS = 1.0

_VERSION_PATTERN = re.compile(r"\b(\d+)\.(\d+)\.(\d+)\b")
_PASSWORD_ENV = "HEGEMONY_BW_MASTER_PASSWORD"


class BitwardenCliError(RuntimeError):
    """A ``bw`` command or a ``bw serve`` request failed.

    Attributes:
        not_found: Whether the CLI reported that the object does not exist.
    """

    def __init__(self, message: str, *, not_found: bool = False) -> None:
        super().__init__(message)
        self.not_found = not_found


def parse_version(text: str) -> tuple[int, int, int] | None:
    """The first ``X.Y.Z`` in ``bw --version`` output, or ``None``."""
    match = _VERSION_PATTERN.search(text)
    if match is None:
        return None
    major, minor, patch = (int(part[:6]) for part in match.groups())
    return major, minor, patch


# Stack frames, the error object's fields and what Node.js prints after a crash.
_NOISE = re.compile(r"at |Node\.js v\d|node:internal|[{}^]|\w+: '|triggerUncaughtException")


def _last_line(text: str) -> str:
    """The CLI's own message, shortened.

    ``bw`` prints a stack trace with some errors, and Node.js adds its own lines
    after a crash; the message is the last line that is neither.
    The inputs (API key, master password, session) travel in the environment, never
    on the command line, so the CLI's output does not echo them.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    message = (
        next(
            (line for line in reversed(lines) if not _NOISE.match(line)), lines[-1] if lines else ""
        )[:300]
        or "no output"
    )
    if "KeyIdBackfillError" in message:
        # Newer CLIs make a call at unlock that older servers do not answer.
        message += (
            " (this Bitwarden CLI needs a newer server: update Vaultwarden, "
            "or use an older bw release)"
        )
    return message


class _UnixConnection(http.client.HTTPConnection):
    """An HTTP connection to a Unix socket."""

    def __init__(self, socket_path: str, timeout: float) -> None:
        super().__init__(_SERVE_HOST, _SERVE_PORT, timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _safe_to_replay(method: str, path: str, error: Exception) -> bool:
    """Whether a request that failed with ``error`` can be sent again.

    A refused or missing socket means nothing was sent. Otherwise only requests
    that do the same thing twice may be repeated: a second ``POST /object/item``
    would create a second item.
    """
    if isinstance(error, (ConnectionRefusedError, FileNotFoundError)):
        return True
    return method != "POST" or path == "/sync"


def _exits_soon(process: subprocess.Popen[bytes]) -> bool:
    """Whether ``process`` has exited or does within a second.

    A process that dies mid-request drops the connection a moment before the
    operating system reports it gone.
    """
    try:
        process.wait(timeout=_EXIT_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        return False
    return True


def _shutdown(state: dict[str, Any]) -> None:
    """Stop the process and remove its directory; safe to call more than once."""
    process: subprocess.Popen[bytes] | None = state.pop("process", None)
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    directory = state.pop("directory", None)
    if directory:
        shutil.rmtree(directory, ignore_errors=True)


class BwServe:
    """One ``bw serve`` process, logged in and unlocked, started on first use.

    Thread-safe: requests are sent one at a time.
    """

    def __init__(
        self,
        *,
        bw_path: str,
        server_url: str,
        client_id: str,
        client_secret: str,
        master_password: str,
        ca_cert_file: str | None = None,
        timeout: int = 30,
    ) -> None:
        self._bw_path = bw_path
        self._server_url = server_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._master_password = master_password
        self._ca_cert_file = ca_cert_file
        self._timeout = timeout
        self._lock = threading.RLock()
        # Shared with the finalizer, which must not hold a reference to self.
        self._state: dict[str, Any] = {}
        self._finalizer = weakref.finalize(self, _shutdown, self._state)

    def __repr__(self) -> str:
        return f"BwServe(server_url={self._server_url!r}, <credentials redacted>)"

    # --- public -------------------------------------------------------------------

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, str] | None = None,
        body: Any = None,
    ) -> Any:
        """Send one request to ``bw serve`` and return its ``data``.

        Starts the process first if it is not running. If the process has died, it
        is started again once.

        Raises:
            BitwardenCliError: If the CLI cannot start or reports a failure.
        """
        with self._lock:
            self._ensure_running()
            try:
                return self._send(method, path, query, body)
            except (ConnectionError, FileNotFoundError) as exc:
                process = self._state.get("process")
                if process is not None and not _exits_soon(process):
                    raise
                if not _safe_to_replay(method, path, exc):
                    # The CLI may have sent the change before it died: sending it
                    # again could create a second item. The next request restarts it.
                    logger.warning("bw serve exited during %s %s", method, path)
                    raise BitwardenCliError(
                        f"bw serve exited during {method} {path}: the change may or may "
                        "not have been saved. Check Bitwarden before trying again."
                    ) from None
            # The process went away under us: start it again and retry once.
            logger.warning("bw serve exited unexpectedly; starting it again")
            self._ensure_running()
            return self._send(method, path, query, body)

    def restart(self) -> None:
        """Stop the process; the next request logs in and unlocks afresh."""
        with self._lock:
            _shutdown(self._state)

    def close(self) -> None:
        """Stop the process and remove its data directory."""
        with self._lock:
            self._finalizer()

    # --- process --------------------------------------------------------------------

    def _ensure_running(self) -> None:
        process: subprocess.Popen[bytes] | None = self._state.get("process")
        if process is not None and process.poll() is None:
            return
        if process is not None:
            logger.warning("bw serve exited with status %s", process.returncode)
        _shutdown(self._state)
        if not self._finalizer.alive:
            # close() was called: allow a fresh start with a fresh finalizer.
            self._finalizer = weakref.finalize(self, _shutdown, self._state)
        self._start()

    def _start(self) -> None:
        directory = tempfile.mkdtemp(prefix="hegemony-bw-")  # mode 0700
        self._state["directory"] = directory
        try:
            env = self._environment(directory)
            self._run(["config", "server", self._server_url], env)
            self._check_version(env)
            self._run(
                ["login", "--apikey"],
                {**env, "BW_CLIENTID": self._client_id, "BW_CLIENTSECRET": self._client_secret},
            )
            session = self._run(
                ["unlock", "--passwordenv", _PASSWORD_ENV, "--raw"],
                {**env, _PASSWORD_ENV: self._master_password},
            ).strip()
            if not session:
                raise BitwardenCliError("bw unlock returned no session key")
            socket_path = str(Path(directory) / "bw.sock")
            log_path = Path(directory) / "serve.log"
            with log_path.open("wb") as log:
                process = subprocess.Popen(  # noqa: S603 - fixed argument list, no shell
                    [self._bw_path, "serve", "--hostname", f"unix://{socket_path}"],
                    env={**env, "BW_SESSION": session},
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            self._state["process"] = process
            self._state["socket"] = socket_path
            self._wait_until_ready(process, socket_path, log_path)
        except BaseException:
            _shutdown(self._state)
            raise

    def _environment(self, directory: str) -> dict[str, str]:
        # BW_* variables of the host process must not steer this CLI (another
        # session, another account): everything it needs is set explicitly.
        env = {key: value for key, value in os.environ.items() if not key.startswith("BW_")}
        env["BITWARDENCLI_APPDATA_DIR"] = directory
        env["BW_NOINTERACTION"] = "true"
        env.pop(_PASSWORD_ENV, None)
        if self._ca_cert_file:
            env["NODE_EXTRA_CA_CERTS"] = self._ca_cert_file
        return env

    def _run(self, args: list[str], env: Mapping[str, str]) -> str:
        try:
            completed = subprocess.run(  # noqa: S603 - fixed argument list, no shell
                [self._bw_path, *args],
                env=dict(env),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=max(self._timeout, _MIN_COMMAND_TIMEOUT_SECONDS),
                check=False,
            )
        except FileNotFoundError:
            raise BitwardenCliError(
                f"Bitwarden CLI not found at {self._bw_path!r}: install bw "
                f"{'.'.join(map(str, MIN_BW_VERSION))} or newer, or set bw_path"
            ) from None
        except subprocess.TimeoutExpired:
            raise BitwardenCliError(f"bw {args[0]} did not finish in time") from None
        if completed.returncode != 0:
            message = _last_line(completed.stderr or completed.stdout)
            raise BitwardenCliError(f"bw {args[0]} failed: {message}")
        return completed.stdout

    def _check_version(self, env: Mapping[str, str]) -> None:
        output = self._run(["--version"], env)
        version = parse_version(output)
        if version is None or version < MIN_BW_VERSION:
            found = ".".join(map(str, version)) if version else _last_line(output)
            raise BitwardenCliError(
                f"Bitwarden CLI {found} is too old: the plugin needs "
                f"{'.'.join(map(str, MIN_BW_VERSION))} or newer"
            )

    def _wait_until_ready(
        self, process: subprocess.Popen[bytes], socket_path: str, log_path: Path
    ) -> None:
        deadline = time.monotonic() + _STARTUP_TIMEOUT_SECONDS
        seen = "no socket yet"
        locked_since: float | None = None
        last_unlock = 0.0
        while True:
            if process.poll() is not None:
                output = log_path.read_text(errors="replace") if log_path.exists() else ""
                raise BitwardenCliError(f"bw serve stopped at start: {_last_line(output)}")
            if os.path.exists(socket_path):
                try:
                    status = self._send("GET", "/status", None, None)
                except (OSError, BitwardenCliError) as exc:
                    status = None
                    seen = f"status request failed ({type(exc).__name__})"
                template = status.get("template") if isinstance(status, dict) else None
                if isinstance(template, dict):
                    if template.get("status") == "unlocked":
                        return
                    seen = f"vault {str(template.get('status'))[:20]}"
                    if template.get("status") == "locked":
                        now = time.monotonic()
                        locked_since = locked_since or now
                        # Now and then bw serve ignores the session key it was
                        # started with and stays locked: unlock it through its
                        # own API, over the private socket.
                        if (
                            now - locked_since >= _UNLOCK_AFTER_SECONDS
                            and now - last_unlock >= _UNLOCK_AFTER_SECONDS
                        ):
                            last_unlock = now
                            with contextlib.suppress(OSError, BitwardenCliError):
                                self._send(
                                    "POST", "/unlock", None, {"password": self._master_password}
                                )
            if time.monotonic() > deadline:
                output = log_path.read_text(errors="replace") if log_path.exists() else ""
                last = _last_line(output) if output.strip() else "no output"
                raise BitwardenCliError(
                    f"bw serve did not become ready in {_STARTUP_TIMEOUT_SECONDS} s "
                    f"({seen}; last output: {last})"
                )
            time.sleep(0.2)

    # --- HTTP -----------------------------------------------------------------------

    def _send(self, method: str, path: str, query: Mapping[str, str] | None, body: Any) -> Any:
        target = path + (f"?{urlencode(dict(query))}" if query else "")
        connection = _UnixConnection(self._state["socket"], self._timeout)
        try:
            headers = {"Accept": "application/json"}
            payload = None
            if body is not None:
                payload = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            connection.request(method, target, body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read()
        except TimeoutError:
            raise BitwardenCliError(f"bw serve did not answer {method} {path} in time") from None
        finally:
            connection.close()
        try:
            document = json.loads(raw)
        except ValueError:
            raise BitwardenCliError(
                f"bw serve answered {method} {path} with HTTP {response.status} and no JSON"
            ) from None
        if not isinstance(document, dict) or not document.get("success"):
            message = document.get("message") if isinstance(document, dict) else None
            text = str(message or "unknown error")[:300]
            raise BitwardenCliError(
                f"Bitwarden CLI: {text}",
                not_found=text.strip().rstrip(".").lower() == "not found",
            )
        return document.get("data")
