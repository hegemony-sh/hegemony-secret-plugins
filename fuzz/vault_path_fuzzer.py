#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Check that a Vault secret path never leaves the configured prefix or KV mount.

The backend runs with a real hvac client and a real requests session; only the
transport is replaced, so the URL each request would go to is the one hvac and
requests actually build (including requests' removal of ``.`` and ``..``
segments). Nothing leaves the process.
"""

import sys
from urllib.parse import quote, unquote, urlsplit

import atheris
import requests
from requests.adapters import BaseAdapter

with atheris.instrument_imports(include=["hegemony_secret_vault"]):
    from hegemony_secret_vault.vault_client import VaultBackendConfig, VaultSecretsBackend

MOUNT = "hegemony"
PREFIXES = ("", "tenant", "orgs/acme")


class _RecordingAdapter(BaseAdapter):
    """Answer every request with 404 and remember the URL it was sent to."""

    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def send(self, request, **kwargs):  # noqa: ANN001, ANN003, ARG002 - requests' signature
        self.urls.append(request.url)
        response = requests.Response()
        response.status_code = 404
        response._content = b'{"errors": []}'
        response.headers["Content-Type"] = "application/json"
        response.url = request.url
        response.request = request
        return response

    def close(self) -> None:
        pass


def _backend(prefix: str, kv_mount: str = MOUNT) -> VaultSecretsBackend:
    config = VaultBackendConfig(
        address="https://vault.example",
        token="synthetic-token",
        kv_mount=kv_mount,
        path_prefix=prefix,
    )
    return VaultSecretsBackend(config)


def _with_recorder(backend: VaultSecretsBackend) -> tuple[VaultSecretsBackend, _RecordingAdapter]:
    recorder = _RecordingAdapter()
    backend._client.adapter.session.mount("https://", recorder)
    return backend, recorder


BACKENDS = {prefix: _with_recorder(_backend(prefix)) for prefix in PREFIXES}


def _safe(text: str) -> bool:
    """The rule, stated independently of the implementation."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        return False
    return all(unquote(part) not in (".", "..") for part in text.split("/"))


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    if not data:
        return
    mode = data[0] % (len(PREFIXES) + 1)
    text = data[1:16384].decode("utf-8", errors="replace")

    if mode == len(PREFIXES):
        # The mount and the prefix are configuration, checked once at construction.
        mount, _, prefix = text.partition("|")
        try:
            _backend(prefix, kv_mount=mount or MOUNT)
        except ValueError:
            assert not (_safe(mount) and _safe(prefix))
        else:
            assert _safe(mount) and _safe(prefix)
        return

    prefix = PREFIXES[mode]
    backend, recorder = BACKENDS[prefix]
    del recorder.urls[:]
    stem = f"{prefix.rstrip('/')}/{text.lstrip('/')}" if prefix else text
    for operation, segment in (("read", "data"), ("list", "metadata")):
        try:
            getattr(backend, operation)(text)
        except ValueError:
            assert not _safe(text)
            assert recorder.urls == []
            continue
        assert _safe(text)
        url = urlsplit(recorder.urls.pop())
        assert url.netloc == "vault.example"
        # hvac quotes the path once and drops empty segments; nothing else may be
        # removed from it, and nothing may go before it, on the way out.
        sent = [part for part in url.path.split("/") if part]
        wanted = ["v1", MOUNT, segment] + [
            quote(part.encode("utf-8")) for part in stem.split("/") if part
        ]
        assert sent == wanted, (url.path[:200], stem[:200])


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
