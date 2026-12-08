#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Fuzz Infisical path mapping, secret names and values, config and error bodies.

Nothing here talks to a server: the targets are the pure functions between
Hegemony's input, Infisical's rules and the answers the plugin parses.
"""

import contextlib
import sys

import atheris

with atheris.instrument_imports(include=["hegemony_secret_infisical"]):
    import httpx

    from hegemony_secret_infisical._client import retry_after, scrub, server_message
    from hegemony_secret_infisical._mapping import (
        MAX_FOLDER_NAME_LENGTH,
        check_secret_name,
        decode_segment,
        decode_value,
        encode_segment,
        encode_value,
        folder_path,
        infisical_stored_value,
        is_folder_name,
    )
    from hegemony_secret_infisical.backend import InfisicalConfig

CONFIG = {
    "client_id": "fuzz-client",
    "client_secret": "hunter2-client-secret",
    "project_id": "project",
    "environment": "prod",
}


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)

    # Every path segment maps to one valid folder name and back.
    path = fdp.ConsumeUnicodeNoSurrogates(300)
    try:
        folder = folder_path("/base", path)
    except ValueError:
        pass
    else:
        assert folder.startswith("/base")
        names = [name for name in folder.split("/") if name][1:]
        segments = [segment for segment in path.strip("/").split("/") if path.strip("/")]
        assert len(names) == len(segments)
        for name, segment in zip(names, segments, strict=True):
            assert is_folder_name(name) and len(name) <= MAX_FOLDER_NAME_LENGTH
            assert decode_segment(name) == segment

    # Every folder name Infisical allows maps back to the one segment it came from.
    name = fdp.ConsumeUnicodeNoSurrogates(64)
    segment = decode_segment(name)
    if segment is not None:
        assert encode_segment(segment) == name

    # Values survive Infisical's trimming; names are refused, never changed.
    value = fdp.ConsumeUnicodeNoSurrogates(512)
    assert decode_value(infisical_stored_value(encode_value(value))) == value
    decode_value(value)
    key = fdp.ConsumeUnicodeNoSurrogates(32)
    with contextlib.suppress(ValueError):
        assert check_secret_name(key) == key

    # Only an https:// (or opted-in http://) address without credentials passes.
    site_url = fdp.ConsumeUnicodeNoSurrogates(128)
    try:
        config = InfisicalConfig.from_dict({**CONFIG, "site_url": site_url})
    except ValueError:
        pass
    else:
        assert config.site_url.lower().startswith("https://")
        assert "@" not in config.site_url.split("/", 3)[2]
        assert CONFIG["client_secret"] not in repr(config)

    # Any error body gives a short, scrubbed message; any Retry-After a bounded wait.
    body = fdp.ConsumeBytes(1024)
    response = httpx.Response(400, content=body, headers={"Retry-After": body[:16].hex()})
    message = scrub(server_message(response), ["hunter2-client-secret"])
    assert len(message) <= 300 and "hunter2-client-secret" not in message
    assert 0.5 <= retry_after(response) <= 10.0


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
