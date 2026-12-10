#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Fuzz Doppler secret names, values, config and error bodies.

Nothing here talks to Doppler: the targets are the pure functions between
Hegemony's input, Doppler's naming rules and the error bodies the plugin parses.
"""

import contextlib
import re
import sys

import atheris

with atheris.instrument_imports(include=["hegemony_secret_doppler"]):
    import httpx

    from hegemony_secret_doppler._client import scrub, server_message
    from hegemony_secret_doppler._mapping import (
        decode_mapping,
        decode_name,
        encode_value,
        parse_name_prefix,
        secret_name,
    )
    from hegemony_secret_doppler.backend import DopplerConfig

TOKEN = "dp.st.prd.hunter2-not-a-real-token"
CLASSIC_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)

    # A path is refused, or becomes a Classic name that maps back to it.
    path = fdp.ConsumeUnicodeNoSurrogates(300)
    try:
        name = secret_name("HEGEMONY", path)
    except ValueError:
        pass
    else:
        assert CLASSIC_NAME.fullmatch(name)
        assert decode_name("HEGEMONY", name) == path.strip("/")
    # Any name decodes to nothing, or to a path that encodes back to it.
    raw_name = fdp.ConsumeUnicodeNoSurrogates(300)
    decoded = decode_name("HEGEMONY", raw_name)
    if decoded is not None:
        assert secret_name("HEGEMONY", decoded) == raw_name

    # A mapping round-trips through its value, which never holds a "$".
    key = fdp.ConsumeUnicodeNoSurrogates(32)
    value = fdp.ConsumeUnicodeNoSurrogates(512)
    with contextlib.suppress(ValueError):
        encoded = encode_value({key: value, "other": value[::-1]})
        assert "$" not in encoded
        assert decode_mapping(encoded) == {key: value, "other": value[::-1]}
    decode_mapping(fdp.ConsumeUnicodeNoSurrogates(512))

    # A prefix is refused or Classic; a bad token is refused without quoting it.
    with contextlib.suppress(ValueError):
        assert CLASSIC_NAME.fullmatch(parse_name_prefix(fdp.ConsumeUnicodeNoSurrogates(80)))
    token = fdp.ConsumeUnicodeNoSurrogates(128)
    try:
        config = DopplerConfig.from_dict({"token": token})
    except ValueError as exc:
        assert str(exc).startswith("Doppler backend config ")
        assert str(exc).endswith(("missing token", "service token dp.st.…)"))
    else:
        assert config.token not in repr(config)

    # Any error body gives a short, scrubbed message.
    body = fdp.ConsumeBytes(2048)
    message = scrub(server_message(httpx.Response(400, content=body)) + TOKEN, [TOKEN])
    assert len(message) <= 300 and TOKEN not in message


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
