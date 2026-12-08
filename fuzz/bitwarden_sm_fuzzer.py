#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Fuzz Bitwarden Secrets Manager keys, values, config and ``bws`` output.

Nothing here runs ``bws``: the targets are the pure functions between Hegemony's
input, Secrets Manager's rules and the CLI output the plugin parses.
"""

import contextlib
import sys

import atheris

with atheris.instrument_imports(include=["hegemony_secret_bitwarden_sm"]):
    from hegemony_secret_bitwarden_sm._bws import classify, error_message, parse_version, scrub
    from hegemony_secret_bitwarden_sm._mapping import (
        MAX_KEY_CHARS,
        MAX_VALUE_CHARS,
        NOTE,
        decode_value,
        encode_value,
        encrypted_length,
        folder_key,
        relative_key,
        secret_key,
    )
    from hegemony_secret_bitwarden_sm.backend import BitwardenSmConfig

TOKEN = "0.11111111-2222-4333-8444-555555555555.hunter2-client-secret:AAAAAAAAAAAAAAAAAAAAAA=="
CONFIG = {"access_token": TOKEN, "project_id": "22222222-3333-4444-8555-666666666666"}


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)

    # A path is refused, or becomes a key the CLI keeps as is and that maps back.
    path = fdp.ConsumeUnicodeNoSurrogates(300)
    try:
        key = secret_key("base", path)
    except ValueError:
        pass
    else:
        assert key == key.strip() and len(key) <= MAX_KEY_CHARS
        assert encrypted_length(key) <= 1000
        assert relative_key("base", key) == path.strip("/")
        assert folder_key("base", path) == key

    # A mapping round-trips through its value, or is refused as too large.
    name = fdp.ConsumeUnicodeNoSurrogates(32)
    value = fdp.ConsumeUnicodeNoSurrogates(512)
    with contextlib.suppress(ValueError):
        encoded = encode_value({name: value, "other": value[::-1]})
        assert len(encoded) <= MAX_VALUE_CHARS
        assert decode_value(encoded, NOTE) == {name: value, "other": value[::-1]}
    # Any value reads as one field, a mapping, or a clear refusal without the value.
    raw = fdp.ConsumeUnicodeNoSurrogates(512)
    assert decode_value(raw, "") == {"value": raw}
    try:
        decode_value(raw, NOTE)
    except ValueError as exc:
        # A fixed text: never any of the value.
        assert str(exc).endswith("; fix or delete it in Bitwarden")

    # Only an https:// address without credentials passes; repr never has the token.
    server_url = fdp.ConsumeUnicodeNoSurrogates(128)
    try:
        config = BitwardenSmConfig.from_dict({**CONFIG, "server_url": server_url})
    except ValueError:
        pass
    else:
        assert config.server_url.startswith("https://")
        assert "@" not in config.server_url.split("/", 3)[2]
        assert "hunter2" not in repr(config)
    token = fdp.ConsumeUnicodeNoSurrogates(128)
    try:
        BitwardenSmConfig.from_dict({**CONFIG, "access_token": token})
    except ValueError as exc:
        # A fixed text: never any of the token.
        assert str(exc).startswith("Bitwarden Secrets Manager backend config ")
        assert str(exc).endswith(("missing access_token", "(0.<id>.<secret>:<key>)"))

    # Any CLI error output gives a short, scrubbed message and an error class.
    stderr = fdp.ConsumeUnicodeNoSurrogates(2048)
    message = scrub(error_message(stderr + TOKEN), [TOKEN])
    assert len(message) <= 300 and TOKEN not in message
    classify(message)
    parse_version(stderr)


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
