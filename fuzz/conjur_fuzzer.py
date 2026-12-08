#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Fuzz Conjur secret paths and keys, the policy text built from them, the server
address check and the parsing of variable listings.

Nothing here talks to a Conjur server: the targets are the pure functions between
Hegemony's input, the policy the plugin loads and the listings it reads.
"""

import json
import re
import sys

import atheris

with atheris.instrument_imports(include=["hegemony_secret_conjur"]):
    from hegemony_secret_conjur._api import segment
    from hegemony_secret_conjur.backend import (
        ConjurConfig,
        check_key,
        declare_policy,
        delete_policy,
        parse_variable_page,
        split_path,
    )

CONFIG = {"account": "acme", "login": "host/fuzz", "api_key": "fuzz-api-key"}
_DECLARE = re.compile(r'- !variable\n  id: (".*")\n')
_DELETE = re.compile(r'- !delete\n  record: !variable (".*")\n')


def _check_policy(relative_id: str) -> None:
    """The policy for one id is two lines, and its id reads back unchanged."""
    for policy, pattern in (
        (declare_policy([relative_id]), _DECLARE),
        (delete_policy([relative_id]), _DELETE),
    ):
        assert policy.count("\n") == 2, policy
        (quoted,) = pattern.findall(policy)
        assert json.loads(quoted) == relative_id


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    path = fdp.ConsumeUnicodeNoSurrogates(256)
    key = fdp.ConsumeUnicodeNoSurrogates(32)

    # A path that passes cannot leave the branch: no empty, "." or ".." segment,
    # nothing that ends a line or vanishes in YAML, and no leading "/" (absolute id).
    try:
        segments = split_path(path)
    except ValueError:
        pass
    else:
        assert segments and all(part not in ("", ".", "..") for part in segments)
        relative = "/".join(segments)
        assert not relative.startswith("/")
        assert all(c == " " or c.isprintable() for c in relative)
        try:
            checked = check_key(key)
        except ValueError:
            assert (
                not key
                or "/" in key
                or key in (".", "..")
                or not all(c == " " or c.isprintable() for c in key)
            )
        else:
            _check_policy(f"{relative}/{checked}")
            # One URL path segment, whatever the id holds.
            encoded = segment(f"{relative}/{checked}")
            assert "/" not in encoded and "?" not in encoded and "#" not in encoded

    # A listing page: any JSON gives entries of the account, or a ConjurError.
    raw = fdp.ConsumeUnicodeNoSurrogates(2048)
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):  # the plugin catches both the same way
        body = raw
    try:
        page = parse_variable_page(body, "acme")
    except Exception as exc:  # noqa: BLE001 - only the documented error is allowed
        assert type(exc).__name__ == "ConjurError", exc
    else:
        assert all(isinstance(i, str) and isinstance(v, bool) for i, v in page)

    # Only an https:// address without credentials passes (http:// needs the opt-in).
    url = fdp.ConsumeUnicodeNoSurrogates(128)
    insecure = fdp.ConsumeBool()
    try:
        config = ConjurConfig.from_dict({**CONFIG, "url": url, "allow_insecure_http": insecure})
    except ValueError:
        pass
    else:
        scheme = config.url.split(":", 1)[0].lower()
        assert scheme == "https" or (insecure and scheme == "http")
        assert "@" not in config.url.split("/", 3)[2]
        assert "fuzz-api-key" not in repr(config)


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
