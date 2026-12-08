#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Fuzz Bitwarden path splitting, server address checks and CLI output parsing.

Nothing here starts the Bitwarden CLI: the targets are the pure functions between
Hegemony's input, the CLI's output and the requests the plugin makes.
"""

import sys

import atheris

with atheris.instrument_imports(include=["hegemony_secret_bitwarden"]):
    from hegemony_secret_bitwarden._bw import _last_line, parse_version
    from hegemony_secret_bitwarden.backend import BitwardenConfig, split_candidates

CONFIG = {
    "client_id": "user.fuzz",
    "client_secret": "sec",
    "master_password": "hunter2",
    "organization": "acme",
}


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    names = [fdp.ConsumeUnicodeNoSurrogates(24) for _ in range(fdp.ConsumeIntInRange(0, 4))]
    collections = {f"c{index}": name for index, name in enumerate(names)}
    path = fdp.ConsumeUnicodeNoSurrogates(256)

    head, separator, tail = path.partition("/")
    try:
        candidates = split_candidates(path, collections)
    except ValueError:
        assert not (separator and head and tail)
    else:
        assert separator and head and tail
        lengths = []
        for collection_id, item in candidates:
            # Each candidate is a known collection (by name or id) plus a non-empty rest.
            prefix = path[: len(path) - len(item) - 1]
            assert item and path.endswith("/" + item)
            assert prefix in (collection_id, collections[collection_id])
            lengths.append(len(prefix))
        assert lengths == sorted(lengths, reverse=True), "most specific collection first"

    # The CLI's output: any text must give a short message, never an exception.
    text = fdp.ConsumeUnicodeNoSurrogates(4096)
    message = _last_line(text)
    assert message and len(message) <= 400
    version = parse_version(text)
    assert version is None or all(0 <= part < 10**6 for part in version)

    # Only an https:// address without credentials passes, whatever else is in it.
    server_url = fdp.ConsumeUnicodeNoSurrogates(128)
    try:
        config = BitwardenConfig.from_dict({**CONFIG, "server_url": server_url})
    except ValueError:
        pass
    else:
        assert config.server_url.startswith("https://")
        assert "@" not in config.server_url.split("/", 3)[2]
        assert "hunter2" not in repr(config) and "sec" not in repr(config)


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
