# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Generate deterministic raw UTF-8 seed inputs; no external data or credentials."""

import hashlib
import sys
from pathlib import Path

SOURCES = {
    "bitwarden_fuzzer": "hegemony_secret_bitwarden._bw,hegemony_secret_bitwarden.backend",
    "bitwarden_sm_fuzzer": "hegemony_secret_bitwarden_sm._bws,hegemony_secret_bitwarden_sm._mapping,hegemony_secret_bitwarden_sm.backend",
    "conjur_fuzzer": "hegemony_secret_conjur._api,hegemony_secret_conjur.backend",
    "doppler_fuzzer": "hegemony_secret_doppler._client,hegemony_secret_doppler._mapping,hegemony_secret_doppler.backend",
    "infisical_fuzzer": "hegemony_secret_infisical._client,hegemony_secret_infisical._mapping,hegemony_secret_infisical.backend",
    "onepassword_fuzzer": "hegemony_secret_1password.connect_client,hegemony_secret_1password.service_account_client",
    "vault_inputs_fuzzer": "hegemony_secret_vault.vault_client",
    "vault_path_fuzzer": "hegemony_secret_vault.vault_client",
}

SEEDS = {
    # Raw bytes for FuzzedDataProvider: collection names, a path, CLI output, a URL.
    "bitwarden_fuzzer": [
        "\x02network\x00network/acme\x00network/acme/db",
        "\x01a\x00a//b",
        "\x00/x",
        "\x03Network\x00Network/a\x00Network/a/b\x00c0/x",
        "Error: boom\n    at x (bw.js:1:2)\n\nNode.js v22.0.0",
        "[Encrypted Migrator] Error [KeyIdBackfillError]: API call failed",
        "2026.11.1\nhttps://vault.bitwarden.eu",
        "https://user:pw@vault.example.com",
        "http://vault.example.com",
        "https://vault.example.com/?q#f",
        "9" * 5000 + ".1.1",
    ],
    # Raw bytes for FuzzedDataProvider: a path, a key and value, a raw value, a URL,
    # an access token, CLI error output.
    "bitwarden_sm_fuzzer": [
        "orgs/acme/secrets/router.example-2",
        "legacy store/core switch",
        "-starts/with/a/dash",
        "a//b/../c",
        " trailing /x ",
        "\u017elu\u0165/\U0001f40e",
        '{"password":"hunter2","username":"admin"}',
        '{"a": {"nested": 1}}',
        "  leading and trailing  ",
        "https://vault.bitwarden.eu",
        "https://user:pw@vault.example.com",
        "http://vault.example.com",
        "0.11111111-2222-4333-8444-555555555555.secret:AAAAAAAAAAAAAAAAAAAAAA==",
        "Error: \n   0: error in response: status code 404 Not Found: Resource not found.\n",
        "99999999-0000-4000-8000-000000000000: access denied\nError: \n   0: Errors\n",
        "error: unexpected argument '-x' found",
        "bws 2.1.0",
        "[" * 5000,
        "x/" * 400,
    ],
    # Raw bytes for FuzzedDataProvider: a path, a key, a listing page, a URL.
    "conjur_fuzzer": [
        "orgs/acme/secrets/db\x00password",
        "../x\x00k",
        "/a//b/\x00..",
        "legacy store/core switch\x00community",
        'a/"q" \\ \u2713\x00k: v',
        "a/\u2028b\x00k",
        '[{"id": "acme:variable:a/b", "secrets": [{"version": 1}]}, {"id": 7}, "x"]',
        '{"error": {"message": "nope"}}',
        "https://conjur.example.com",
        "https://user:pw@conjur.example.com",
        "http://conjur.example.com",
        "https://conjur.example.com/?q#f",
    ],
    # Raw bytes for FuzzedDataProvider: a path, a name, a key and value, a raw
    # value, a prefix, a token, an error body.
    "doppler_fuzzer": [
        "orgs/acme/secrets/router.example-2",
        "legacy store/core switch",
        "HEGEMONY__ORGS__ACME__SECRETS__ROUTER_HADMIN",
        "HEGEMONY__A_X41__B_CZ_U_D_S",
        "HEGEMONY__Z_XC5_XBE_XF0_X9F_X90_X8E",
        "HEGEMONY____",
        "a//b/../c",
        "\u017elu\u0165/\U0001f40e",
        '{"password":"${OTHER} \\u0024","username":"admin"}',
        '{"a": {"nested": 1}}',
        "NETOPS_HEGEMONY",
        "DOPPLER_X",
        "dp.st.prd.not-a-token",
        "dp.pt. spaced",
        '{"messages": ["Invalid Service token"], "success": false}',
        "_X" * 300,
        "[" * 5000,
    ],
    # Raw bytes for FuzzedDataProvider: a path, a folder name, a value, a key, a URL,
    # an error body.
    "infisical_fuzzer": [
        "orgs/acme/secrets/router.example-2",
        "legacy store/core switch",
        "x--router_2eexample-2/x--/x--_2e",
        "a//b/../c",
        "\u017elu\u0165/\U0001f40e",
        "  leading and trailing  ",
        'hegemony-json:"x"',
        "two newlines\n\n",
        "a:b/c",
        "https://user:pw@infisical.example.com",
        "http://infisical.example.com",
        '{"statusCode": 422, "message": [{"code": "custom"}]}',
        "x--" * 200,
        "[" * 5000,
    ],
    "onepassword_fuzzer": [
        "vault/item",
        "vault/item/field",
        "/item",
        "vault/",
        "Found 0 items",
        "Found 2 vaults",
        "Found " + "9" * 5000 + " items",
        "Found " + "0" * 5000 + "1 items",
        "Found " + "٠" * 5000 + "٢ vaults",
        "Received 401: Found 0 items",
        "Received 404",
    ],
    "vault_inputs_fuzzer": [
        "synthetic-key",
        "../invalid",
        "-invalid",
        "" + "A" * 128 + "",
        "" + "A" * 129 + "",
        "0",
        "-1",
        "30",
        "not base64",
        "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
        "" + "9" * 5000 + "",
    ],
    # First character: 0-2 pick the prefix ("", "tenant", "orgs/acme"); 3 checks
    # "<kv_mount>|<path_prefix>" at construction instead.
    "vault_path_fuzzer": [
        "0orgs/default/secrets/db",
        "1../other",
        "2../../sys/policy/x",
        "0../../sys/policy/x",
        "1orgs/%2e%2e/x",
        "2orgs/.%2E/x",
        "0orgs/./x",
        "1a..b/.hidden/...",
        "2a//b/",
        "0",
        "1/",
        "2a\x00b",
        "0a\nb",
        "1a%00b/%2f/%25",
        "2calf\u00e9/\u2024\u2024/x",
        "3../sys|tenant",
        "3hegemony|tenant/../other",
        "3|orgs/acme",
        "3kv|",
        "0" + "a/" * 4000,
        "1" + "../" * 4000,
    ],
}


def seed_corpus(root: Path) -> None:
    for name, seeds in SEEDS.items():
        directory = root / name
        directory.mkdir(parents=True, exist_ok=True)
        for seed in seeds:
            data = seed.encode("utf-8")
            (directory / hashlib.sha256(data).hexdigest()).write_bytes(data)


if __name__ == "__main__":
    seed_corpus(Path(sys.argv[1]))
