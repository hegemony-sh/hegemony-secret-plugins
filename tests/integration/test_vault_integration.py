# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Vault/OpenBao backend against a real dev server.

The unit tests in ``tests/test_vault_backend.py`` mock hvac; these run the same
backend against a live server, so a server version that changes an API the
plugin relies on fails here. ``scripts/run_integration.py`` starts the server
and sets the variables below; without them the module is skipped, so a plain
``pytest`` run needs no server.

- ``HEGEMONY_IT_VAULT_ADDR``: the dev server's address (plain HTTP, loopback)
- ``HEGEMONY_IT_VAULT_TOKEN``: its root token, used only to set the server up
- ``HEGEMONY_IT_VAULT_FLAVOR``: ``vault`` or ``openbao``
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

ADDRESS = os.environ.get("HEGEMONY_IT_VAULT_ADDR", "")
ROOT_TOKEN = os.environ.get("HEGEMONY_IT_VAULT_TOKEN", "")
FLAVOR = os.environ.get("HEGEMONY_IT_VAULT_FLAVOR", "vault")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (ADDRESS and ROOT_TOKEN),
        reason="needs a dev server: run scripts/run_integration.py vault|openbao",
    ),
]

KV_MOUNT = "hegemony"
TRANSIT_MOUNT = "transit"
APP_POLICY = "hegemony-app"

# What a deployed API or worker gets: the KV mount's data and metadata, and the
# Transit calls the data-key wrapping makes. No read on <mount>/config, so the
# backend's test() has to take its LIST fallback.
APP_POLICY_HCL = f"""
path "{KV_MOUNT}/data/*" {{ capabilities = ["create", "read", "update", "delete"] }}
path "{KV_MOUNT}/metadata/*" {{ capabilities = ["read", "list", "delete"] }}
path "{KV_MOUNT}/metadata" {{ capabilities = ["list"] }}
path "{TRANSIT_MOUNT}/keys/*" {{ capabilities = ["create", "update"] }}
path "{TRANSIT_MOUNT}/datakey/plaintext/*" {{ capabilities = ["update"] }}
path "{TRANSIT_MOUNT}/decrypt/*" {{ capabilities = ["update"] }}
"""


def _root_client() -> Any:
    import hvac

    return hvac.Client(url=ADDRESS, token=ROOT_TOKEN)


@pytest.fixture(scope="module")
def server() -> dict[str, str]:
    """Mount KV v2 and Transit, and create an AppRole limited to them.

    Idempotent, so a server kept running between local runs works too.
    Returns the AppRole's role and secret ID.
    """
    client = _root_client()
    mounts = client.sys.list_mounted_secrets_engines()["data"]
    if f"{KV_MOUNT}/" not in mounts:
        client.sys.enable_secrets_engine("kv", path=KV_MOUNT, options={"version": "2"})
    if f"{TRANSIT_MOUNT}/" not in mounts:
        client.sys.enable_secrets_engine("transit", path=TRANSIT_MOUNT)
    if "approle/" not in client.sys.list_auth_methods()["data"]:
        client.sys.enable_auth_method("approle")
    client.sys.create_or_update_policy(name=APP_POLICY, policy=APP_POLICY_HCL)
    client.auth.approle.create_or_update_approle(
        role_name="hegemony", token_policies=[APP_POLICY], token_ttl="10m"
    )
    role_id = client.auth.approle.read_role_id(role_name="hegemony")["data"]["role_id"]
    secret_id = client.auth.approle.generate_secret_id(role_name="hegemony")["data"]["secret_id"]
    return {"role_id": role_id, "secret_id": secret_id}


def _backend(**config: Any) -> Any:
    from hegemony_secret_vault.vault_client import VaultBackendConfig, VaultSecretsBackend

    return VaultSecretsBackend(
        VaultBackendConfig.from_dict(
            {"address": ADDRESS, "allow_insecure_http": True, "kv_mount": KV_MOUNT, **config}
        )
    )


@pytest.fixture
def prefix() -> str:
    """A path prefix of its own per test, so tests never see each other's secrets."""
    return f"it-{uuid.uuid4().hex[:12]}"


@pytest.fixture
def token_backend(server: dict[str, str], prefix: str) -> Any:
    return _backend(token=ROOT_TOKEN, path_prefix=prefix)


@pytest.fixture
def approle_backend(server: dict[str, str], prefix: str) -> Any:
    return _backend(role_id=server["role_id"], secret_id=server["secret_id"], path_prefix=prefix)


@pytest.mark.parametrize("backend_name", ["token_backend", "approle_backend"])
def test_write_read_list_delete_roundtrip(
    backend_name: str, request: pytest.FixtureRequest
) -> None:
    backend = request.getfixturevalue(backend_name)

    backend.write("devices/r1", {"username": "admin", "password": "hunter2"})
    backend.write("devices/r2", {"password": "hunter3"})
    backend.write("global", {"community": "public"})

    assert backend.read("devices/r1") == {"username": "admin", "password": "hunter2"}
    assert sorted(backend.list()) == ["devices/", "global"]
    assert sorted(backend.list("devices")) == ["r1", "r2"]

    backend.write("devices/r1", {"password": "rotated"})
    assert backend.read("devices/r1") == {"password": "rotated"}

    backend.delete("devices/r1")
    assert backend.read("devices/r1") is None
    assert backend.list("devices") == ["r2"]


def test_missing_secret_reads_none_and_deletes_quietly(token_backend: Any) -> None:
    assert token_backend.read("does/not/exist") is None
    assert token_backend.list("does/not") == []
    token_backend.delete("does/not/exist")


def test_path_prefix_keeps_secrets_under_it(server: dict[str, str], prefix: str) -> None:
    _backend(token=ROOT_TOKEN, path_prefix=f"{prefix}/team-a").write("db", {"password": "hunter2"})

    unprefixed = _backend(token=ROOT_TOKEN, path_prefix=prefix)
    assert unprefixed.list() == ["team-a/"]
    assert unprefixed.read("team-a/db") == {"password": "hunter2"}
    assert unprefixed.read("db") is None


@pytest.mark.parametrize("backend_name", ["token_backend", "approle_backend"])
def test_connectivity_check_passes(backend_name: str, request: pytest.FixtureRequest) -> None:
    # The AppRole policy cannot read the mount config, so this also covers the
    # LIST fallback on a mount where the prefix holds nothing yet.
    request.getfixturevalue(backend_name).test()


def test_connectivity_check_rejects_a_bad_token(server: dict[str, str]) -> None:
    from hegemony_secret_vault.vault_client import VaultError

    with pytest.raises(VaultError):
        _backend(token="not-a-valid-token").test()


def test_approle_rejects_a_bad_secret_id(server: dict[str, str]) -> None:
    from hegemony_secret_vault.vault_client import VaultAuthError

    backend = _backend(role_id=server["role_id"], secret_id="not-the-secret-id")
    with pytest.raises(VaultAuthError):
        backend.read("anything")


def test_approle_reads_credentials_from_files(
    server: dict[str, str], prefix: str, tmp_path: Path
) -> None:
    role_file = tmp_path / "role_id"
    secret_file = tmp_path / "secret_id"
    role_file.write_text(server["role_id"] + "\n")
    secret_file.write_text(server["secret_id"] + "\n")

    backend = _backend(
        role_id_file=str(role_file), secret_id_file=str(secret_file), path_prefix=prefix
    )
    backend.write("from-files", {"ok": "yes"})
    assert backend.read("from-files") == {"ok": "yes"}


def test_policy_limits_the_approle(server: dict[str, str]) -> None:
    from hegemony_secret_vault.vault_client import VaultError

    # Same role, pointed at a mount its policy does not cover.
    backend = _backend(role_id=server["role_id"], secret_id=server["secret_id"], kv_mount="secret")
    with pytest.raises(VaultError):
        backend.write("not-allowed", {"x": "y"})


@pytest.mark.parametrize("backend_name", ["token_backend", "approle_backend"])
def test_transit_wraps_and_unwraps_a_data_key(
    backend_name: str, request: pytest.FixtureRequest, prefix: str
) -> None:
    backend = request.getfixturevalue(backend_name)
    key_name = f"{prefix}-state"

    # The first call creates the missing Transit key, the second reuses it.
    plaintext, wrapped = backend.wrap_data_key(key_name)
    plaintext2, wrapped2 = backend.wrap_data_key(key_name)

    assert len(plaintext) == 32
    assert plaintext != plaintext2
    assert backend.unwrap_data_key(key_name, wrapped) == plaintext
    assert backend.unwrap_data_key(key_name, wrapped2) == plaintext2


def test_transit_unwrap_with_another_key_fails(token_backend: Any, prefix: str) -> None:
    from hegemony_secret_vault.vault_client import VaultError

    _, wrapped = token_backend.wrap_data_key(f"{prefix}-a")
    token_backend.wrap_data_key(f"{prefix}-b")
    with pytest.raises(VaultError):
        token_backend.unwrap_data_key(f"{prefix}-b", wrapped)


def test_transit_missing_mount_is_reported(server: dict[str, str]) -> None:
    from hegemony_secret_vault.vault_client import VaultError

    backend = _backend(token=ROOT_TOKEN, transit_mount="no-such-transit")
    with pytest.raises(VaultError, match="no-such-transit"):
        backend.wrap_data_key("state")


@pytest.fixture
def namespace(server: dict[str, str]) -> Iterator[str]:
    """A namespace with its own KV v2 mount; OpenBao only (Vault needs Enterprise)."""
    if FLAVOR != "openbao":
        pytest.skip("namespaces need OpenBao or Vault Enterprise")
    import hvac

    name = f"it-{uuid.uuid4().hex[:8]}"
    root = _root_client()
    root.sys.create_namespace(name)
    scoped = hvac.Client(url=ADDRESS, token=ROOT_TOKEN, namespace=name)
    scoped.sys.enable_secrets_engine("kv", path=KV_MOUNT, options={"version": "2"})
    yield name
    scoped.sys.disable_secrets_engine(KV_MOUNT)
    root.sys.delete_namespace(name)


def test_namespace_scopes_every_request(namespace: str) -> None:
    in_namespace = _backend(token=ROOT_TOKEN, namespace=namespace)
    in_namespace.write("scoped", {"password": "hunter2"})

    assert in_namespace.read("scoped") == {"password": "hunter2"}
    assert _backend(token=ROOT_TOKEN).read("scoped") is None
