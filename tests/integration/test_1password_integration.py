# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The 1Password service-account backend against a real 1Password account.

1Password cannot run locally, so these tests use a real account: a vault that
holds only test data and a service account with read and write access to that
vault alone. Without the variables below the module is skipped, so a plain
``pytest`` run needs no account. CI runs it nightly from the
``integration-saas`` environment (see .github/workflows/integration.yml).

- ``HEGEMONY_IT_OP_SERVICE_ACCOUNT_TOKEN``: the service account's token
- ``HEGEMONY_IT_OP_VAULT``: the test vault's title

Every item a test creates is named ``hegemony-it-<run id>-...`` and removed
afterwards. A run that died half-way leaves items behind; the next run deletes
any ``hegemony-it-`` item it finds. A run makes about 60 API requests, well
inside the smallest plan's daily limit.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

TOKEN = os.environ.get("HEGEMONY_IT_OP_SERVICE_ACCOUNT_TOKEN", "")
VAULT = os.environ.get("HEGEMONY_IT_OP_VAULT", "")
ITEM_PREFIX = "hegemony-it-"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (TOKEN and VAULT),
        reason="needs a 1Password test vault: set HEGEMONY_IT_OP_SERVICE_ACCOUNT_TOKEN "
        "and HEGEMONY_IT_OP_VAULT",
    ),
]


def _backend(token: str = TOKEN) -> Any:
    from hegemony_secret_1password.service_account_client import (
        OnePasswordServiceAccountBackend,
        OnePasswordServiceAccountConfig,
    )

    return OnePasswordServiceAccountBackend(
        OnePasswordServiceAccountConfig(
            service_account_token=token, integration_name="Hegemony integration tests"
        )
    )


async def _sdk_client() -> Any:
    from onepassword.client import Client

    return await Client.authenticate(
        auth=TOKEN, integration_name="Hegemony integration tests", integration_version="0.0.0"
    )


async def _vault_id(client: Any) -> str:
    return next(v.id for v in await client.vaults.list() if v.title == VAULT)


async def _delete_test_items(name_prefix: str) -> None:
    client = await _sdk_client()
    vault_id = await _vault_id(client)
    for item in await client.items.list(vault_id):
        if item.title.startswith(name_prefix):
            await client.items.delete(vault_id, item.id)


@pytest.fixture(scope="module")
def run_prefix() -> Iterator[str]:
    """Clear leftovers of earlier runs, and this run's items when it ends."""
    asyncio.run(_delete_test_items(ITEM_PREFIX))
    prefix = f"{ITEM_PREFIX}{uuid.uuid4().hex[:8]}-"
    yield prefix
    asyncio.run(_delete_test_items(prefix))


@pytest.fixture(scope="module")
def backend(run_prefix: str) -> Any:
    return _backend()


def test_connectivity_check_passes(backend: Any) -> None:
    backend.test()


def test_lists_the_test_vault(backend: Any) -> None:
    assert f"{VAULT}/" in backend.list()


def test_write_read_list_delete_roundtrip(backend: Any, run_prefix: str) -> None:
    item = f"{run_prefix}roundtrip"
    path = f"{VAULT}/{item}"

    backend.write(path, {"username": "admin", "password": "hunter2"})
    assert backend.read(path) == {"username": "admin", "password": "hunter2"}
    assert item in backend.list(VAULT)

    # Replace, not merge: the host deletes a key by writing the reduced mapping.
    backend.write(path, {"password": "rotated"})
    assert backend.read(path) == {"password": "rotated"}

    backend.delete(path)
    assert backend.read(path) is None
    assert item not in backend.list(VAULT)
    backend.delete(path)  # deleting again is not an error


def test_org_paths_become_item_titles(backend: Any, run_prefix: str) -> None:
    # orgs/<slug>/secrets/<folder> splits on the first "/": the rest is the title.
    item = f"{run_prefix}orgs/acme/secrets/db"
    path = f"{VAULT}/{item}"

    backend.write(path, {"password": "hunter2"})
    assert backend.read(path) == {"password": "hunter2"}
    assert item in backend.list(VAULT)
    backend.delete(path)


def test_missing_item_and_vault_read_none(backend: Any, run_prefix: str) -> None:
    assert backend.read(f"{VAULT}/{run_prefix}does-not-exist") is None
    assert backend.read(f"no-such-vault-{uuid.uuid4().hex[:8]}/item") is None
    assert backend.list(f"no-such-vault-{uuid.uuid4().hex[:8]}") == []


def test_write_to_a_missing_vault_is_refused(backend: Any, run_prefix: str) -> None:
    with pytest.raises(ValueError, match="vault not found"):
        backend.write(f"no-such-vault-{uuid.uuid4().hex[:8]}/{run_prefix}x", {"a": "b"})


def test_write_refuses_to_replace_a_login_item(backend: Any, run_prefix: str) -> None:
    from onepassword import ItemCategory, ItemCreateParams, ItemField, ItemFieldType

    item = f"{run_prefix}login"

    async def create_login() -> None:
        client = await _sdk_client()
        await client.items.create(
            ItemCreateParams(
                title=item,
                category=ItemCategory.LOGIN,
                vaultId=await _vault_id(client),
                fields=[
                    ItemField(id="role", title="role", fieldType=ItemFieldType.TEXT, value="admin")
                ],
            )
        )

    asyncio.run(create_login())
    with pytest.raises(ValueError, match="refusing to replace"):
        backend.write(f"{VAULT}/{item}", {"password": "hunter2"})
    # Untouched: a Login item may carry built-in fields besides ours, so check ours.
    stored = backend.read(f"{VAULT}/{item}")
    assert stored is not None
    assert stored.get("role") == "admin"
    assert "password" not in stored or stored["password"] != "hunter2"


def test_bad_token_fails_the_connectivity_check() -> None:
    with pytest.raises(Exception):  # noqa: B017 - the SDK raises its own error types
        _backend(token="ops_test").test()
