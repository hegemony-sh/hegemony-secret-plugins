# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The 1Password Connect backend against a real Connect server.

The Connect server runs in Docker (tests/integration/onepassword-connect.compose.yml)
but syncs a real 1Password account, so these tests need a Secrets Automation
Connect server set up in that account, with access to a vault that holds only
test data. Without the variables below the module is skipped, so a plain
``pytest`` run needs no account. CI runs it nightly from the ``integration-saas``
environment (see .github/workflows/integration.yml).

- ``HEGEMONY_IT_OP_CONNECT_HOST``: the Connect API address, e.g. ``http://127.0.0.1:18080``
- ``HEGEMONY_IT_OP_CONNECT_TOKEN``: a Connect token with read and write access to the vault
- ``HEGEMONY_IT_OP_VAULT``: the test vault's title

Every item a test creates is named ``hegemony-it-<run id>-...`` and removed
afterwards; leftovers of a run that died half-way are deleted by the next run.
The service-account tests use the same vault and prefix, so CI never runs the
two at once.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from typing import Any

import pytest

from tests.integration.contract import SecretBackendContract

HOST = os.environ.get("HEGEMONY_IT_OP_CONNECT_HOST", "")
TOKEN = os.environ.get("HEGEMONY_IT_OP_CONNECT_TOKEN", "")
VAULT = os.environ.get("HEGEMONY_IT_OP_VAULT", "")
ITEM_PREFIX = "hegemony-it-"
# A fresh Connect server syncs the account before it answers; give it time.
READY_TIMEOUT_SECONDS = 120

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (HOST and TOKEN and VAULT),
        reason="needs a 1Password Connect server: set HEGEMONY_IT_OP_CONNECT_HOST, "
        "HEGEMONY_IT_OP_CONNECT_TOKEN and HEGEMONY_IT_OP_VAULT",
    ),
]


def _backend(token: str = TOKEN) -> Any:
    from hegemony_secret_1password.connect_client import (
        OnePasswordConnectBackend,
        OnePasswordConnectConfig,
    )

    return OnePasswordConnectBackend(
        OnePasswordConnectConfig(connect_host=HOST, connect_token=token)
    )


def _sdk_client() -> Any:
    from onepasswordconnectsdk.client import new_client

    return new_client(HOST, TOKEN)


def _vault_id(client: Any) -> str:
    vault_id = next((v.id for v in client.get_vaults() or [] if v.name == VAULT), None)
    if vault_id is None:
        raise RuntimeError(
            f"the Connect token sees no vault titled {VAULT!r}: check HEGEMONY_IT_OP_VAULT "
            "and that the Connect server and token have access to that vault"
        )
    return vault_id


def _wait_until_ready() -> None:
    """Wait until the Connect server answers and shows the test vault."""
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    while True:
        try:
            _vault_id(_sdk_client())
            return
        except Exception:
            if time.monotonic() > deadline:
                raise
            time.sleep(2)


def _delete_test_items(name_prefix: str) -> None:
    client = _sdk_client()
    vault_id = _vault_id(client)
    for item in client.get_items(vault_id) or []:
        if (item.title or "").startswith(name_prefix):
            client.delete_item(item.id, vault_id)


@pytest.fixture(scope="module")
def run_prefix() -> Iterator[str]:
    """Clear leftovers of earlier runs, and this run's items when it ends."""
    _wait_until_ready()
    _delete_test_items(ITEM_PREFIX)
    prefix = f"{ITEM_PREFIX}{uuid.uuid4().hex[:8]}-"
    yield prefix
    _delete_test_items(prefix)


@pytest.fixture(scope="module")
def backend(run_prefix: str) -> Any:
    return _backend()


class TestOnePasswordConnectContract(SecretBackendContract):
    """Every UI flow, on items in the test vault, through the Connect server.

    1Password has no key-wrapping service, so Terraform state falls back to the
    platform's own key.
    """

    supports_data_key_wrapping = False

    @pytest.fixture
    def area(self, run_prefix: str) -> str:
        # Items titled "<run prefix><id>/...": a folder of their own in the vault.
        return f"{VAULT}/{run_prefix}{uuid.uuid4().hex[:6]}"


# --- 1Password Connect only ---------------------------------------------------------


def test_lists_the_test_vault(backend: Any) -> None:
    assert f"{VAULT}/" in backend.list()


def test_missing_vault_reads_none_and_lists_empty(backend: Any) -> None:
    vault = f"no-such-vault-{uuid.uuid4().hex[:8]}"
    assert backend.read(f"{vault}/item") is None
    assert backend.list(vault) == []
    backend.delete(f"{vault}/item")


def test_write_to_a_missing_vault_is_refused(backend: Any, run_prefix: str) -> None:
    with pytest.raises(ValueError, match="vault not found"):
        backend.write(f"no-such-vault-{uuid.uuid4().hex[:8]}/{run_prefix}x", {"a": "b"})


def test_write_refuses_to_replace_a_login_item(backend: Any, run_prefix: str) -> None:
    from onepasswordconnectsdk.models import Field, Item, ItemVault

    item = f"{run_prefix}login"
    client = _sdk_client()
    vault_id = _vault_id(client)
    client.create_item(
        vault_id,
        Item(
            title=item,
            category="LOGIN",
            vault=ItemVault(id=vault_id),
            fields=[Field(id="role", label="role", type="STRING", value="admin")],
        ),
    )
    # Made without the plugin, so nothing waited for the server's copy to show it.
    deadline = time.monotonic() + 15
    while backend.read(f"{VAULT}/{item}") is None:
        assert time.monotonic() < deadline, "the Connect server never showed the Login item"
        time.sleep(0.25)

    with pytest.raises(ValueError, match="refusing to replace"):
        backend.write(f"{VAULT}/{item}", {"password": "hunter2"})
    # Untouched: a Login item carries built-in fields besides ours, so check ours.
    stored = backend.read(f"{VAULT}/{item}")
    assert stored is not None
    assert stored.get("role") == "admin"
    assert stored.get("password") != "hunter2"


def test_bad_token_fails_the_connectivity_check() -> None:
    with pytest.raises(Exception):  # noqa: B017 - the SDK raises its own error types
        _backend(token="not-a-connect-token").test()
