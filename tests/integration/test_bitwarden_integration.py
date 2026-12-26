# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Bitwarden plugin against a live server, through a real Bitwarden CLI.

Two targets, chosen by the environment:

- A throwaway Vaultwarden server (``scripts/run_integration.py vaultwarden``).
  The tests create their own accounts, organization and collections on it
  (``vaultwarden_setup``), so they can also check access rules: a read-only
  member, an unconfirmed member, wrong credentials.

  - ``HEGEMONY_IT_VAULTWARDEN_ADDR``: the server's https:// address
  - ``HEGEMONY_IT_VAULTWARDEN_CA``: the CA certificate its TLS certificate chains to

- Bitwarden's cloud, with an account made for these tests. Its organization holds
  one collection the tests write in; nothing else in it is touched.

  - ``HEGEMONY_IT_BW_SERVER_URL``: e.g. ``https://vault.bitwarden.eu``
  - ``HEGEMONY_IT_BW_CLIENTID`` and ``HEGEMONY_IT_BW_CLIENTSECRET``: its personal API key
  - ``HEGEMONY_IT_BW_PASSWORD``: its master password
  - ``HEGEMONY_IT_BW_ORGANIZATION`` and ``HEGEMONY_IT_BW_COLLECTION``

``HEGEMONY_IT_BW_PATH`` names the CLI (default ``bw``) for both.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest

from tests.integration.contract import SecretBackendContract

VAULTWARDEN_ADDR = os.environ.get("HEGEMONY_IT_VAULTWARDEN_ADDR", "")
VAULTWARDEN_CA = os.environ.get("HEGEMONY_IT_VAULTWARDEN_CA", "")
CLOUD_URL = os.environ.get("HEGEMONY_IT_BW_SERVER_URL", "")
BW_PATH = os.environ.get("HEGEMONY_IT_BW_PATH", "bw")
ITEM_PREFIX = "hegemony-it-"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (VAULTWARDEN_ADDR or CLOUD_URL),
        reason="needs a Bitwarden server: set HEGEMONY_IT_VAULTWARDEN_ADDR (and "
        "HEGEMONY_IT_VAULTWARDEN_CA), or the HEGEMONY_IT_BW_* variables for the cloud",
    ),
]

needs_vaultwarden = pytest.mark.skipif(
    not VAULTWARDEN_ADDR, reason="creates accounts, so only on a throwaway Vaultwarden server"
)


@dataclass(frozen=True, repr=False)
class Login:
    """What the plugin is configured with: one user's credentials and organization."""

    client_id: str
    client_secret: str
    master_password: str
    organization: str

    def config(self, **overrides: Any) -> dict[str, Any]:
        config: dict[str, Any] = {
            "server_url": VAULTWARDEN_ADDR or CLOUD_URL,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "master_password": self.master_password,
            "organization": self.organization,
            "bw_path": BW_PATH,
            # Every read goes to the server, so a test sees what the last one did.
            "cache_ttl_seconds": 0,
        }
        if VAULTWARDEN_CA:
            config["ca_cert_file"] = VAULTWARDEN_CA
        config.update(overrides)
        return config


def _backend(config: dict[str, Any]) -> Any:
    from hegemony_secret_bitwarden import BitwardenBackend, BitwardenConfig

    return BitwardenBackend(BitwardenConfig.from_dict(config))


@dataclass
class Site:
    """The organization the tests use, and the users that reach it."""

    collection: str
    writer: Login
    # On Vaultwarden only: the vaultwarden_setup.Organization and the writer's membership.
    organization: Any = None
    writer_membership: str = ""


def _vaultwarden_site() -> Site:
    from tests.integration.vaultwarden_setup import Account

    owner = Account(VAULTWARDEN_ADDR, VAULTWARDEN_CA).register()
    collection = "hegemony-it"
    organization = owner.create_organization(f"Acme {uuid.uuid4().hex[:6]}", collection)
    # The plugin runs as its own user, as the README asks, not as the owner.
    writer = Account(VAULTWARDEN_ADDR, VAULTWARDEN_CA).register()
    membership = organization.invite(writer, collection, read_only=False)
    organization.confirm(writer, membership)
    client_id, client_secret = writer.api_key()
    return Site(
        collection=collection,
        writer=Login(client_id, client_secret, writer.password, organization.name),
        organization=organization,
        writer_membership=membership,
    )


def _cloud_site() -> Site:
    return Site(
        collection=os.environ["HEGEMONY_IT_BW_COLLECTION"],
        writer=Login(
            os.environ["HEGEMONY_IT_BW_CLIENTID"],
            os.environ["HEGEMONY_IT_BW_CLIENTSECRET"],
            os.environ["HEGEMONY_IT_BW_PASSWORD"],
            os.environ["HEGEMONY_IT_BW_ORGANIZATION"],
        ),
    )


def _delete_items(backend: Any, collection: str, prefix: str) -> None:
    """Trash every item under ``collection`` whose name starts with ``prefix``."""
    pending = [""]
    while pending:
        folder = pending.pop()
        for entry in backend.list(f"{collection}/{folder}".rstrip("/")):
            path = f"{folder}{entry}"
            if not path.startswith(prefix) and not prefix.startswith(path):
                continue
            if entry.endswith("/"):
                pending.append(path)
            else:
                backend.delete(f"{collection}/{path}")


@pytest.fixture(scope="module")
def site() -> Site:
    return _vaultwarden_site() if VAULTWARDEN_ADDR else _cloud_site()


@pytest.fixture(scope="module")
def backend(site: Site) -> Iterator[Any]:
    backend = _backend(site.writer.config())
    if not VAULTWARDEN_ADDR:
        # The cloud account outlives a run: clear what earlier runs left behind.
        _delete_items(backend, site.collection, ITEM_PREFIX)
    yield backend
    backend.close()


@pytest.fixture(scope="module")
def run_prefix(site: Site, backend: Any) -> Iterator[str]:
    prefix = f"{ITEM_PREFIX}{uuid.uuid4().hex[:8]}"
    yield prefix
    _delete_items(backend, site.collection, prefix)


class TestBitwardenContract(SecretBackendContract):
    """Every UI flow, as Secure Notes in one collection of the test organization.

    Bitwarden has no key-wrapping service, so Terraform state falls back to the
    platform's own key.
    """

    supports_data_key_wrapping = False
    # Bitwarden's cloud refuses a field over 5000 characters once encrypted: the
    # plugin's MAX_VALUE_BYTES (a unit test keeps the two equal).
    max_value_bytes = 3695

    @pytest.fixture
    def area(self, site: Site, run_prefix: str) -> str:
        # Item names hold the rest of the path, so a test's area is a folder of them.
        return f"{site.collection}/{run_prefix}/{uuid.uuid4().hex[:6]}"


def test_lists_the_collection(backend: Any, site: Site) -> None:
    top = site.collection.split("/", 1)[0]
    assert f"{top}/" in backend.list("")


def test_write_outside_any_collection_is_refused(backend: Any, run_prefix: str) -> None:
    with pytest.raises(ValueError, match="collection not found"):
        backend.write(f"no-such-collection-{run_prefix}/x", {"a": "b"})


def _read_once_listed(backend: Any, path: str, timeout: float = 15.0) -> dict[str, str] | None:
    """Read an item another app has just made, once the CLI lists it.

    Right after a change ``bw`` can still list the vault as it was. The plugin waits
    for its own writes; for a change made elsewhere, the test has to.
    """
    deadline = time.monotonic() + timeout
    while (fields := backend.read(path)) is None and time.monotonic() < deadline:
        time.sleep(0.25)
    return fields


@needs_vaultwarden
def test_reads_a_login_item_and_refuses_to_replace_it(
    backend: Any, site: Site, run_prefix: str
) -> None:
    name = f"{run_prefix}-login"
    # Made by another Bitwarden app, with its own item key, as current apps do.
    site.organization.add_login(site.collection, name, own_key=True)
    path = f"{site.collection}/{name}"

    assert _read_once_listed(backend, path) == {
        "username": "admin",
        "password": "hunter2",
        "notes": "rack 12",
        "enable": "hunter3",
    }
    with pytest.raises(ValueError, match="refusing to replace"):
        backend.write(path, {"password": "changed"})
    assert backend.read(path)["password"] == "hunter2"


@needs_vaultwarden
def test_writes_into_the_most_specific_collection(
    backend: Any, site: Site, run_prefix: str
) -> None:
    nested = f"{site.collection}/nested-{run_prefix}"
    site.organization.add_collection(nested, writers=(site.writer_membership,))

    backend.write(f"{nested}/db", {"password": "p"})

    assert backend.read(f"{nested}/db") == {"password": "p"}
    assert "db" in backend.list(nested)
    # Not also an item called "nested-.../db" in the parent collection.
    assert f"nested-{run_prefix}/" in backend.list(site.collection)
    assert backend.list(f"{site.collection}/nested-{run_prefix}") == ["db"]
    backend.delete(f"{nested}/db")


@needs_vaultwarden
def test_read_only_member_reads_but_cannot_write(backend: Any, site: Site, run_prefix: str) -> None:
    from hegemony_secret_bitwarden import BitwardenCliError
    from tests.integration.vaultwarden_setup import Account

    path = f"{site.collection}/{run_prefix}-shared"
    backend.write(path, {"password": "hunter2"})
    reader = Account(VAULTWARDEN_ADDR, VAULTWARDEN_CA).register()
    organization = site.organization
    organization.confirm(reader, organization.invite(reader, site.collection, read_only=True))
    client_id, client_secret = reader.api_key()
    read_only = _backend(
        Login(client_id, client_secret, reader.password, organization.name).config()
    )
    try:
        assert read_only.read(path) == {"password": "hunter2"}
        with pytest.raises(BitwardenCliError):
            read_only.write(path, {"password": "changed"})
        with pytest.raises(BitwardenCliError):
            read_only.write(f"{site.collection}/{run_prefix}-new", {"a": "b"})
    finally:
        read_only.close()
    assert backend.read(path) == {"password": "hunter2"}


@needs_vaultwarden
def test_unconfirmed_member_is_told_so(site: Site) -> None:
    from tests.integration.vaultwarden_setup import Account

    pending = Account(VAULTWARDEN_ADDR, VAULTWARDEN_CA).register()
    site.organization.invite(pending, site.collection, read_only=True)
    client_id, client_secret = pending.api_key()
    unconfirmed = _backend(
        Login(client_id, client_secret, pending.password, site.organization.name).config()
    )
    try:
        with pytest.raises(Exception, match="not confirmed|not found"):
            unconfirmed.test()
    finally:
        unconfirmed.close()


@needs_vaultwarden
def test_wrong_master_password_fails_the_check_without_leaking_it(site: Site) -> None:
    wrong = "wrong-password-" + uuid.uuid4().hex
    backend = _backend(site.writer.config(master_password=wrong))
    try:
        with pytest.raises(Exception) as caught:
            backend.test()
        assert wrong not in str(caught.value)
    finally:
        backend.close()


@needs_vaultwarden
def test_wrong_api_key_fails_the_check_without_leaking_it(site: Site) -> None:
    wrong = "not-the-secret-" + uuid.uuid4().hex
    backend = _backend(site.writer.config(client_secret=wrong))
    try:
        with pytest.raises(Exception) as caught:
            backend.test()
        assert wrong not in str(caught.value)
    finally:
        backend.close()


def test_unknown_organization_fails_the_check(site: Site) -> None:
    backend = _backend(site.writer.config(organization=f"no-such-org-{uuid.uuid4().hex[:6]}"))
    try:
        with pytest.raises(Exception, match="organization"):
            backend.test()
    finally:
        backend.close()
