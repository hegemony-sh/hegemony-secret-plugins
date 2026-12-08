# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Conjur backend against a real Conjur Open Source server.

``scripts/run_integration.py conjur`` starts ``cyberark/conjur`` with a PostgreSQL
database, creates the account and sets the variables below; without them the module
is skipped, so a plain ``pytest`` run needs no server.

- ``HEGEMONY_IT_CONJUR_ADDR``: the server's address (plain HTTP, loopback)
- ``HEGEMONY_IT_CONJUR_ACCOUNT``: the account
- ``HEGEMONY_IT_CONJUR_ADMIN_API_KEY``: the account admin's API key, used only to
  set the server up: the tests load a policy that creates their own hosts and
  policy branch, as the plugin's README asks.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx
import pytest

from tests.integration.contract import SecretBackendContract

ADDRESS = os.environ.get("HEGEMONY_IT_CONJUR_ADDR", "")
ACCOUNT = os.environ.get("HEGEMONY_IT_CONJUR_ACCOUNT", "")
ADMIN_API_KEY = os.environ.get("HEGEMONY_IT_CONJUR_ADMIN_API_KEY", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (ADDRESS and ACCOUNT and ADMIN_API_KEY),
        reason="needs a Conjur server: run scripts/run_integration.py conjur",
    ),
]


class Admin:
    """The account admin, over the REST API: sets the server up and checks on it."""

    def __init__(self) -> None:
        # Loopback: never through a proxy the environment may set.
        self._http = httpx.Client(base_url=ADDRESS, trust_env=False, timeout=30)
        response = self._http.post(
            f"/authn/{ACCOUNT}/admin/authenticate",
            content=ADMIN_API_KEY.encode(),
            headers={"Accept-Encoding": "base64"},
        )
        response.raise_for_status()
        self._headers = {"Authorization": f'Token token="{response.text}"'}

    def load(self, branch: str, policy: str) -> dict[str, Any]:
        response = self._http.post(
            f"/policies/{ACCOUNT}/policy/{quote(branch, safe='')}",
            content=policy.encode(),
            headers=self._headers,
        )
        response.raise_for_status()
        return response.json()

    def set(self, variable_id: str, value: str) -> None:
        self._http.post(
            f"/secrets/{ACCOUNT}/variable/{quote(variable_id, safe='')}",
            content=value.encode(),
            headers=self._headers,
        ).raise_for_status()

    def variable(self, variable_id: str) -> dict[str, Any] | None:
        """The variable's resource (with its ``secrets`` versions), or ``None``."""
        response = self._http.get(
            f"/resources/{ACCOUNT}/variable/{quote(variable_id, safe='')}",
            headers=self._headers,
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()


@dataclass(frozen=True, repr=False)
class Site:
    """The run's policy branch and the hosts the plugin logs in as."""

    branch: str
    writer_login: str
    writer_key: str
    # May read, execute and update the variables under <branch>/fixed/ only, and
    # may not load policy.
    limited_login: str
    limited_key: str


@pytest.fixture(scope="module")
def admin() -> Admin:
    return Admin()


@pytest.fixture(scope="module")
def site(admin: Admin) -> Site:
    run = uuid.uuid4().hex[:8]
    branch = f"hegemony-it-{run}"
    writer, limited = f"hegemony-it-{run}", f"hegemony-it-{run}-limited"
    # The setup the README describes: a host that owns its branch. Plus a host with
    # privileges on a few variables an administrator declared, and no others.
    created = admin.load(
        "root",
        f"""
- !host {writer}
- !host {limited}
- !policy
  id: {branch}
  owner: !host {writer}
  body:
  - !variable fixed/db/password
  - !variable fixed/db/username
  - !permit
    role: !host /{limited}
    privileges: [read, execute, update]
    resources:
    - !variable fixed/db/password
    - !variable fixed/db/username
  - !policy
    id: legacy
    body:
    - !variable core switch/community
    - !variable core switch/password
""",
    )["created_roles"]
    admin.set(f"{branch}/fixed/db/password", "hunter2")
    admin.set(f"{branch}/fixed/db/username", "admin")
    admin.set(f"{branch}/legacy/core switch/community", "public")
    admin.set(f"{branch}/legacy/core switch/password", "hunter2")
    return Site(
        branch=branch,
        writer_login=f"host/{writer}",
        writer_key=created[f"{ACCOUNT}:host:{writer}"]["api_key"],
        limited_login=f"host/{limited}",
        limited_key=created[f"{ACCOUNT}:host:{limited}"]["api_key"],
    )


def _backend(site: Site, **overrides: Any) -> Any:
    from hegemony_secret_conjur import ConjurBackend, ConjurConfig

    config: dict[str, Any] = {
        "url": ADDRESS,
        "allow_insecure_http": True,
        "account": ACCOUNT,
        "login": site.writer_login,
        "api_key": site.writer_key,
        "policy_branch": site.branch,
        **overrides,
    }
    return ConjurBackend(ConjurConfig.from_dict(config))


@pytest.fixture(scope="module")
def writer(site: Site) -> Iterator[Any]:
    backend = _backend(site)
    yield backend
    backend.close()


class TestConjurContract(SecretBackendContract):
    """Every UI flow, as the host that owns the run's policy branch.

    Conjur has no key-wrapping service, so Terraform state falls back to the
    platform's own key.
    """

    supports_data_key_wrapping = False

    @pytest.fixture
    def backend(self, writer: Any) -> Any:
        return writer

    @pytest.fixture
    def area(self) -> str:
        return f"area-{uuid.uuid4().hex[:12]}"


# --- Conjur only ------------------------------------------------------------------


def test_one_variable_per_key(writer: Any, site: Site, admin: Admin) -> None:
    writer.write("layout/db", {"username": "admin", "password": "hunter2"})

    for key in ("username", "password"):
        variable = admin.variable(f"{site.branch}/layout/db/{key}")
        assert variable is not None
        assert variable["owner"] == f"{ACCOUNT}:policy:{site.branch}"


def test_claims_variables_declared_outside_hegemony(writer: Any) -> None:
    # Declared by an administrator in a sub-policy of the branch.
    assert "legacy/" in writer.list("")
    assert writer.list("legacy") == ["core switch"]
    assert writer.read("legacy/core switch") == {"community": "public", "password": "hunter2"}


def test_removed_key_loses_its_variable(writer: Any, site: Site, admin: Admin) -> None:
    writer.write("removed/db", {"username": "admin", "password": "hunter2"})

    writer.write("removed/db", {"password": "hunter2"})

    assert admin.variable(f"{site.branch}/removed/db/username") is None
    assert writer.read("removed/db") == {"password": "hunter2"}


def test_unchanged_values_are_not_written_again(writer: Any, site: Site, admin: Admin) -> None:
    writer.write("versions/db", {"username": "admin", "password": "v1"})

    writer.write("versions/db", {"username": "admin", "password": "v2"})

    def versions(key: str) -> int:
        variable = admin.variable(f"{site.branch}/versions/db/{key}")
        assert variable is not None
        return len(variable["secrets"])

    assert versions("username") == 1
    assert versions("password") == 2


def test_declared_but_empty_variables_do_not_count(writer: Any, site: Site, admin: Admin) -> None:
    admin.load(site.branch, "- !variable empty/db/password\n")

    assert writer.read("empty/db") is None
    assert "empty/" not in writer.list("")
    writer.delete("empty/db")

    writer.write("empty/db", {"password": "now-set"})
    assert writer.read("empty/db") == {"password": "now-set"}


def test_limited_host_changes_existing_variables_only(site: Site) -> None:
    from hegemony_secret_conjur import ConjurPermissionError

    limited = _backend(site, login=site.limited_login, api_key=site.limited_key)
    try:
        limited.test()
        # It sees only the variables it was given.
        assert limited.list("") == ["fixed/"]
        assert limited.read("fixed/db") == {"password": "hunter2", "username": "admin"}

        limited.write("fixed/db", {"password": "rotated", "username": "admin"})
        assert limited.read("fixed/db") == {"password": "rotated", "username": "admin"}

        with pytest.raises(ConjurPermissionError, match="cannot load policy"):
            limited.write("fixed/db", {"password": "rotated", "username": "admin", "new": "x"})
        with pytest.raises(ConjurPermissionError, match="still there"):
            limited.write("fixed/db", {"password": "rotated-again"})
        assert limited.read("fixed/db") == {"password": "rotated-again", "username": "admin"}
        with pytest.raises(ConjurPermissionError, match="cannot load policy"):
            limited.delete("fixed/db")
        with pytest.raises(ConjurPermissionError, match="cannot load policy"):
            limited.write("elsewhere/db", {"password": "x"})
    finally:
        limited.close()


def test_wrong_api_key_fails_the_check_without_leaking_it(site: Site) -> None:
    from hegemony_secret_conjur import ConjurAuthError

    wrong = "not-the-key-" + uuid.uuid4().hex
    backend = _backend(site, api_key=wrong)
    try:
        with pytest.raises(ConjurAuthError) as caught:
            backend.test()
        assert wrong not in str(caught.value)
    finally:
        backend.close()


def test_unknown_account_fails_the_check(site: Site) -> None:
    from hegemony_secret_conjur import ConjurAuthError

    backend = _backend(site, account=f"no-such-account-{uuid.uuid4().hex[:6]}")
    try:
        with pytest.raises(ConjurAuthError):
            backend.test()
    finally:
        backend.close()


def test_expired_token_is_renewed(writer: Any) -> None:
    writer.write("token/db", {"password": "hunter2"})
    api = writer._api
    # As if the token had been revoked: Conjur answers 401, the backend logs in again.
    api._token = "revoked"

    assert writer.read("token/db") == {"password": "hunter2"}
