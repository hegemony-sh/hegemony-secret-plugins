# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Infisical plugin against a live Infisical server.

Two targets, chosen by the environment:

- A throwaway self-hosted server (``scripts/run_integration.py infisical``). The
  tests bootstrap it themselves through its admin API: an admin user and
  organization, a project (with its default ``dev`` environment), and machine
  identities with Universal Auth, one a project member and one a viewer.

  - ``HEGEMONY_IT_INFISICAL_ADDR``: the server's address (plain http on loopback)

- Infisical Cloud, with a machine identity made for these tests. Everything is
  written under ``/hegemony-it`` in the given environment; nothing else is touched.

  - ``HEGEMONY_IT_INFISICAL_SITE_URL``: e.g. ``https://app.infisical.com``
  - ``HEGEMONY_IT_INFISICAL_CLIENT_ID`` and ``HEGEMONY_IT_INFISICAL_CLIENT_SECRET``
  - ``HEGEMONY_IT_INFISICAL_PROJECT_ID`` and ``HEGEMONY_IT_INFISICAL_ENVIRONMENT``
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest

from tests.integration.contract import SPECIAL_VALUES, SecretBackendContract

LOCAL_ADDR = os.environ.get("HEGEMONY_IT_INFISICAL_ADDR", "")
CLOUD_URL = os.environ.get("HEGEMONY_IT_INFISICAL_SITE_URL", "")
CLOUD_VARS = (
    "HEGEMONY_IT_INFISICAL_CLIENT_ID",
    "HEGEMONY_IT_INFISICAL_CLIENT_SECRET",
    "HEGEMONY_IT_INFISICAL_PROJECT_ID",
    "HEGEMONY_IT_INFISICAL_ENVIRONMENT",
)
CLOUD = bool(CLOUD_URL) and all(os.environ.get(name) for name in CLOUD_VARS)
BASE_PATH = "/hegemony-it"
RUN_PREFIX = "hegemony-it-"
# A cloud run's folder is named RUN_PREFIX + start time + random part. One older
# than this is a run that died before its cleanup; a younger one may still run.
STALE_AFTER_SECONDS = 6 * 3600
# Seconds the cleanup waits after each HTTP 429 the client gave up on, about two
# minutes in all, before it tries once more and lets the error through.
CLEANUP_RATE_LIMIT_WAITS = (5, 10, 15, 20, 30, 40)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (LOCAL_ADDR or CLOUD),
        reason="needs an Infisical server: set HEGEMONY_IT_INFISICAL_ADDR, or the "
        "HEGEMONY_IT_INFISICAL_* variables for Infisical Cloud",
    ),
]

needs_local = pytest.mark.skipif(
    not LOCAL_ADDR, reason="creates identities, so only on a throwaway server"
)


@dataclass(frozen=True, repr=False)
class Identity:
    """A machine identity's Universal Auth credentials."""

    client_id: str
    client_secret: str


@dataclass(frozen=True, repr=False)
class Site:
    """Where the tests write, and who they write as."""

    site_url: str
    project_id: str
    environment: str
    writer: Identity
    # On a throwaway server only.
    viewer: Identity | None = None
    admin: Any = None

    def config(self, identity: Identity | None = None, **overrides: Any) -> dict[str, Any]:
        identity = identity or self.writer
        config: dict[str, Any] = {
            "site_url": self.site_url,
            "client_id": identity.client_id,
            "client_secret": identity.client_secret,
            "project_id": self.project_id,
            "environment": self.environment,
            "base_path": BASE_PATH,
            "allow_insecure_http": self.site_url.startswith("http://"),
        }
        config.update(overrides)
        return config


def _backend(config: dict[str, Any]) -> Any:
    from hegemony_secret_infisical import InfisicalBackend, InfisicalConfig

    return InfisicalBackend(InfisicalConfig.from_dict(config))


class Admin:
    """The bootstrap admin identity's token, for setting up the throwaway server."""

    def __init__(self, address: str) -> None:
        import httpx

        # Loopback: never through a proxy the environment may set.
        self.http = httpx.Client(base_url=address, timeout=30, trust_env=False)
        # Made up for the run; the server lives only for it.
        body = self._call(
            "POST",
            "/api/v1/admin/bootstrap",
            json={
                "email": f"admin-{uuid.uuid4().hex[:6]}@example.com",
                "password": f"Not-a-real-password-{uuid.uuid4().hex}",
                "organization": "acme",
            },
            auth=False,
        )
        self.token = body["identity"]["credentials"]["token"]
        self.organization_id = body["organization"]["id"]

    def _call(self, method: str, path: str, *, auth: bool = True, **kwargs: Any) -> Any:
        headers = {"Authorization": f"Bearer {self.token}"} if auth else {}
        response = self.http.request(method, path, headers=headers, **kwargs)
        if response.status_code >= 400:
            # Status and message only: the body may hold a token.
            message = response.json().get("message") if response.content else ""
            raise AssertionError(f"{method} {path}: HTTP {response.status_code}: {message}")
        return response.json()

    def create_project(self, name: str) -> str:
        body = self._call(
            "POST", "/api/v1/projects", json={"projectName": name, "type": "secret-manager"}
        )
        return body["project"]["id"]

    def create_identity(self, project_id: str, role: str) -> Identity:
        name = f"hegemony-{role}-{uuid.uuid4().hex[:6]}"
        identity_id = self._call(
            "POST",
            "/api/v1/identities",
            json={"name": name, "organizationId": self.organization_id, "role": "no-access"},
        )["identity"]["id"]
        universal_auth = self._call(
            "POST",
            f"/api/v1/auth/universal-auth/identities/{identity_id}",
            json={"accessTokenTTL": 3600},
        )["identityUniversalAuth"]
        client_secret = self._call(
            "POST",
            f"/api/v1/auth/universal-auth/identities/{identity_id}/client-secrets",
            json={"description": "hegemony integration tests"},
        )["clientSecret"]
        if role:
            self._call(
                "POST",
                f"/api/v1/projects/{project_id}/memberships/identities/{identity_id}",
                json={"role": role},
            )
        return Identity(universal_auth["clientId"], client_secret)

    def folders(self, project_id: str, environment: str, path: str) -> dict[str, Any]:
        body = self._call(
            "GET",
            "/api/v2/folders",
            params={"projectId": project_id, "environment": environment, "path": path},
        )
        return {folder["name"]: folder for folder in body["folders"]}

    def create_folder(self, project_id: str, environment: str, path: str, name: str) -> None:
        self._call(
            "POST",
            "/api/v2/folders",
            json={"projectId": project_id, "environment": environment, "path": path, "name": name},
        )

    def raw_secrets(self, project_id: str, environment: str, path: str) -> dict[str, str]:
        body = self._call(
            "GET",
            "/api/v4/secrets",
            params={
                "projectId": project_id,
                "environment": environment,
                "secretPath": path,
                "expandSecretReferences": "false",
            },
        )
        return {secret["secretKey"]: secret["secretValue"] for secret in body["secrets"]}


def _local_site() -> Site:
    admin = Admin(LOCAL_ADDR)
    project_id = admin.create_project(f"hegemony-it-{uuid.uuid4().hex[:6]}")
    return Site(
        site_url=LOCAL_ADDR,
        project_id=project_id,
        environment="dev",
        writer=admin.create_identity(project_id, "member"),
        viewer=admin.create_identity(project_id, "viewer"),
        admin=admin,
    )


def _cloud_site() -> Site:
    return Site(
        site_url=CLOUD_URL,
        project_id=os.environ["HEGEMONY_IT_INFISICAL_PROJECT_ID"],
        environment=os.environ["HEGEMONY_IT_INFISICAL_ENVIRONMENT"],
        writer=Identity(
            os.environ["HEGEMONY_IT_INFISICAL_CLIENT_ID"],
            os.environ["HEGEMONY_IT_INFISICAL_CLIENT_SECRET"],
        ),
    )


def _is_stale_run(name: str) -> bool:
    """Whether ``name`` is the folder of a run that started long ago."""
    if not name.startswith(RUN_PREFIX):
        return False
    started, _, _ = name.removeprefix(RUN_PREFIX).partition("-")
    # A name without a start time is from before runs recorded one: stale too.
    return not started.isdigit() or time.time() - int(started) > STALE_AFTER_SECONDS


def _patiently(call: Callable[[], Any]) -> Any:
    """Run ``call``, waiting out Infisical Cloud's rate limit longer than the client does.

    The cleanup lists and deletes many secrets in a burst; the free cloud plan answers
    that with HTTP 429 after the client's own few retries. A test has passed by then,
    so the cleanup waits rather than fail the run.
    """
    from hegemony_secret_infisical import InfisicalError

    for wait in CLEANUP_RATE_LIMIT_WAITS:
        try:
            return call()
        except InfisicalError as exc:
            if exc.status != 429:
                raise
            time.sleep(wait)
    return call()


def _delete_tree(backend: Any, root: str, keep: Callable[[str], bool]) -> None:
    """Delete every secret under ``root``, except below top folders ``keep`` accepts."""
    pending = [root]
    while pending:
        path = pending.pop()
        for entry in _patiently(lambda path=path: backend.list(path)):
            name = entry.rstrip("/")
            if path == root and keep(name):
                continue
            child = f"{path}/{name}" if path else name
            if entry.endswith("/"):
                pending.append(child)
            else:
                _patiently(lambda child=child: backend.delete(child))


@pytest.fixture(scope="module")
def site() -> Site:
    return _local_site() if LOCAL_ADDR else _cloud_site()


@pytest.fixture(scope="module")
def backend(site: Site) -> Iterator[Any]:
    backend = _backend(site.config())
    if not LOCAL_ADDR:
        # The cloud project outlives a run: clear what runs that died left behind,
        # but not what another run still going (a developer's, say) is using.
        _delete_tree(backend, "", lambda name: not _is_stale_run(name))
    yield backend
    backend.close()


@pytest.fixture(scope="module")
def run_prefix(backend: Any) -> Iterator[str]:
    prefix = f"{RUN_PREFIX}{int(time.time())}-{uuid.uuid4().hex[:8]}"
    yield prefix
    _delete_tree(backend, "", lambda name: name != prefix)


@pytest.fixture
def area(run_prefix: str) -> str:
    """A folder no other test uses."""
    return f"{run_prefix}/{uuid.uuid4().hex[:6]}"


class TestInfisicalContract(SecretBackendContract):
    """Every UI flow, as folders of secrets under /hegemony-it.

    Infisical has no key-wrapping service, so Terraform state falls back to the
    platform's own key.
    """

    supports_data_key_wrapping = False


# --- Infisical-specific behaviour --------------------------------------------------


def test_folder_names_infisical_refuses_are_encoded(backend: Any, site: Site, area: str):
    backend.write(f"{area}/legacy store/router.example-2", {"password": "x"})

    assert backend.list(area) == ["legacy store/"]
    assert backend.list(f"{area}/legacy store") == ["router.example-2"]
    if site.admin is not None:
        folders = site.admin.folders(
            site.project_id, site.environment, f"{BASE_PATH}/{area}/x--legacy_20store"
        )
        assert "x--router_2eexample-2" in folders


@needs_local
def test_values_infisical_would_trim_are_wrapped_others_are_not(
    backend: Any, site: Site, area: str
):
    path = f"{area}/wrapped"
    backend.write(path, {"spaces": SPECIAL_VALUES["spaces"], "plain": "hunter2"})

    raw = site.admin.raw_secrets(site.project_id, site.environment, f"{BASE_PATH}/{path}")
    assert raw["plain"] == "hunter2"
    assert raw["spaces"] == 'hegemony-json:"  leading and trailing  "'
    assert backend.read(path) == {"spaces": "  leading and trailing  ", "plain": "hunter2"}


def test_secret_references_are_not_expanded(backend: Any, area: str):
    backend.write(f"{area}/refs", {"target": "expanded", "ref": "${target}"})
    assert backend.read(f"{area}/refs") == {"target": "expanded", "ref": "${target}"}


def test_read_does_not_include_secrets_of_sub_folders(backend: Any, area: str):
    backend.write(f"{area}/parent/child", {"password": "x"})
    assert backend.read(f"{area}/parent") is None
    assert backend.list(area) == ["parent/"]


def test_keys_infisical_would_change_are_refused(backend: Any, area: str):
    with pytest.raises(ValueError, match="':' or '/'"):
        backend.write(f"{area}/bad-key", {"a:b": "x"})
    assert backend.read(f"{area}/bad-key") is None


@needs_local
def test_delete_keeps_folders_people_made(backend: Any, site: Site, area: str):
    parent = f"{BASE_PATH}/{area}"
    backend.write(f"{area}/seed", {"password": "x"})
    site.admin.create_folder(site.project_id, site.environment, parent, "made-by-hand")
    backend.write(f"{area}/made-by-hand/inner", {"password": "x"})

    backend.delete(f"{area}/made-by-hand/inner")

    folders = site.admin.folders(site.project_id, site.environment, parent)
    assert "made-by-hand" in folders
    assert "inner" not in site.admin.folders(
        site.project_id, site.environment, f"{parent}/made-by-hand"
    )


@needs_local
def test_a_viewer_reads_but_cannot_write(backend: Any, site: Site, area: str):
    from hegemony_secret_infisical import InfisicalPermissionError

    path = f"{area}/viewer"
    backend.write(path, {"password": "x"})
    assert site.viewer is not None
    viewer = _backend(site.config(site.viewer))

    viewer.test()
    assert viewer.read(path) == {"password": "x"}
    with pytest.raises(InfisicalPermissionError):
        viewer.write(path, {"password": "changed"})
    assert backend.read(path) == {"password": "x"}


@needs_local
def test_an_identity_outside_the_project_fails_the_check(site: Site):
    from hegemony_secret_infisical import InfisicalError

    outsider = site.admin.create_identity(site.project_id, "")
    with pytest.raises(InfisicalError):
        _backend(site.config(outsider)).test()


def test_wrong_client_secret_fails_the_check_without_leaking_it(site: Site):
    from hegemony_secret_infisical import InfisicalAuthError

    wrong = Identity(site.writer.client_id, "not-the-client-secret-0000")
    with pytest.raises(InfisicalAuthError) as caught:
        _backend(site.config(wrong)).test()
    assert "not-the-client-secret-0000" not in str(caught.value)


def test_a_missing_environment_fails_the_check(site: Site):
    from hegemony_secret_infisical import InfisicalNotFoundError

    backend = _backend(site.config(environment="no-such-env"))
    with pytest.raises(InfisicalNotFoundError):
        backend.test()
    with pytest.raises(InfisicalNotFoundError):
        backend.read("anything")
