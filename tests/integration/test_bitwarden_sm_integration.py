# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Bitwarden Secrets Manager plugin against bitwarden.com, through the real ``bws``.

There is no server to run here: Secrets Manager on a self-hosted Bitwarden server
needs an Enterprise licence, and Vaultwarden does not implement it. The tests use
a machine account made for them, with read and write access to one project that
holds only test data. Everything is written under the key prefix ``hegemony-it/``;
nothing else in the project is touched.

- ``HEGEMONY_IT_BWS_ACCESS_TOKEN``: the machine account's access token
- ``HEGEMONY_IT_BWS_PROJECT_ID``: the project's id
- ``HEGEMONY_IT_BWS_SERVER_URL`` (optional): default ``https://vault.bitwarden.com``
- ``HEGEMONY_IT_BWS_PATH`` (optional): the ``bws`` executable, default ``bws``
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from tests.integration.contract import SecretBackendContract

TOKEN = os.environ.get("HEGEMONY_IT_BWS_ACCESS_TOKEN", "")
PROJECT_ID = os.environ.get("HEGEMONY_IT_BWS_PROJECT_ID", "")
SERVER_URL = os.environ.get("HEGEMONY_IT_BWS_SERVER_URL", "") or "https://vault.bitwarden.com"
BWS_PATH = os.environ.get("HEGEMONY_IT_BWS_PATH", "") or "bws"
BASE_PATH = "hegemony-it"
RUN_PREFIX = "run-"
# A run's folder is named RUN_PREFIX + start time + random part. One older than
# this is a run that died before its cleanup; a younger one may still run.
STALE_AFTER_SECONDS = 6 * 3600

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (TOKEN and PROJECT_ID),
        reason="needs a Secrets Manager machine account: set HEGEMONY_IT_BWS_ACCESS_TOKEN "
        "and HEGEMONY_IT_BWS_PROJECT_ID",
    ),
]


def _config(**overrides: Any) -> dict[str, Any]:
    config: dict[str, Any] = {
        "access_token": TOKEN,
        "project_id": PROJECT_ID,
        "server_url": SERVER_URL,
        "base_path": BASE_PATH,
        "bws_path": BWS_PATH,
        "timeout": 60,
    }
    config.update(overrides)
    return config


def _backend(**overrides: Any) -> Any:
    from hegemony_secret_bitwarden_sm import BitwardenSmBackend, BitwardenSmConfig

    return BitwardenSmBackend(BitwardenSmConfig.from_dict(_config(**overrides)))


def _cli() -> Any:
    """The plugin's own runner, for secrets the plugin itself would not write."""
    from hegemony_secret_bitwarden_sm._bws import Bws

    return Bws(bws_path=BWS_PATH, server_url=SERVER_URL, access_token=TOKEN, timeout=60)


def _is_stale_run(name: str) -> bool:
    """Whether ``name`` is the folder of a run that started long ago."""
    if not name.startswith(RUN_PREFIX):
        return False
    started, _, _ = name.removeprefix(RUN_PREFIX).partition("-")
    return not started.isdigit() or time.time() - int(started) > STALE_AFTER_SECONDS


def _run_of(key: str) -> str | None:
    """The run folder a test secret's key belongs to, or None for any other secret."""
    for prefix in (f"{BASE_PATH}/", f"-{BASE_PATH}-dash-"):
        if key.startswith(prefix):
            run = key.removeprefix(prefix).split("/", 1)[0]
            return run if run.startswith(RUN_PREFIX) else None
    return None


def _delete_runs(select: Callable[[str], bool]) -> None:
    """Delete, by id, every test secret of the runs ``select`` accepts.

    By id and not through the backend, which refuses the unmanaged and duplicate
    secrets some tests make on purpose: a run killed before its own cleanup leaves
    them behind, and they would otherwise block every later run.
    """
    listed = _cli().run(["secret", "list", PROJECT_ID], name="secret list")
    ids = [
        entry["id"]
        for entry in listed
        if (run := _run_of(entry.get("key", ""))) is not None and select(run)
    ]
    for start in range(0, len(ids), 100):
        _raw_delete(*ids[start : start + 100])


@pytest.fixture(scope="module")
def backend() -> Iterator[Any]:
    backend = _backend()
    # The project outlives a run: clear what runs that died left behind, but not
    # what another run still going (a developer's, say) is using.
    _delete_runs(_is_stale_run)
    yield backend
    backend.close()


@pytest.fixture(scope="module")
def run_prefix(backend: Any) -> Iterator[str]:
    prefix = f"{RUN_PREFIX}{int(time.time())}-{uuid.uuid4().hex[:8]}"
    yield prefix
    _delete_runs(lambda name: name.startswith(prefix))


@pytest.fixture
def area(run_prefix: str) -> str:
    """A folder no other test uses."""
    return f"{run_prefix}/{uuid.uuid4().hex[:6]}"


class TestBitwardenSmContract(SecretBackendContract):
    """Every UI flow, as secrets of one project under hegemony-it/.

    Secrets Manager has no key-wrapping service, so Terraform state falls back to
    the platform's own key.
    """

    supports_data_key_wrapping = False


# --- Secrets Manager-specific behaviour -------------------------------------------


def _raw_create(key: str, value: str) -> str:
    """Create a secret the way a person would, without Hegemony's note; return its id."""
    created = _cli().run(
        ["secret", "create", "--", key, value, PROJECT_ID], name="secret create", sensitive=(value,)
    )
    return created["id"]


def _raw_delete(*secret_ids: str) -> None:
    _cli().run(["secret", "delete", *secret_ids], name="secret delete", parse=False)


def test_a_secret_made_in_bitwarden_reads_as_one_value_and_is_not_overwritten(
    backend: Any, area: str
):
    secret_id = _raw_create(f"{BASE_PATH}/{area}/by-hand", "  made by hand  ")
    try:
        assert backend.read(f"{area}/by-hand") == {"value": "  made by hand  "}
        with pytest.raises(ValueError, match="not written by Hegemony"):
            backend.write(f"{area}/by-hand", {"value": "changed"})
        with pytest.raises(ValueError, match="not written by Hegemony"):
            backend.delete(f"{area}/by-hand")
    finally:
        _raw_delete(secret_id)


def test_duplicate_keys_are_refused(backend: Any, area: str):
    key = f"{BASE_PATH}/{area}/twice"
    ids = [_raw_create(key, "one"), _raw_create(key, "two")]
    try:
        with pytest.raises(ValueError, match="2 secrets with the key"):
            backend.read(f"{area}/twice")
        with pytest.raises(ValueError, match="2 secrets with the key"):
            backend.write(f"{area}/twice", {"value": "three"})
    finally:
        _raw_delete(*ids)


def test_a_key_that_starts_with_a_dash(backend: Any, area: str):
    other = _backend(base_path="")
    path = f"-{BASE_PATH}-dash-{area.replace('/', '-')}"
    try:
        other.write(path, {"password": "x"})
        assert other.read(path) == {"password": "x"}
    finally:
        other.delete(path)
        other.close()


def test_a_wrong_token_fails_the_check_without_leaking_it():
    from hegemony_secret_bitwarden_sm import BitwardenSmAuthError

    head, _, _ = TOKEN.partition(":")
    version, token_id, _ = head.split(".", 2)
    wrong = f"{version}.{token_id}.not-the-client-secret-0000:AAAAAAAAAAAAAAAAAAAAAA=="
    backend = _backend(access_token=wrong)
    with pytest.raises(BitwardenSmAuthError) as caught:
        backend.test()
    assert "not-the-client-secret-0000" not in str(caught.value)
    backend.close()


def test_an_unknown_project_fails_the_check():
    from hegemony_secret_bitwarden_sm import BitwardenSmNotFoundError

    backend = _backend(project_id=str(uuid.uuid4()))
    with pytest.raises(BitwardenSmNotFoundError):
        backend.test()
    backend.close()
