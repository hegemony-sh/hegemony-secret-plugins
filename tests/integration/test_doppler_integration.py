# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Doppler plugin against api.doppler.com.

Doppler has no server to run here. The tests use a config made for them, in a
project that holds only test data, with a Read/Write service token for that
config (the free Developer plan is enough). Every secret they write is named
under the prefix ``HEGEMONY_IT``; nothing else in the config is touched.

- ``HEGEMONY_IT_DOPPLER_TOKEN``: the service token
- ``HEGEMONY_IT_DOPPLER_PROJECT`` and ``HEGEMONY_IT_DOPPLER_CONFIG`` (optional):
  needed only with a token that is not a service token
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from tests.integration.contract import SecretBackendContract

TOKEN = os.environ.get("HEGEMONY_IT_DOPPLER_TOKEN", "")
PROJECT = os.environ.get("HEGEMONY_IT_DOPPLER_PROJECT", "")
CONFIG = os.environ.get("HEGEMONY_IT_DOPPLER_CONFIG", "")
PREFIX = "HEGEMONY_IT"
RUN_PREFIX = "run-"
# A run's folder is named RUN_PREFIX + start time + random part. One older than
# this is a run that died before its cleanup; a younger one may still run.
STALE_AFTER_SECONDS = 6 * 3600

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not TOKEN,
        reason="needs a Doppler service token for a test config: set HEGEMONY_IT_DOPPLER_TOKEN",
    ),
]


def _config(**overrides: Any) -> dict[str, Any]:
    config: dict[str, Any] = {
        "token": TOKEN,
        "project": PROJECT,
        "config": CONFIG,
        "name_prefix": PREFIX,
        "timeout": 60,
    }
    config.update(overrides)
    return config


def _backend(**overrides: Any) -> Any:
    from hegemony_secret_doppler import DopplerBackend, DopplerConfig

    return DopplerBackend(DopplerConfig.from_dict(_config(**overrides)))


def _scope() -> dict[str, str]:
    return {"project": PROJECT, "config": CONFIG} if PROJECT else {}


def _api(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
    """A request the plugin itself would not send (a person's secret, a raw delete)."""
    from hegemony_secret_doppler._client import DopplerClient

    client = DopplerClient(token=TOKEN, timeout=60)
    try:
        return client.request(method, path, what="test setup", **kwargs)
    finally:
        client.close()


def _raw_set(name: str, value: str) -> None:
    """Set a secret the way a person would, with any value."""
    _api(
        "POST",
        "/v3/configs/config/secrets",
        json={**_scope(), "change_requests": [{"name": name, "value": value}]},
        sent_values=[value],
    )


def _raw_delete(name: str) -> None:
    _api("DELETE", "/v3/configs/config/secret", params={**_scope(), "name": name})


def _is_stale_run(name: str) -> bool:
    """Whether ``name`` is the folder of a run that started long ago."""
    if not name.startswith(RUN_PREFIX):
        return False
    started, _, _ = name.removeprefix(RUN_PREFIX).partition("-")
    return not started.isdigit() or time.time() - int(started) > STALE_AFTER_SECONDS


def _delete_runs(select: Callable[[str], bool]) -> None:
    """Delete, without the backend's checks, every test secret of the runs ``select`` accepts.

    The backend refuses the plain-valued secrets some tests make on purpose: a run
    killed before its own cleanup leaves them behind.
    """
    from hegemony_secret_doppler._mapping import decode_name

    names = _api(
        "GET",
        "/v3/configs/config/secrets/names",
        params={**_scope(), "include_managed_secrets": "false"},
    )["names"]
    for name in names:
        path = decode_name(PREFIX, name)
        if path is not None and select(path.split("/", 1)[0]):
            _raw_delete(name)


@pytest.fixture(scope="module")
def backend() -> Iterator[Any]:
    backend = _backend()
    # The config outlives a run: clear what runs that died left behind, but not
    # what another run still going (a developer's, say) is using.
    _delete_runs(_is_stale_run)
    yield backend
    backend.close()


@pytest.fixture(scope="module")
def run_prefix(backend: Any) -> Iterator[str]:
    prefix = f"{RUN_PREFIX}{int(time.time())}-{uuid.uuid4().hex[:8]}"
    yield prefix
    _delete_runs(lambda name: name == prefix)


@pytest.fixture
def area(run_prefix: str) -> str:
    """A folder no other test uses."""
    return f"{run_prefix}/{uuid.uuid4().hex[:6]}"


class TestDopplerContract(SecretBackendContract):
    """Every UI flow, as secrets of one config named under HEGEMONY_IT.

    Doppler has no key-wrapping service, so Terraform state falls back to the
    platform's own key.
    """

    supports_data_key_wrapping = False


# --- Doppler-specific behaviour -----------------------------------------------------


def test_a_secret_made_in_doppler_reads_resolved_and_is_not_overwritten(backend: Any, area: str):
    from hegemony_secret_doppler._mapping import secret_name

    target = secret_name(PREFIX, f"{area}/target")
    by_hand = secret_name(PREFIX, f"{area}/by-hand")
    _raw_set(target, "core-1")
    _raw_set(by_hand, "ssh://${" + target + "}")
    try:
        assert backend.read(f"{area}/by-hand") == {"value": "ssh://core-1"}
        with pytest.raises(ValueError, match="refusing to overwrite"):
            backend.write(f"{area}/by-hand", {"value": "changed"})
        with pytest.raises(ValueError, match="refusing to delete"):
            backend.delete(f"{area}/by-hand")
    finally:
        _raw_delete(by_hand)
        _raw_delete(target)


def test_a_reference_in_a_value_stays_literal(backend: Any, area: str):
    path = f"{area}/literal"
    backend.write(path, {"template": "${NOT_A_SECRET} and ${x}"})

    assert backend.read(path) == {"template": "${NOT_A_SECRET} and ${x}"}


def test_a_stale_update_is_refused(backend: Any, area: str):
    """Doppler keeps a change that names a value the secret no longer has from landing."""
    from hegemony_secret_doppler import DopplerError
    from hegemony_secret_doppler._mapping import secret_name

    path = f"{area}/stale"
    name = secret_name(PREFIX, path)
    backend.write(path, {"k": "1"})
    backend.write(path, {"k": "2"})

    def change(original: str) -> dict[str, Any]:
        return _api(
            "POST",
            "/v3/configs/config/secrets",
            json={
                **_scope(),
                "change_requests": [
                    {
                        "name": name,
                        "originalName": name,
                        "originalValue": original,
                        "value": '{"k":"3"}',
                    }
                ],
            },
        )

    with pytest.raises(DopplerError) as caught:
        change('{"k":"1"}')
    # A refusal of the request itself, not a transport, auth, rate-limit or
    # server failure that would pass the check for the wrong reason.
    status = caught.value.status
    assert status is not None and 400 <= status < 500, status
    assert status not in (401, 403, 404, 429), status
    assert backend.read(path) == {"k": "2"}

    # Control: the same request naming the current value lands, so the refusal
    # above came from the stale originalValue and not from the payload's shape.
    change('{"k":"2"}')
    assert backend.read(path) == {"k": "3"}


def test_a_wrong_token_fails_the_check_without_leaking_it():
    from hegemony_secret_doppler import DopplerAuthError

    wrong = "dp.st.not-a-real-token-0000000000000000"
    backend = _backend(token=wrong)
    with pytest.raises(DopplerAuthError) as caught:
        backend.test()
    assert wrong not in str(caught.value)
    backend.close()
