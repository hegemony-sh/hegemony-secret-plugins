# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Doppler plugin against an in-process fake of Doppler's REST API.

The fake answers the four endpoints the plugin uses the way Doppler documents
them, and is stricter where Doppler may be: it refuses names outside Classic
naming, references to secrets that do not exist and a change whose expected
value is stale. The shared contract suite runs against it too, so every Hegemony
UI flow is exercised on every change; api.doppler.com runs in the nightly
integration job.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from hegemony_secret_doppler import (
    DopplerAuthError,
    DopplerBackend,
    DopplerConfig,
    DopplerError,
    DopplerNotFoundError,
    DopplerPermissionError,
    DopplerRateLimitError,
    build_doppler_backend,
    register,
)
from hegemony_secret_doppler._client import DopplerClient, retry_after, scrub, server_message
from hegemony_secret_doppler._mapping import (
    decode_mapping,
    decode_name,
    encode_value,
    parse_name_prefix,
    secret_name,
)
from tests.integration.contract import SecretBackendContract

# Plainly fake tokens (CONTRIBUTING.md, "Test fixtures").
SERVICE_TOKEN = "dp.st.prd.not-a-real-token-0000"
ACCOUNT_TOKEN = "dp.sa.not-a-real-token-1111"
PROJECT = "netops"
CONFIG = "prd"
_CLASSIC = re.compile(r"[A-Z_][A-Z0-9_]*")
_REFERENCE = re.compile(r"\$\{([^}]*)\}")


class FakeDoppler:
    """Doppler's secrets endpoints for one config, in memory."""

    def __init__(self) -> None:
        self.secrets: dict[str, str] = {}
        self.read_only = False
        self.restricted: set[str] = set()
        self.rate_limited = 0
        self.retry_after = "2"
        # How a delete request fails: an HTTP status, after the secret is removed
        # by someone else first when vanish_on_delete is set.
        self.delete_status: int | None = None
        self.vanish_on_delete = False
        self.change_before_write: str | None = None
        self.requests: list[httpx.Request] = []

    def _error(self, status: int, message: str) -> httpx.Response:
        return httpx.Response(status, json={"messages": [message], "success": False})

    def _computed(self, value: str) -> str:
        return _REFERENCE.sub(lambda match: self.secrets.get(match.group(1), ""), value)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.rate_limited:
            self.rate_limited -= 1
            return httpx.Response(
                429, headers={"Retry-After": self.retry_after}, json={"messages": ["slow"]}
            )
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if token not in (SERVICE_TOKEN, ACCOUNT_TOKEN):
            return self._error(401, "Invalid Auth token")
        payload: dict[str, Any] = {}
        body: dict[str, list[str]] = {}
        if request.method == "POST":
            payload = json.loads(request.content)
            scope = {key: payload.get(key) for key in ("project", "config")}
        else:
            query = parse_qs(request.url.query.decode(), keep_blank_values=True)
            scope = {key: query.get(key, [None])[0] for key in ("project", "config")}
            body = query
        if token == ACCOUNT_TOKEN and None in scope.values():
            return self._error(400, "You must specify a project")
        if scope["project"] is not None and scope != {"project": PROJECT, "config": CONFIG}:
            return self._error(404, "Could not find requested config")
        path = request.url.path
        if request.method == "GET" and path == "/v3/configs/config/secrets/names":
            return httpx.Response(200, json={"names": list(self.secrets), "success": True})
        if request.method == "GET" and path == "/v3/configs/config/secrets":
            wanted = body.get("secrets", [""])[0].split(",") if "secrets" in body else None
            secrets = {
                name: {
                    "raw": None if name in self.restricted else value,
                    "computed": None if name in self.restricted else self._computed(value),
                    "note": "",
                }
                for name, value in self.secrets.items()
                if wanted is None or name in wanted
            }
            return httpx.Response(200, json={"secrets": secrets, "success": True})
        if self.read_only:
            return self._error(403, "This token does not have write access")
        if request.method == "POST" and path == "/v3/configs/config/secrets":
            if ("secrets" in payload) == ("change_requests" in payload):
                return self._error(400, "Specify either secrets or change_requests")
            if "secrets" in payload:
                return self._change(
                    [
                        {"name": name, "originalName": name, "value": value, "plain": True}
                        for name, value in payload["secrets"].items()
                    ]
                )
            return self._change(payload["change_requests"])
        if request.method == "DELETE" and path == "/v3/configs/config/secret":
            name = body["name"][0]
            if name not in self.secrets:
                return self._error(404, "Could not find requested secret")
            del self.secrets[name]
            # Doppler answers a delete with 204 and no body.
            return httpx.Response(204)
        return self._error(404, "no such endpoint")

    def _change(self, changes: list[dict[str, Any]]) -> httpx.Response:
        if self.change_before_write is not None:
            for name in self.secrets:
                self.secrets[name] = self.change_before_write
        for change in changes:
            name, value = change["name"], change["value"]
            if not _CLASSIC.fullmatch(name):
                return self._error(400, f"Invalid secret name {name}")
            original = change.get("originalName")
            # The real API refuses a change request without originalName as text
            # (null or left out included), whatever its documentation says.
            if not isinstance(original, str):
                return self._error(400, "OriginalName must be a string")
            if not change.get("plain") and (
                original not in self.secrets
                or ("originalValue" in change and self.secrets[original] != change["originalValue"])
            ):
                return self._error(400, "The secret changed since it was read")
            if change.get("shouldDelete"):
                if self.vanish_on_delete:
                    del self.secrets[name]
                if self.delete_status is not None:
                    return self._error(self.delete_status, "Could not delete the secret")
                del self.secrets[name]
                continue
            for reference in _REFERENCE.findall(value):
                if reference not in self.secrets:
                    return self._error(400, f"Invalid secret reference {reference}")
            self.secrets[name] = value
        return httpx.Response(200, json={"secrets": {}, "success": True})


@pytest.fixture
def fake() -> FakeDoppler:
    return FakeDoppler()


@pytest.fixture
def make_backend(fake: FakeDoppler) -> Iterator[Callable[..., DopplerBackend]]:
    made: list[DopplerBackend] = []

    def make(**overrides: Any) -> DopplerBackend:
        config = DopplerConfig.from_dict({"token": SERVICE_TOKEN, **overrides})
        client = DopplerClient(
            token=config.token,
            timeout=config.timeout,
            transport=httpx.MockTransport(fake.handler),
            sleep=lambda _seconds: None,
        )
        backend = DopplerBackend(config, client=client)
        made.append(backend)
        return backend

    yield make
    for backend in made:
        backend.close()


@pytest.fixture
def backend(make_backend: Callable[..., DopplerBackend]) -> DopplerBackend:
    return make_backend()


class FakeRegistry:
    api_version = 1

    def __init__(self) -> None:
        self.registered: dict[str, dict[str, Any]] = {}

    def register_backend_type(self, **kwargs: Any) -> None:
        self.registered[kwargs["backend_type"]] = kwargs


# --- registration and config ------------------------------------------------------


def test_register_adds_the_doppler_backend_type():
    registry = FakeRegistry()
    register(registry)

    entry = registry.registered["doppler"]
    assert entry["display_name"] == "Doppler"
    assert entry["config_schema"]["required"] == ["token"]
    assert entry["config_schema"]["properties"]["token"]["x_secret_ref"] is True


def test_factory_builds_without_a_request():
    backend = build_doppler_backend({"token": SERVICE_TOKEN})
    try:
        assert isinstance(backend, DopplerBackend)
    finally:
        backend.close()


def test_config_defaults_and_normalization():
    config = DopplerConfig.from_dict(
        {"token": f" {ACCOUNT_TOKEN} ", "project": " netops ", "config": "prd", "timeout": "5"}
    )
    assert config.token == ACCOUNT_TOKEN
    assert (config.project, config.config) == ("netops", "prd")
    assert config.name_prefix == "HEGEMONY"
    assert config.timeout == 5
    assert DopplerConfig.from_dict({"token": SERVICE_TOKEN, "project": ""}).project is None


def test_repr_holds_no_token(backend: DopplerBackend):
    assert SERVICE_TOKEN not in repr(DopplerConfig(token=SERVICE_TOKEN))
    assert SERVICE_TOKEN not in repr(backend)
    assert SERVICE_TOKEN not in repr(DopplerClient(token=SERVICE_TOKEN, timeout=1))


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"token": ""}, "missing token"),
        ({"token": "st.prd.abc"}, "not a Doppler token"),
        ({"token": "dp.st.has space"}, "not a Doppler token"),
        ({"project": "netops"}, "both project and config"),
        ({"config": "prd"}, "both project and config"),
        ({"project": "net ops", "config": "prd"}, "project name"),
        ({"project": 7, "config": "prd"}, "must be a string"),
        ({"name_prefix": "hegemony"}, "upper-case"),
        ({"name_prefix": "A__B"}, "upper-case"),
        ({"name_prefix": "DOPPLER_HEGEMONY"}, "must not start with DOPPLER"),
        ({"timeout": "soon"}, "non-numeric timeout"),
        ({"timeout": 0}, "at least 1"),
    ],
)
def test_bad_config_is_refused(overrides: dict[str, Any], message: str):
    with pytest.raises(ValueError, match=message) as excinfo:
        DopplerConfig.from_dict({"token": SERVICE_TOKEN, **overrides})
    assert "has space" not in str(excinfo.value)


def test_direct_config_is_checked_too():
    with pytest.raises(ValueError, match="both project and config"):
        DopplerConfig(token=SERVICE_TOKEN, project="netops")
    with pytest.raises(ValueError, match="upper-case"):
        DopplerConfig(token=SERVICE_TOKEN, name_prefix="x")


def test_prefix_default_and_custom():
    assert parse_name_prefix(None) == "HEGEMONY"
    assert parse_name_prefix(" NETOPS_HEGEMONY ") == "NETOPS_HEGEMONY"


# --- names and values -------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("orgs/acme/secrets/router-admin", "HEGEMONY__ORGS__ACME__SECRETS__ROUTER_HADMIN"),
        ("/lab_1/router.example-2/", "HEGEMONY__LAB_U1__ROUTER_DEXAMPLE_H2"),
        ("legacy store/Core", "HEGEMONY__LEGACY_SSTORE___CCORE"),
        ("žluť/🐎", "HEGEMONY___XC5_XBELU_XC5_XA5___XF0_X9F_X90_X8E"),
        ("a/_b", "HEGEMONY__A___UB"),
    ],
)
def test_secret_name_encodes_and_decodes(path: str, name: str):
    assert secret_name("HEGEMONY", path) == name
    assert _CLASSIC.fullmatch(name)
    assert decode_name("HEGEMONY", name) == path.strip("/")


@pytest.mark.parametrize(
    "path",
    ["", "/", "a//b", "a/./b", "a/../b", "a/\x00b", "a/ b", 7],
)
def test_malformed_paths_are_refused(path: Any):
    with pytest.raises(ValueError):
        secret_name("HEGEMONY", path)


@pytest.mark.parametrize(
    "name",
    [
        "DATABASE_URL",  # outside the prefix
        "OTHER__A",
        "HEGEMONY__",  # no path
        "HEGEMONY__A_",  # escape cut short
        "HEGEMONY__A_Q",  # unknown escape
        "HEGEMONY__A_CA_X",  # hex cut short
        "HEGEMONY___X41",  # "A" written as hex, not "_CA"
        "HEGEMONY___XC5",  # half a UTF-8 character
        "HEGEMONY__A____B",  # empty segment
        "HEGEMONY___D",  # a "." segment
        "HEGEMONY___X00",  # a control character
    ],
)
def test_names_that_hold_no_path(name: str):
    assert decode_name("HEGEMONY", name) is None


def test_encode_value_is_sorted_json_with_dollars_escaped():
    encoded = encode_value({"b": "${OTHER}", "a": " x\n"})

    assert encoded == '{"a":" x\\n","b":"\\u0024{OTHER}"}'
    assert decode_mapping(encoded) == {"a": " x\n", "b": "${OTHER}"}


def test_encode_value_refuses_bad_keys():
    with pytest.raises(ValueError, match="non-empty strings"):
        encode_value({"": "x"})


@pytest.mark.parametrize("raw", [None, "plain", "[1]", '{"a": 1}', '{"a": {"b": "c"}}', "{bad"])
def test_values_hegemony_does_not_write(raw: Any):
    assert decode_mapping(raw) is None


# --- the client -------------------------------------------------------------------


def test_server_message_and_scrub():
    response = httpx.Response(400, json={"messages": ["one", "two"], "success": False})
    assert server_message(response) == "one; two"
    assert server_message(httpx.Response(400, content=b"<html>")) == "no JSON error body"
    assert scrub("token dp.st.x leaked " + "y" * 400, ["dp.st.x"]).startswith("token *** leaked")
    assert len(scrub("y" * 400, [])) == 300


def test_retry_after_is_bounded():
    assert retry_after(httpx.Response(429, headers={"Retry-After": "3"})) == 3.0
    assert retry_after(httpx.Response(429, headers={"Retry-After": "0.1"})) == 0.5
    assert retry_after(httpx.Response(429, headers={"Retry-After": "nan"})) == 1.0
    assert retry_after(httpx.Response(429)) == 1.0
    huge_year = "Wed, 21 Oct 9999999999 07:28:00 GMT"
    assert retry_after(httpx.Response(429, headers={"Retry-After": huge_year})) == 1.0
    # Longer than a call should block: no shortened wait, the caller gives up.
    assert retry_after(httpx.Response(429, headers={"Retry-After": "120"})) is None


def test_retry_after_may_be_a_date():
    def asked(seconds: int) -> float | None:
        when = format_datetime(datetime.now(UTC) + timedelta(seconds=seconds), usegmt=True)
        return retry_after(httpx.Response(429, headers={"Retry-After": when}))

    wait = asked(8)
    assert wait is not None and 5 < wait <= 8
    assert asked(-60) == 0.5
    assert asked(120) is None


def test_a_long_rate_limit_wait_is_not_cut_short(fake: FakeDoppler):
    waits: list[float] = []
    client = DopplerClient(
        token=SERVICE_TOKEN,
        timeout=1,
        transport=httpx.MockTransport(fake.handler),
        sleep=waits.append,
    )
    fake.rate_limited = 10
    fake.retry_after = "120"

    with pytest.raises(DopplerRateLimitError):
        client.request("GET", "/v3/configs/config/secrets/names", what="list secrets")
    assert waits == []
    assert len(fake.requests) == 1


def test_redirects_are_not_followed():
    client = DopplerClient(
        token=SERVICE_TOKEN,
        timeout=1,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(302, headers={"Location": "https://elsewhere"})
        ),
    )
    with pytest.raises(DopplerError, match="redirect"):
        client.request("GET", "/v3/me", what="test")


def test_a_success_without_a_body_is_an_empty_object():
    client = DopplerClient(
        token=SERVICE_TOKEN,
        timeout=1,
        transport=httpx.MockTransport(lambda _request: httpx.Response(204)),
    )
    assert client.request("DELETE", "/v3/configs/config/secret", what="delete a secret") == {}


def test_network_errors_never_quote_the_token():
    def fail(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"boom {SERVICE_TOKEN}")

    client = DopplerClient(token=SERVICE_TOKEN, timeout=1, transport=httpx.MockTransport(fail))
    with pytest.raises(DopplerError, match="Cannot reach Doppler") as excinfo:
        client.request("GET", "/v3/me", what="test")
    assert SERVICE_TOKEN not in str(excinfo.value)


# --- the backend ------------------------------------------------------------------


def test_write_then_read(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("orgs/acme/secrets/db", {"username": "admin", "password": "hunter2"})

    assert fake.secrets == {
        "HEGEMONY__ORGS__ACME__SECRETS__DB": '{"password":"hunter2","username":"admin"}'
    }
    assert backend.read("orgs/acme/secrets/db") == {"username": "admin", "password": "hunter2"}


def test_a_service_token_sends_no_project_or_config(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"k": "v"})
    backend.read("a")

    for request in fake.requests:
        assert b"project" not in request.url.query
        assert b"project" not in request.content


def test_project_and_config_go_with_every_request(make_backend, fake: FakeDoppler):
    backend = make_backend(token=ACCOUNT_TOKEN, project=PROJECT, config=CONFIG)
    backend.write("a", {"k": "v"})
    backend.delete("a")

    assert backend.read("a") is None
    assert backend.list() == []
    backend.test()


def test_an_update_names_the_value_it_replaces(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"k": "1"})
    backend.write("a", {"k": "2"})

    change = json.loads(fake.requests[-1].content)["change_requests"][0]
    assert change == {
        "name": "HEGEMONY__A",
        "value": '{"k":"2"}',
        "originalName": "HEGEMONY__A",
        "originalValue": '{"k":"1"}',
    }


def test_a_new_secret_is_created_in_the_plain_form(backend: DopplerBackend, fake: FakeDoppler):
    """Doppler refuses a change request whose originalName is not text."""
    backend.write("a", {"k": "1"})

    body = json.loads(fake.requests[-1].content)
    assert "change_requests" not in body
    assert body["secrets"] == {"HEGEMONY__A": '{"k":"1"}'}
    assert backend.read("a") == {"k": "1"}


def test_an_unchanged_write_sends_nothing(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"k": "1"})
    sent = len(fake.requests)

    backend.write("a", {"k": "1"})

    assert [r.method for r in fake.requests[sent:]] == ["GET"]


def test_a_secret_changed_in_between_is_not_overwritten(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"k": "1"})
    fake.change_before_write = '{"k":"theirs"}'

    with pytest.raises(DopplerError, match="changed since it was read"):
        backend.write("a", {"k": "2"})
    assert fake.secrets["HEGEMONY__A"] == '{"k":"theirs"}'


def test_a_value_with_a_reference_stays_literal(backend: DopplerBackend, fake: FakeDoppler):
    fake.secrets["OTHER"] = "resolved"

    backend.write("a", {"k": "${OTHER} and ${MISSING}"})

    assert backend.read("a") == {"k": "${OTHER} and ${MISSING}"}


def test_a_secret_made_in_doppler_reads_as_one_resolved_field(
    backend: DopplerBackend, fake: FakeDoppler
):
    fake.secrets["HOST"] = "core-1"
    fake.secrets["HEGEMONY__LEGACY"] = "ssh://${HOST}"

    assert backend.read("legacy") == {"value": "ssh://core-1"}


def test_a_secret_made_in_doppler_is_never_overwritten_or_deleted(
    backend: DopplerBackend, fake: FakeDoppler
):
    fake.secrets["HEGEMONY__LEGACY"] = "plain"

    with pytest.raises(ValueError, match="refusing to overwrite"):
        backend.write("legacy", {"k": "v"})
    with pytest.raises(ValueError, match="refusing to delete"):
        backend.delete("legacy")
    assert fake.secrets["HEGEMONY__LEGACY"] == "plain"


def test_a_value_the_token_cannot_read_is_never_changed(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("hidden", {"k": "v"})
    fake.restricted.add("HEGEMONY__HIDDEN")

    with pytest.raises(DopplerError, match="restricted"):
        backend.write("hidden", {"k": "w"})
    with pytest.raises(DopplerError, match="restricted"):
        backend.delete("hidden")
    assert fake.secrets["HEGEMONY__HIDDEN"] == '{"k":"v"}'


def test_a_failed_delete_of_a_secret_still_there_is_an_error(
    backend: DopplerBackend, fake: FakeDoppler
):
    backend.write("a", {"k": "v"})
    fake.delete_status = 404

    with pytest.raises(DopplerNotFoundError, match="does not exist, or the token cannot see it"):
        backend.delete("a")
    assert "HEGEMONY__A" in fake.secrets


def test_a_failed_delete_of_a_secret_already_gone_is_success(
    backend: DopplerBackend, fake: FakeDoppler
):
    backend.write("a", {"k": "v"})
    fake.delete_status = 400
    fake.vanish_on_delete = True

    backend.delete("a")

    assert fake.secrets == {}


def test_a_restricted_value_is_an_error(backend: DopplerBackend, fake: FakeDoppler):
    fake.secrets["HEGEMONY__HIDDEN"] = "x"
    fake.restricted.add("HEGEMONY__HIDDEN")

    with pytest.raises(DopplerError, match="restricted"):
        backend.read("hidden")


def test_delete_of_a_missing_secret_is_not_an_error(backend: DopplerBackend, fake: FakeDoppler):
    backend.delete("never-written")

    assert fake.secrets == {}


def test_delete_names_the_value_it_removes(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"k": "v"})

    backend.delete("a")

    assert fake.secrets == {}
    change = json.loads(fake.requests[-1].content)["change_requests"][0]
    assert change["shouldDelete"] is True
    assert change["originalValue"] == '{"k":"v"}'


def test_a_value_saved_after_the_check_is_not_deleted(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"k": "v"})
    # A person types a plain value between the plugin's read and its delete.
    fake.change_before_write = "typed by hand"

    with pytest.raises(DopplerError, match="changed since it was read"):
        backend.delete("a")
    assert fake.secrets["HEGEMONY__A"] == "typed by hand"


def test_list_shows_only_hegemony_names_under_the_prefix(make_backend, fake: FakeDoppler):
    backend = make_backend(name_prefix="NETOPS")
    backend.write("orgs/acme/db", {"v": "1"})
    backend.write("orgs/acme/lab/r1", {"v": "2"})
    backend.write("shared", {"v": "3"})
    fake.secrets.update({"DATABASE_URL": "x", "HEGEMONY__OTHER": "{}", "NETOPS___X41": "{}"})

    assert backend.list() == ["orgs/", "shared"]
    assert backend.list("orgs/acme") == ["lab/", "db"]
    assert backend.list("orgs/nobody") == []
    assert backend.list("a//b") == []


def test_the_name_prefix_keeps_backends_apart(make_backend):
    first, second = make_backend(), make_backend(name_prefix="OTHER")
    first.write("a", {"k": "first"})

    assert second.read("a") is None
    assert second.list() == []


def test_a_read_only_token_cannot_write(backend: DopplerBackend, fake: FakeDoppler):
    fake.read_only = True

    with pytest.raises(DopplerPermissionError, match="may not change secrets"):
        backend.write("a", {"k": "hunter2"})


def test_a_wrong_token_is_refused_without_quoting_it(fake: FakeDoppler):
    config = DopplerConfig(token="dp.st.wrong-not-a-real-token")
    client = DopplerClient(
        token=config.token, timeout=1, transport=httpx.MockTransport(fake.handler)
    )
    backend = DopplerBackend(config, client=client)

    with pytest.raises(DopplerAuthError, match="refused the token") as excinfo:
        backend.test()
    assert config.token not in str(excinfo.value)


def test_a_missing_config_names_where_it_looked(make_backend):
    backend = make_backend(token=ACCOUNT_TOKEN, project=PROJECT, config="stg")

    with pytest.raises(DopplerNotFoundError, match="config 'stg' of project 'netops'"):
        backend.test()
    with pytest.raises(DopplerNotFoundError, match="does not exist"):
        backend.write("a", {"k": "v"})


def test_a_rate_limit_is_waited_out(make_backend, fake: FakeDoppler):
    waits: list[float] = []
    config = DopplerConfig(token=SERVICE_TOKEN)
    client = DopplerClient(
        token=SERVICE_TOKEN,
        timeout=1,
        transport=httpx.MockTransport(fake.handler),
        sleep=waits.append,
    )
    backend = DopplerBackend(config, client=client)
    fake.rate_limited = 2

    backend.write("a", {"k": "v"})

    assert waits == [2.0, 2.0]
    fake.rate_limited = 10
    with pytest.raises(DopplerRateLimitError):
        backend.read("a")


def test_errors_never_quote_values(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"k": "hunter2"})
    fake.change_before_write = '{"k":"hunter3"}'

    def echo(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(400, json={"messages": [request.content.decode()]})
        return fake.handler(request)

    backend._client._http._transport = httpx.MockTransport(echo)  # noqa: SLF001
    with pytest.raises(DopplerError) as excinfo:
        backend.write("a", {"k": "rotated"})
    assert "rotated" not in str(excinfo.value)
    assert "hunter2" not in str(excinfo.value)


def test_errors_never_quote_a_single_field(backend: DopplerBackend, fake: FakeDoppler):
    backend.write("a", {"user": "admin-old", "password": "hunter2"})

    def echo(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            # A server message that quotes fields one by one, old and new, one of
            # them as the plugin escapes it.
            return httpx.Response(
                400, json={"messages": ["bad hunter2, rotated, admin-old, \\u0024{x}y"]}
            )
        return fake.handler(request)

    backend._client._http._transport = httpx.MockTransport(echo)  # noqa: SLF001
    with pytest.raises(DopplerError) as excinfo:
        backend.write("a", {"user": "admin-new", "password": "rotated", "t": "${x}y"})
    message = str(excinfo.value)
    for value in ("hunter2", "rotated", "admin-old", "{x}y"):
        assert value not in message
    with pytest.raises(DopplerError) as excinfo:
        backend.delete("a")
    assert "hunter2" not in str(excinfo.value)


# --- the shared contract, against the fake ----------------------------------------


class TestDopplerContractWithFake(SecretBackendContract):
    """Every Hegemony UI flow, through the fake API."""

    supports_data_key_wrapping = False

    @pytest.fixture
    def area(self) -> str:
        return f"contract-{os.getpid()}"
