# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Bitwarden Secrets Manager plugin against a fake ``bws`` (``tests/fake_bws.py``).

The fake runs as a real executable, so these tests cover how the plugin starts the
CLI (arguments, environment, config file, timeout) as well as the mapping. The
shared contract suite runs against it too, so every Hegemony UI flow is exercised
on every change; the real ``bws`` and bitwarden.com run in the nightly
integration job.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tomllib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from hegemony_secret_bitwarden_sm import (
    BitwardenSmAuthError,
    BitwardenSmBackend,
    BitwardenSmConfig,
    BitwardenSmError,
    BitwardenSmNotFoundError,
    BitwardenSmPermissionError,
    BitwardenSmRateLimitError,
    build_bitwarden_sm_backend,
    register,
)
from hegemony_secret_bitwarden_sm._bws import (
    _toml_string,
    classify,
    error_message,
    parse_version,
    retry_after,
    scrub,
)
from hegemony_secret_bitwarden_sm._mapping import (
    MANAGED_NOTE,
    NOTE,
    decode_value,
    encode_value,
    parse_base_path,
    relative_key,
    secret_key,
)
from tests import fake_bws
from tests.integration.contract import SecretBackendContract

FAKE = Path(fake_bws.__file__)

CONFIG: dict[str, Any] = {
    "access_token": fake_bws.TOKEN,
    "project_id": fake_bws.PROJECT_ID,
}


class FakeBws:
    """A fake ``bws`` on disk and its state file."""

    def __init__(self, directory: Path) -> None:
        self.state_path = fake_bws.make_state(directory / "state.json")
        self.path = directory / "bws"
        self.path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" "$@"\n')
        self.path.chmod(self.path.stat().st_mode | stat.S_IXUSR)

    @property
    def state(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text())

    def update(self, **changes: Any) -> None:
        state = self.state
        state.update(changes)
        self.state_path.write_text(json.dumps(state))

    @property
    def calls(self) -> list[dict[str, Any]]:
        return self.state["calls"]

    @property
    def secrets(self) -> list[dict[str, Any]]:
        return self.state["secrets"]

    def add_secret(self, key: str, value: str, note: str = "", project_id: str = "") -> str:
        secret_id = f"99999999-0000-4000-8000-{len(self.secrets):012d}"
        secrets = self.secrets
        secrets.append(
            {
                "id": secret_id,
                "organizationId": fake_bws.ORGANIZATION_ID,
                "projectId": project_id or fake_bws.PROJECT_ID,
                "key": key,
                "value": value,
                "note": note,
                "creationDate": "2026-01-01T00:00:00Z",
                "revisionDate": "2026-01-01T00:00:00Z",
            }
        )
        self.update(secrets=secrets)
        return secret_id


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeBws:
    monkeypatch.setenv("HEGEMONY_FAKE_BWS_STATE", str(tmp_path / "state.json"))
    return FakeBws(tmp_path)


@pytest.fixture
def make_backend(fake: FakeBws) -> Iterator[Callable[..., BitwardenSmBackend]]:
    made: list[BitwardenSmBackend] = []

    def make(**overrides: Any) -> BitwardenSmBackend:
        config = {**CONFIG, "bws_path": str(fake.path), **overrides}
        backend = BitwardenSmBackend(BitwardenSmConfig.from_dict(config))
        made.append(backend)
        return backend

    yield make
    for backend in made:
        backend.close()


@pytest.fixture
def backend(make_backend: Callable[..., BitwardenSmBackend]) -> BitwardenSmBackend:
    return make_backend()


# --- registration and configuration ------------------------------------------------


class FakeRegistry:
    api_version = 1

    def __init__(self) -> None:
        self.registered: dict[str, dict[str, Any]] = {}

    def register_backend_type(self, **kwargs: Any) -> None:
        self.registered[kwargs["backend_type"]] = kwargs


def test_register_adds_the_bitwarden_sm_backend_type():
    registry = FakeRegistry()
    register(registry)
    info = registry.registered["bitwarden_sm"]
    assert info["factory"] is build_bitwarden_sm_backend
    schema = info["config_schema"]
    assert schema["required"] == ["access_token", "project_id"]
    secret_refs = {k for k, v in schema["properties"].items() if v.get("x_secret_ref")}
    assert secret_refs == {"access_token"}
    assert schema["properties"]["server_url"]["default"] == "https://vault.bitwarden.com"


def test_factory_builds_without_running_the_cli():
    backend = build_bitwarden_sm_backend({**CONFIG, "bws_path": "/nonexistent/bws"})
    assert isinstance(backend, BitwardenSmBackend)
    backend.close()


def test_config_defaults_and_normalization():
    config = BitwardenSmConfig.from_dict(
        {
            **CONFIG,
            "project_id": fake_bws.PROJECT_ID.upper(),
            "server_url": " https://vault.bitwarden.eu/ ",
            "base_path": "/hegemony/prod/",
            "timeout": "12",
        }
    )
    assert config.project_id == fake_bws.PROJECT_ID
    assert config.server_url == "https://vault.bitwarden.eu"
    assert config.base_path == "hegemony/prod"
    assert config.timeout == 12
    assert config.bws_path == "bws"
    default = BitwardenSmConfig.from_dict(CONFIG)
    assert default.server_url == "https://vault.bitwarden.com"
    assert default.base_path == ""
    assert default.timeout == 30


def test_repr_holds_no_token():
    config = BitwardenSmConfig.from_dict(CONFIG)
    backend = BitwardenSmBackend(config)
    for text in (repr(config), repr(backend)):
        assert "not-a-real-secret" not in text
        assert fake_bws.TOKEN not in text
        assert "redacted" in text


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"access_token": ""}, "missing access_token"),
        ({"project_id": None}, "missing project_id"),
        ({"project_id": "my-project"}, "must be a project's id"),
        ({"access_token": "not-a-token-hunter2"}, "not a machine account access token"),
        ({"access_token": fake_bws.TOKEN.replace(":", "")}, "not a machine account"),
        ({"server_url": "http://vault.example.com"}, "https://"),
        ({"server_url": "https://user:hunter2@vault.example.com"}, "https://"),
        ({"server_url": "https://vault.example.com/?q=1"}, "https://"),
        ({"server_url": "https://vault.exa mple.com"}, "https://"),
        ({"server_url": "https://[::1"}, "https://"),
        ({"timeout": "soon"}, "non-numeric timeout"),
        ({"timeout": 0}, "at least 1"),
        ({"timeout": True}, "non-numeric timeout"),
        ({"base_path": "a//b"}, "empty segment"),
        ({"base_path": "a/../b"}, "'.' or '..'"),
        ({"base_path": 7}, "must be a string"),
    ],
)
def test_bad_config_is_refused(overrides: dict[str, Any], message: str):
    with pytest.raises(ValueError, match=message) as caught:
        BitwardenSmConfig.from_dict({**CONFIG, **overrides})
    for secret in ("hunter2", "not-a-real-secret"):
        assert secret not in str(caught.value)


def test_direct_config_is_checked_too():
    with pytest.raises(ValueError, match="https://"):
        BitwardenSmConfig(
            access_token=fake_bws.TOKEN,
            project_id=fake_bws.PROJECT_ID,
            server_url="http://vault.example.com",
        )
    with pytest.raises(ValueError, match="project's id"):
        BitwardenSmConfig(access_token=fake_bws.TOKEN, project_id="nope")


def test_direct_config_keeps_the_canonical_project_id(fake: FakeBws):
    config = BitwardenSmConfig(
        access_token=fake_bws.TOKEN,
        project_id=fake_bws.PROJECT_ID.upper(),
        bws_path=str(fake.path),
    )
    assert config.project_id == fake_bws.PROJECT_ID
    backend = BitwardenSmBackend(config)
    try:
        backend.write("a", {"password": "hunter2"})
        assert backend.read("a") == {"password": "hunter2"}
        assert backend.list("") == ["a"]
    finally:
        backend.close()


@pytest.mark.parametrize(
    "text",
    ["https://vault.bitwarden.com", "/tmp/caf\u00e9 \U0001f40e/state", 'quote " back \\ tab \t'],
)
def test_config_file_strings_are_valid_toml(text: str):
    assert tomllib.loads(f"x = {_toml_string(text)}")["x"] == text


def test_a_lone_surrogate_is_refused_in_the_config_file():
    with pytest.raises(ValueError, match="TOML cannot encode"):
        _toml_string("/tmp/\udc80")


# --- the mapping ------------------------------------------------------------------


def test_secret_key_joins_base_path_and_path():
    assert secret_key("", "orgs/acme/db") == "orgs/acme/db"
    assert secret_key("hegemony", "/orgs/acme/db/") == "hegemony/orgs/acme/db"
    assert secret_key("", "legacy store/core switch") == "legacy store/core switch"
    assert secret_key("", "-starts-with-a-dash") == "-starts-with-a-dash"


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("", "must not be empty"),
        ("/", "must not be empty"),
        ("a//b", "empty segment"),
        ("a/../b", "'.' or '..'"),
        ("a/./b", "'.' or '..'"),
        ("a/b\nc", "control character"),
        ("a/b\x00", "control character"),
        (" leading", "whitespace"),
        ("trailing ", "whitespace"),
        ("x" * 501, "too long"),
        ("ž" * 400, "too long"),
    ],
)
def test_malformed_paths_are_refused(path: str, message: str):
    with pytest.raises(ValueError, match=message):
        secret_key("", path)


def test_the_base_path_counts_towards_the_key_limit():
    secret_key("", "x" * 500)
    with pytest.raises(ValueError, match="too long"):
        secret_key("base", "x" * 496)


def test_relative_key():
    assert relative_key("", "a/b") == "a/b"
    assert relative_key("base", "base/a/b") == "a/b"
    assert relative_key("base", "base") is None
    assert relative_key("base", "base/") is None
    assert relative_key("base", "baseline/a") is None
    assert parse_base_path(" /a/b/ ") == "a/b"


def test_encode_value_is_compact_sorted_json_and_keeps_whitespace():
    encoded = encode_value({"b": "  two  ", "a": "one\n", "n": 3})
    assert encoded == '{"a":"one\\n","b":"  two  ","n":"3"}'
    assert decode_value(encoded, NOTE) == {"a": "one\n", "b": "  two  ", "n": "3"}


def test_encode_value_refuses_bad_keys_and_too_much_data():
    with pytest.raises(ValueError, match="non-empty strings"):
        encode_value({"": "x"})
    with pytest.raises(ValueError, match="too large"):
        encode_value({"k": "x" * 25_000})
    # Under 25,000 characters, but over the server's limit once encrypted.
    with pytest.raises(ValueError, match="too large") as caught:
        encode_value({"k": "🐎" * 9_000})
    assert "🐎" not in str(caught.value)


def test_decode_value_of_a_secret_made_in_bitwarden_is_one_field():
    assert decode_value('{"looks": "like json"}', "") == {"value": '{"looks": "like json"}'}
    assert decode_value("  plain  ", "a note someone wrote") == {"value": "  plain  "}


@pytest.mark.parametrize("value", ["not json hunter2", '["hunter2"]', '{"a": {"b": "hunter2"}}'])
def test_decode_value_refuses_a_broken_hegemony_secret_without_quoting_it(value: str):
    with pytest.raises(ValueError, match="Hegemony's") as caught:
        decode_value(value, NOTE)
    assert "hunter2" not in str(caught.value)


def test_decode_value_turns_scalars_into_text():
    assert decode_value('{"a": 1, "b": true}', NOTE) == {"a": "1", "b": "true"}


# --- CLI output parsing -----------------------------------------------------------


def test_error_message_reads_the_cause_chain():
    stderr = (
        "Error: \n   0: error in response: status code 404 Not Found: Resource not found.\n\n"
        "Location:\n   crates/bws/src/main.rs:99\n\nBacktrace omitted.\n"
    )
    message = error_message(stderr)
    assert message == "error in response: status code 404 Not Found: Resource not found."
    assert classify(message) is BitwardenSmNotFoundError
    assert error_message("error: unexpected argument '-x' found\n") == (
        "unexpected argument '-x' found"
    )
    assert error_message("") == "no output"


def test_error_message_keeps_per_secret_errors_of_a_delete():
    stderr = (
        "1 secret had an error:\n99999999-0000-4000-8000-000000000000: access denied\n"
        "Error: \n   0: Errors when attempting to delete secrets.\n"
    )
    message = error_message(stderr)
    assert message.endswith("(access denied)")
    assert classify(message) is BitwardenSmPermissionError


@pytest.mark.parametrize(
    ("message", "kind"),
    [
        ("Missing access token", BitwardenSmAuthError),
        ("Error parsing Identity response: invalid_client", BitwardenSmAuthError),
        ("error in response: status code 401 Unauthorized", BitwardenSmAuthError),
        ("error in response: status code 403 Forbidden", BitwardenSmPermissionError),
        ("Resource not found.", BitwardenSmNotFoundError),
        ("value must not exceed 25000 characters in length", BitwardenSmError),
    ],
)
def test_classify(message: str, kind: type[BitwardenSmError]):
    assert classify(message) is kind


def test_scrub_masks_and_shortens():
    assert scrub("token abc123 and abc123x", ["abc123", ""]) == "token *** and ***x"
    assert len(scrub("x" * 1000, [])) == 300


def test_parse_version():
    assert parse_version("bws 2.1.0\n") == (2, 1, 0)
    assert parse_version("nothing") is None


# --- the backend through the fake CLI ---------------------------------------------


def test_write_then_read(backend: BitwardenSmBackend, fake: FakeBws):
    backend.write("orgs/acme/router", {"username": "admin", "password": "hunter2"})

    assert backend.read("orgs/acme/router") == {"username": "admin", "password": "hunter2"}
    (secret,) = fake.secrets
    assert secret["key"] == "orgs/acme/router"
    assert secret["value"] == '{"password":"hunter2","username":"admin"}'
    assert secret["note"].startswith(MANAGED_NOTE)
    assert secret["projectId"] == fake_bws.PROJECT_ID


def test_write_replaces_in_place(backend: BitwardenSmBackend, fake: FakeBws):
    backend.write("a", {"old": "x", "keep": "y"})
    secret_id = fake.secrets[0]["id"]

    backend.write("a", {"keep": "z"})

    assert backend.read("a") == {"keep": "z"}
    assert [s["id"] for s in fake.secrets] == [secret_id]
    assert [call["args"][4:6] for call in fake.calls if "edit" in call["args"]] == [
        ["secret", "edit"]
    ]


def test_base_path_prefixes_keys_and_hides_the_rest(make_backend, fake: FakeBws):
    backend = make_backend(base_path="hegemony")
    fake.add_secret("unrelated/db", "x")
    backend.write("orgs/db", {"password": "x"})

    assert fake.secrets[-1]["key"] == "hegemony/orgs/db"
    assert backend.list() == ["orgs/"]
    assert backend.list("orgs") == ["db"]
    assert backend.read("unrelated/db") is None


def test_the_token_travels_only_in_the_environment(
    backend: BitwardenSmBackend, fake: FakeBws, monkeypatch: pytest.MonkeyPatch
):
    # Variables of the host's own bws setup must not reach the child.
    monkeypatch.setenv("BWS_ACCESS_TOKEN", "0.someone-else")
    monkeypatch.setenv("BWS_PROFILE", "someone-else")
    monkeypatch.setenv("BWS_SERVER_URL", "https://evil.example.com")

    backend.write("a", {"password": "hunter2"})
    backend.read("a")

    for call in fake.calls:
        assert not call["token_in_args"]
        assert call["token_in_env"]
        assert call["profile"] == "hegemony"
        assert call["bws_env"] == ["BWS_ACCESS_TOKEN", "BWS_CONFIG_FILE", "BWS_PROFILE"]
        assert 'server_base = "https://vault.bitwarden.com"' in call["config"]


def test_config_and_state_live_in_a_private_directory_removed_on_close(
    backend: BitwardenSmBackend, fake: FakeBws
):
    backend.read("a")
    config = fake.calls[-1]["config"]
    state_dir = Path(tomllib.loads(config)["profiles"]["hegemony"]["state_dir"])
    directory = state_dir.parent
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE((directory / "config").stat().st_mode) == 0o600
    assert "token" not in config.lower()

    backend.close()

    assert not directory.exists()
    backend.read("a")  # a fresh directory after close
    assert fake.calls[-1]["config"] != config


def test_a_key_that_starts_with_a_dash(backend: BitwardenSmBackend, fake: FakeBws):
    backend.write("-dash/-x", {"password": "x"})
    assert backend.read("-dash/-x") == {"password": "x"}
    create = next(call["args"] for call in fake.calls if "create" in call["args"])
    assert create[create.index("--") + 1] == "-dash/-x"


def test_values_with_whitespace_survive(backend: BitwardenSmBackend):
    values = {"spaces": "  both  ", "newline": "line\n", "tab": "\tx"}
    backend.write("ws", values)
    assert backend.read("ws") == values


def test_missing_secret(backend: BitwardenSmBackend, fake: FakeBws):
    assert backend.read("nothing/here") is None
    backend.delete("nothing/here")
    assert not any("delete" in call["args"] for call in fake.calls)


def test_delete(backend: BitwardenSmBackend, fake: FakeBws):
    backend.write("gone", {"password": "x"})
    backend.delete("gone")
    assert fake.secrets == []
    assert backend.read("gone") is None
    backend.delete("gone")


def test_delete_of_a_secret_removed_meanwhile_is_not_an_error(
    backend: BitwardenSmBackend, fake: FakeBws, monkeypatch: pytest.MonkeyPatch
):
    backend.write("gone", {"password": "x"})
    real_find = backend._find

    def find_then_vanish(key: str) -> Any:
        found = real_find(key)
        fake.update(secrets=[])
        return found

    monkeypatch.setattr(backend, "_find", find_then_vanish)
    backend.delete("gone")


def test_a_secret_made_in_bitwarden_is_read_but_never_overwritten(
    backend: BitwardenSmBackend, fake: FakeBws
):
    fake.add_secret("legacy/api", "  raw value  ", note="made by hand")

    assert backend.read("legacy/api") == {"value": "  raw value  "}
    with pytest.raises(ValueError, match="not written by Hegemony"):
        backend.write("legacy/api", {"value": "changed"})
    with pytest.raises(ValueError, match="not written by Hegemony"):
        backend.delete("legacy/api")
    assert fake.secrets[0]["value"] == "  raw value  "


def test_duplicate_keys_are_refused(backend: BitwardenSmBackend, fake: FakeBws):
    first = fake.add_secret("dup", '{"a":"1"}', note=NOTE)
    second = fake.add_secret("dup", '{"a":"2"}', note=NOTE)

    for call in (
        lambda: backend.read("dup"),
        lambda: backend.write("dup", {"a": "3"}),
        lambda: backend.delete("dup"),
    ):
        with pytest.raises(ValueError, match="2 secrets with the key 'dup'") as caught:
            call()
        assert first in str(caught.value) and second in str(caught.value)
    assert len(fake.secrets) == 2
    assert backend.list() == ["dup"]


def test_secrets_of_another_project_are_ignored(backend: BitwardenSmBackend, fake: FakeBws):
    fake.add_secret("other", '{"a":"1"}', note=NOTE, project_id=fake_bws.READ_ONLY_PROJECT_ID)
    assert backend.read("other") is None
    assert backend.list() == []


def test_list(backend: BitwardenSmBackend, fake: FakeBws):
    for path in ("orgs/acme/db", "orgs/acme/lab/r1", "orgs/globex/db", "shared"):
        backend.write(path, {"value": "x"})
    # Keys no path can reach, segment by segment, are not listed.
    fake.add_secret("a//b", "x")
    fake.add_secret("trailing/", "x")
    fake.add_secret("dots/../db", "x")
    fake.add_secret(".", "x")
    fake.add_secret("/leading", "x")
    fake.add_secret("ctrl/\x07bell", "x")

    assert backend.list() == ["orgs/", "shared"]
    assert backend.list("orgs") == ["acme/", "globex/"]
    assert backend.list("/orgs/acme/") == ["lab/", "db"]
    assert backend.list("orgs/nobody") == []
    assert backend.list("a//b") == []
    assert backend.list("../x") == []
    assert backend.list("dots") == []
    assert backend.list("ctrl") == []


def test_too_large_data_is_refused_before_the_cli_runs(backend: BitwardenSmBackend, fake: FakeBws):
    with pytest.raises(ValueError, match="too large"):
        backend.write("big", {"k": "x" * 25_000})
    with pytest.raises(ValueError, match="too long"):
        backend.write("x" * 501, {"k": "v"})
    assert fake.calls == []


def test_connection_check(backend: BitwardenSmBackend, fake: FakeBws):
    backend.test()
    assert [call["args"][-3:] for call in fake.calls] == [
        ["--version"],
        ["project", "get", fake_bws.PROJECT_ID],
    ]


def test_connection_check_refuses_an_old_cli(backend: BitwardenSmBackend, fake: FakeBws):
    fake.update(version="bws 0.5.0")
    with pytest.raises(BitwardenSmError, match=r"0\.5\.0 is too old"):
        backend.test()
    fake.update(version="who knows")
    with pytest.raises(BitwardenSmError, match="unknown version is too old"):
        backend.test()


def test_unknown_project(make_backend):
    backend = make_backend(project_id="44444444-5555-4666-8777-888888888888")
    with pytest.raises(BitwardenSmNotFoundError, match="not shared with the machine account"):
        backend.test()
    with pytest.raises(BitwardenSmNotFoundError):
        backend.read("anything")


def test_a_wrong_token_fails_without_leaking_it(make_backend):
    wrong = "0.11111111-2222-4333-8444-555555555555.wrong-secret-hunter2:AAAAAAAAAAAAAAAAAAAAAA=="
    backend = make_backend(access_token=wrong)
    for call in (backend.test, lambda: backend.read("a")):
        with pytest.raises(BitwardenSmAuthError) as caught:
            call()
        assert "hunter2" not in str(caught.value)
        assert "AAAAAAAAAAAAAAAAAAAAAA" not in str(caught.value)


def test_a_read_only_machine_account_cannot_write(make_backend, fake: FakeBws):
    backend = make_backend(project_id=fake_bws.READ_ONLY_PROJECT_ID)
    with pytest.raises(BitwardenSmNotFoundError, match="may only read") as caught:
        backend.write("a", {"password": "hunter2"})
    assert "hunter2" not in str(caught.value)

    fake.add_secret("b", '{"a":"1"}', note=NOTE, project_id=fake_bws.READ_ONLY_PROJECT_ID)
    assert backend.read("b") == {"a": "1"}
    with pytest.raises(BitwardenSmNotFoundError, match="may only read"):
        backend.write("b", {"a": "2"})
    with pytest.raises(BitwardenSmPermissionError, match="access denied"):
        backend.delete("b")
    assert fake.secrets[0]["value"] == '{"a":"1"}'


def test_permission_denied(backend: BitwardenSmBackend, fake: FakeBws):
    fake.update(mode="forbidden")
    with pytest.raises(BitwardenSmPermissionError, match="HTTP 403|403"):
        backend.read("a")


def test_a_failed_write_never_repeats_its_arguments(backend: BitwardenSmBackend, fake: FakeBws):
    fake.update(mode="echo-args")
    with pytest.raises(BitwardenSmError) as caught:
        backend.write("a", {"password": "hunter2-value"})
    assert "hunter2" not in str(caught.value)


@pytest.fixture
def sleeps(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    waited: list[float] = []
    monkeypatch.setattr("hegemony_secret_bitwarden_sm._bws.time.sleep", waited.append)
    return waited


def test_a_rate_limited_command_is_sent_again_after_the_wait(
    backend: BitwardenSmBackend, fake: FakeBws, sleeps: list[float]
):
    backend.write("a", {"password": "hunter2"})
    fake.update(rate_limited=2)
    assert backend.read("a") == {"password": "hunter2"}
    assert sleeps == [60.0, 60.0]
    assert fake.state["rate_limited"] == 0


def test_a_rate_limit_that_lasts_fails_with_its_own_error(
    backend: BitwardenSmBackend, fake: FakeBws, sleeps: list[float]
):
    fake.update(rate_limited=10)
    with pytest.raises(BitwardenSmRateLimitError, match="rate limiting") as caught:
        backend.read("a")
    assert fake_bws.TOKEN not in str(caught.value)
    assert sleeps == [60.0, 60.0]
    assert fake.state["rate_limited"] == 7


@pytest.mark.parametrize(
    ("message", "seconds"),
    [
        ("[429 Too Many Requests] Slow down! Too many requests. Try again in 1m.", 60.0),
        ("Try again in 30s.", 30.0),
        ("Try again in 2 s", 2.0),
        ("Try again in 500ms", 1.0),
        ("Try again in 2h.", 60.0),
        ("[429 Too Many Requests]", 5.0),
    ],
)
def test_retry_after(message: str, seconds: float):
    assert retry_after(message) == seconds
    assert classify(f"Received error message from server: [429 Too Many Requests] {message}") is (
        BitwardenSmRateLimitError
    )


def test_only_a_429_is_a_rate_limit():
    assert classify("Try again in 30s.") is BitwardenSmError
    assert classify("unexpected argument '429' found") is BitwardenSmError
    assert classify("key 'too many requests' is invalid") is BitwardenSmError
    assert classify("status code 429") is BitwardenSmRateLimitError


@pytest.mark.parametrize("command", ["secret create", "secret edit", "secret delete"])
def test_a_rate_limited_change_is_sent_again_once(
    backend: BitwardenSmBackend,
    fake: FakeBws,
    sleeps: list[float],
    caplog: pytest.LogCaptureFixture,
    command: str,
):
    if command != "secret create":
        backend.write("a", {"password": "first-value"})
    fake.update(rate_limited=1, rate_limited_command=command)
    if command == "secret delete":
        backend.delete("a")
        assert fake.secrets == []
    else:
        backend.write("a", {"password": "hunter2-value"})
        assert [s["key"] for s in fake.secrets] == ["a"]
        assert backend.read("a") == {"password": "hunter2-value"}
    assert sleeps == [60.0]
    assert fake.state["rate_limited"] == 0
    assert "hunter2" not in caplog.text


def test_a_change_the_limit_keeps_refusing_fails_without_its_value(
    backend: BitwardenSmBackend,
    fake: FakeBws,
    sleeps: list[float],
    caplog: pytest.LogCaptureFixture,
):
    fake.update(rate_limited=10, rate_limited_command="secret create")
    with pytest.raises(BitwardenSmRateLimitError) as caught:
        backend.write("a", {"password": "hunter2-value"})
    assert "hunter2" not in str(caught.value)
    assert "hunter2" not in caplog.text
    assert fake.secrets == []
    assert sleeps == [60.0, 60.0]


def test_timeout(make_backend, fake: FakeBws):
    fake.update(mode="timeout")
    backend = make_backend(timeout=1)
    with pytest.raises(BitwardenSmError, match="did not finish in 1 s"):
        backend.read("a")


def test_output_that_is_not_json(backend: BitwardenSmBackend, fake: FakeBws):
    fake.update(mode="garbage")
    with pytest.raises(BitwardenSmError, match="printed no JSON"):
        backend.read("a")


def test_a_crash(backend: BitwardenSmBackend, fake: FakeBws):
    fake.update(mode="crash")
    with pytest.raises(BitwardenSmError, match="secret list failed: thread 'main' panicked"):
        backend.read("a")


def test_a_create_that_reports_another_secret(backend: BitwardenSmBackend, fake: FakeBws):
    fake.update(mode="create-lies")
    with pytest.raises(BitwardenSmError, match="unexpected secret"):
        backend.write("a", {"k": "v"})


def test_missing_cli(make_backend):
    backend = make_backend(bws_path="/nonexistent/bws")
    with pytest.raises(BitwardenSmError, match="CLI not found at '/nonexistent/bws'"):
        backend.read("a")


def test_cli_that_is_not_executable(make_backend, tmp_path: Path):
    path = tmp_path / "not-executable"
    path.write_text("#!/bin/sh\n")
    backend = make_backend(bws_path=str(path))
    with pytest.raises(BitwardenSmError, match="not executable"):
        backend.read("a")


# --- the shared contract, against the fake --------------------------------------


class TestBitwardenSmContractWithFakeBws(SecretBackendContract):
    """Every Hegemony UI flow, through the fake CLI."""

    supports_data_key_wrapping = False

    @pytest.fixture
    def area(self) -> str:
        return f"contract-{os.getpid()}"
