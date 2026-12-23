# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Infisical backend's logic, against an in-memory stand-in for Infisical's API.

``FakeInfisical`` answers the endpoints the plugin uses the way Infisical does
(the same status codes, error bodies and value trimming), as an httpx transport.
A real server is exercised by ``tests/integration/test_infisical_integration.py``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

import httpx
import pytest

from hegemony_secret_infisical import (
    InfisicalAuthError,
    InfisicalBackend,
    InfisicalConfig,
    InfisicalError,
    InfisicalNotFoundError,
    InfisicalPermissionError,
    build_infisical_backend,
    register,
)
from hegemony_secret_infisical._client import retry_after, scrub, server_message
from hegemony_secret_infisical._mapping import (
    VALUE_PREFIX,
    check_secret_name,
    decode_segment,
    decode_value,
    encode_segment,
    encode_value,
    folder_path,
    infisical_stored_value,
    parse_base_path,
)
from hegemony_secret_infisical.backend import FOLDER_DESCRIPTION

PROJECT = "00000000-0000-4000-8000-000000000001"
CLIENT_ID = "00000000-0000-4000-8000-0000000000c1"
CLIENT_SECRET = "test-client-secret-value"

CONFIG: dict[str, Any] = {
    "site_url": "https://infisical.example.test",
    "client_id": CLIENT_ID,
    "client_secret": CLIENT_SECRET,
    "project_id": PROJECT,
    "environment": "prod",
    "base_path": "/hegemony",
}


def _js_trim(value: str) -> str:
    return infisical_stored_value(value)


# JavaScript's String.prototype.trim, written out apart from the plugin's own copy:
# WhiteSpace (with every Zs character) and LineTerminator. Not U+0085, which
# Python's str.strip also removes.
_JS_TRIMMED = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"


def _js_key_trim(key: str) -> str:
    return key.strip(_JS_TRIMMED)


def _error(status: int, message: str, error: str) -> httpx.Response:
    return httpx.Response(status, json={"statusCode": status, "message": message, "error": error})


class FakeInfisical:
    """The Infisical endpoints the plugin calls, over in-memory folders and secrets."""

    def __init__(self) -> None:
        self.environments = {"prod"}
        # Folder path -> description; "/" always exists.
        self.folders: dict[str, str | None] = {"/": None}
        self.secrets: dict[str, dict[str, str]] = {}
        self.tokens: set[str] = set()
        self.logins = 0
        self.requests: list[tuple[str, str]] = []
        self.expires_in = 3600
        self.hide_values = False
        self.approval = False
        self.forbidden_paths: set[str] = set()
        # (method, path) -> responses to give before answering normally.
        self.scripted: dict[tuple[str, str], list[httpx.Response]] = {}
        # Folder path -> id; a folder made again under the same path gets a new id.
        self._folder_ids: dict[str, str] = {}
        self._next_folder_id = 0

    # --- helpers ---

    def folder_id(self, path: str) -> str:
        if path not in self._folder_ids:
            self._next_folder_id += 1
            self._folder_ids[path] = f"fid-{self._next_folder_id}"
        return self._folder_ids[path]

    def add_folder(self, path: str, description: str | None = None) -> None:
        parts = [p for p in path.split("/") if p]
        for depth in range(1, len(parts) + 1):
            self.folders.setdefault("/" + "/".join(parts[:depth]), None)
        self.folders[path] = description

    def put(self, path: str, **secrets: str) -> None:
        self.add_folder(path)
        self.secrets.setdefault(path, {}).update(secrets)

    def expire_tokens(self) -> None:
        self.tokens.clear()

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def count(self, method: str, path: str) -> int:
        return sum(1 for m, p in self.requests if (m, p) == (method, path))

    # --- dispatch ---

    def handle(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        self.requests.append((method, path))
        scripted = self.scripted.get((method, path))
        if scripted:
            return scripted.pop(0)
        body = json.loads(request.content) if request.content else {}
        if (method, path) == ("POST", "/api/v1/auth/universal-auth/login"):
            return self.login(body)
        auth = request.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ")
        if not token.startswith("tok-"):
            return _error(403, "The provided access token is malformed.", "TokenError")
        if token not in self.tokens:
            return _error(401, "Token expired", "UnauthorizedError")
        params = dict(request.url.params)
        scope = {**params, **body}
        if scope.get("projectId") != PROJECT:
            return _error(404, "Project not found", "NotFound")
        environment = scope.get("environment")
        handlers: dict[tuple[str, str], Callable[[dict[str, Any]], httpx.Response]] = {
            ("GET", "/api/v2/folders"): self.list_folders,
            ("POST", "/api/v2/folders"): self.create_folder,
            ("GET", "/api/v4/secrets"): self.list_secrets,
            ("POST", "/api/v4/secrets/batch"): self.create_secrets,
            ("PATCH", "/api/v4/secrets/batch"): self.update_secrets,
            ("DELETE", "/api/v4/secrets/batch"): self.delete_secrets,
        }
        if method == "DELETE" and path.startswith("/api/v2/folders/"):
            if environment not in self.environments:
                return _error(404, "Environment not found", "NotFound")
            return self.delete_folder(path.removeprefix("/api/v2/folders/"), scope)
        handler = handlers.get((method, path))
        if handler is None:
            return _error(404, f"Route {method}:{path} not found", "NotFound")
        if path.startswith("/api/v2/folders") and environment not in self.environments:
            return _error(404, f"Environment with slug '{environment}' not found", "NotFound")
        return handler(scope)

    def login(self, body: dict[str, Any]) -> httpx.Response:
        if body.get("clientId") != CLIENT_ID or body.get("clientSecret") != CLIENT_SECRET:
            return _error(401, "Invalid credentials", "UnauthorizedError")
        self.logins += 1
        token = f"tok-{self.logins}"
        self.tokens.add(token)
        return httpx.Response(
            200,
            json={
                "accessToken": token,
                "expiresIn": self.expires_in,
                "accessTokenMaxTTL": 2592000,
                "tokenType": "Bearer",
            },
        )

    def _folder_missing(self, folder: str, environment: Any) -> httpx.Response | None:
        if environment not in self.environments or folder not in self.folders:
            return _error(
                404,
                f"Folder with path '{folder}' in environment '{environment}' was not found.",
                "SecretPathNotFound",
            )
        if folder in self.forbidden_paths:
            return _error(403, "You are not allowed to read on secrets", "PermissionDenied")
        return None

    def _children(self, parent: str) -> list[str]:
        prefix = "" if parent == "/" else parent
        return sorted(
            p for p in self.folders if p != "/" and p.rsplit("/", 1)[0] == prefix and p != parent
        )

    def list_folders(self, scope: dict[str, Any]) -> httpx.Response:
        parent = scope["path"]
        if parent not in self.folders:
            return httpx.Response(200, json={"folders": []})
        prefix = "" if parent == "/" else parent
        if scope.get("recursive") == "true":
            found = [p for p in self.folders if p.startswith(prefix + "/") and p != parent]
        else:
            found = self._children(parent)
        return httpx.Response(
            200,
            json={
                "folders": [
                    {
                        "id": self.folder_id(p),
                        "name": p.rsplit("/", 1)[1],
                        "description": self.folders[p],
                        "relativePath": p[len(prefix) :],
                    }
                    for p in found
                ]
            },
        )

    def create_folder(self, scope: dict[str, Any]) -> httpx.Response:
        parent, name = scope["path"], scope["name"]
        full = f"/{name}" if parent == "/" else f"{parent}/{name}"
        if full in self.folders:
            return _error(400, f"Folder with name '{name}' already exists", "BadRequest")
        # Infisical creates missing parents itself, without a description.
        parts = [p for p in parent.split("/") if p]
        for depth in range(1, len(parts) + 1):
            self.folders.setdefault("/" + "/".join(parts[:depth]), None)
        self.folders[full] = scope.get("description")
        return httpx.Response(200, json={"folder": {"name": name, "path": full}})

    def delete_folder(self, id_or_name: str, scope: dict[str, Any]) -> httpx.Response:
        # Like Infisical: an id names one folder, a name whatever holds it now.
        parent = scope["path"]
        full: str | None
        if id_or_name.startswith("fid-"):
            full = next((p for p, i in self._folder_ids.items() if i == id_or_name), None)
            if full is not None and (full.rsplit("/", 1)[0] or "/") != parent:
                full = None
        else:
            full = f"/{id_or_name}" if parent == "/" else f"{parent}/{id_or_name}"
        name = full.rsplit("/", 1)[1] if full else id_or_name
        if full is None or full not in self.folders:
            return _error(404, f"Folder with ID '{name}' not found", "NotFound")
        if not scope.get("forceDelete") and (self.secrets.get(full) or self._children(full)):
            return _error(400, f'Cannot delete folder "{name}": it contains resources', "x")
        for path in [p for p in self.folders if p == full or p.startswith(full + "/")]:
            del self.folders[path]
            self.secrets.pop(path, None)
            self._folder_ids.pop(path, None)
        return httpx.Response(200, json={"folder": {"name": name}})

    def list_secrets(self, scope: dict[str, Any]) -> httpx.Response:
        folder = scope["secretPath"]
        missing = self._folder_missing(folder, scope.get("environment"))
        if missing is not None:
            return missing
        assert scope.get("expandSecretReferences") == "false"
        assert scope.get("includeImports") == "false"
        if scope.get("recursive") == "true":
            prefix = "" if folder == "/" else folder
            paths = [p for p in self.secrets if p == folder or p.startswith(prefix + "/")]
        else:
            paths = [folder]
        hidden = self.hide_values or scope.get("viewSecretValue") != "true"
        return httpx.Response(
            200,
            json={
                "secrets": [
                    {
                        "secretKey": key,
                        "secretValue": "<hidden-by-infisical>" if hidden else value,
                        "secretValueHidden": hidden,
                        "secretPath": path,
                        "type": "shared",
                    }
                    for path in sorted(paths)
                    for key, value in self.secrets.get(path, {}).items()
                ]
            },
        )

    def _batch_target(self, scope: dict[str, Any]) -> tuple[str, httpx.Response | None]:
        folder = scope["secretPath"]
        missing = self._folder_missing(folder, scope.get("environment"))
        if missing is not None:
            return folder, _error(404, "Folder not found", "NotFound")
        return folder, None

    def create_secrets(self, scope: dict[str, Any]) -> httpx.Response:
        folder, failure = self._batch_target(scope)
        if failure is not None:
            return failure
        if self.approval:
            return httpx.Response(200, json={"approval": {"id": "approval-1"}})
        current = self.secrets.setdefault(folder, {})
        for secret in scope["secrets"]:
            if secret["secretKey"] in current:
                return _error(400, f"Secret already exists: '{secret['secretKey']}'", "x")
        for secret in scope["secrets"]:
            current[_js_key_trim(secret["secretKey"])] = _js_trim(secret["secretValue"])
        return httpx.Response(200, json={"secrets": []})

    def update_secrets(self, scope: dict[str, Any]) -> httpx.Response:
        folder, failure = self._batch_target(scope)
        if failure is not None:
            return failure
        current = self.secrets.setdefault(folder, {})
        for secret in scope["secrets"]:
            if secret["secretKey"] not in current:
                return _error(404, f"Secret does not exist: {secret['secretKey']}", "NotFound")
        for secret in scope["secrets"]:
            current[secret["secretKey"]] = _js_trim(secret["secretValue"])
        return httpx.Response(200, json={"secrets": []})

    def delete_secrets(self, scope: dict[str, Any]) -> httpx.Response:
        folder, failure = self._batch_target(scope)
        if failure is not None:
            return failure
        current = self.secrets.setdefault(folder, {})
        missing = [s["secretKey"] for s in scope["secrets"] if s["secretKey"] not in current]
        if missing:
            return _error(404, f"One or more secrets does not exist: {missing[0]}", "NotFound")
        for secret in scope["secrets"]:
            del current[secret["secretKey"]]
        return httpx.Response(200, json={"secrets": []})


@pytest.fixture
def server() -> FakeInfisical:
    fake = FakeInfisical()
    fake.add_folder("/hegemony")
    return fake


def _backend(server: FakeInfisical, **overrides: Any) -> InfisicalBackend:
    return InfisicalBackend(
        InfisicalConfig.from_dict({**CONFIG, **overrides}),
        transport=server.transport(),
        sleep=lambda _seconds: None,
    )


@pytest.fixture
def backend(server: FakeInfisical) -> InfisicalBackend:
    return _backend(server)


# --- registration and configuration ------------------------------------------------


class FakeRegistry:
    api_version = 1

    def __init__(self) -> None:
        self.registered: dict[str, dict[str, Any]] = {}

    def register_backend_type(self, **kwargs: Any) -> None:
        self.registered[kwargs["backend_type"]] = kwargs


def test_register_adds_the_infisical_backend_type():
    registry = FakeRegistry()
    register(registry)
    info = registry.registered["infisical"]
    assert info["factory"] is build_infisical_backend
    schema = info["config_schema"]
    assert schema["required"] == ["client_id", "client_secret", "project_id", "environment"]
    secret_refs = {k for k, v in schema["properties"].items() if v.get("x_secret_ref")}
    assert secret_refs == {"client_secret"}
    assert schema["properties"]["site_url"]["default"] == "https://app.infisical.com"


def test_factory_builds_without_a_request():
    # Building must be cheap: the host builds backends it may never use.
    backend = build_infisical_backend({**CONFIG, "site_url": "https://unreachable.invalid"})
    assert isinstance(backend, InfisicalBackend)
    backend.close()


def test_config_defaults_and_normalization():
    config = InfisicalConfig.from_dict(
        {
            "client_id": f" {CLIENT_ID} ",
            "client_secret": CLIENT_SECRET,
            "project_id": PROJECT,
            "environment": "prod",
            "base_path": " /a/b/ ",
            "timeout": " 12 ",
        }
    )
    assert config.site_url == "https://app.infisical.com"
    assert config.client_id == CLIENT_ID
    assert config.base_path == "/a/b"
    assert config.timeout == 12
    assert config.allow_insecure_http is False
    assert InfisicalConfig.from_dict({**CONFIG, "base_path": ""}).base_path == "/"
    assert InfisicalConfig.from_dict({**CONFIG, "base_path": None}).base_path == "/"
    eu = InfisicalConfig.from_dict({**CONFIG, "site_url": "https://eu.infisical.com/"})
    assert eu.site_url == "https://eu.infisical.com"


def test_config_repr_does_not_print_the_client_secret():
    config = InfisicalConfig.from_dict(CONFIG)
    assert CLIENT_SECRET not in repr(config)
    assert CLIENT_SECRET not in repr(InfisicalBackend(config))
    assert "infisical.example.test" in repr(config)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"client_secret": ""}, "missing client_secret"),
        ({"client_id": None}, "missing client_id"),
        ({"project_id": " "}, "missing project_id"),
        ({"environment": None}, "missing environment"),
        ({"environment": "pr od"}, "environment must not contain"),
        ({"project_id": "a/b"}, "project_id must not contain"),
        ({"site_url": "http://infisical.example.test"}, "not HTTPS"),
        ({"site_url": "https://user:pw@infisical.example.test"}, "without credentials"),
        ({"site_url": "https://infisical.example.test/?q=1"}, "without credentials"),
        ({"site_url": "ftp://infisical.example.test"}, "https:// address"),
        ({"site_url": "https://infisical.exa mple.test"}, "https:// address"),
        ({"base_path": "/hegemony.secrets"}, "base_path"),
        ({"base_path": "/a//b"}, "base_path"),
        ({"base_path": 7}, "base_path must be a string"),
        ({"timeout": "soon"}, "non-numeric timeout"),
        ({"timeout": 0}, "at least 1"),
        ({"allow_insecure_http": "maybe"}, "true or false"),
    ],
)
def test_config_rejects_bad_values(overrides, message):
    with pytest.raises(ValueError, match=message):
        InfisicalConfig.from_dict({**CONFIG, **overrides})


def test_plain_http_needs_an_explicit_opt_in():
    config = InfisicalConfig.from_dict(
        {**CONFIG, "site_url": "http://127.0.0.1:8080", "allow_insecure_http": "true"}
    )
    assert config.site_url == "http://127.0.0.1:8080"
    assert config.allow_insecure_http is True


def test_an_address_the_url_parser_rejects_does_not_leak_its_credentials():
    with pytest.raises(ValueError) as caught:
        InfisicalConfig.from_dict({**CONFIG, "site_url": "https://user:hunter2@[::1"})
    assert "hunter2" not in str(caught.value)


# --- mapping ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("segment", "name"),
    [
        ("router-admin", "router-admin"),
        ("lab_1", "lab_1"),
        ("router.example-2", "x--router_2eexample-2"),
        ("legacy store", "x--legacy_20store"),
        ("a_b.c", "x--a_5fb_2ec"),
        ("žluť", "x--_c5_belu_c5_a5"),
        # A name that already spells an encoding is encoded itself.
        ("x--router_2eexample-2", "x--x--router_5f2eexample-2"),
        # A name that looks like an encoding but is not a canonical one stays as it is.
        ("x--abc", "x--abc"),
        ("x--", "x--"),
        # One that would decode to a "/" would split into two segments: it stays too.
        ("x--a_2fb", "x--a_2fb"),
        ("x--_2f", "x--_2f"),
    ],
)
def test_segments_map_to_folder_names_and_back(segment, name):
    assert encode_segment(segment) == name
    assert decode_segment(name) == segment


def test_every_folder_name_maps_back_to_one_segment():
    names = [
        "a",
        "x--",
        "x--a",
        "x--_2e",
        "x--_2e_2e",
        "x--_00",
        "x--_2E",
        "x--_zz",
        "x--x--_2e",
        "x--a_2fb",
        "x--_2f",
        "x--_ff",
        "_",
        "-",
    ]
    for name in names:
        segment = decode_segment(name)
        assert segment is not None
        assert encode_segment(segment) == name


def test_names_infisical_would_not_allow_are_unreachable():
    assert decode_segment("a.b") is None
    assert decode_segment("") is None
    assert decode_segment("a" * 256) is None


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("a//b", "empty segment"),
        ("a/../b", r"'\.' or '\.\.'"),
        ("./a", r"'\.' or '\.\.'"),
        ("a/\x00b", "control character"),
        ("a/" + "b" * 256, "too long"),
        ("a/" + "." * 100, "too long"),
        ("/".join(["a"] * 20), "too deep"),
    ],
)
def test_malformed_paths_are_refused(path, message):
    with pytest.raises(ValueError, match=message):
        folder_path("/hegemony", path)


def test_paths_map_under_the_base_path():
    assert folder_path("/hegemony", "/orgs/acme/") == "/hegemony/orgs/acme"
    assert folder_path("/", "orgs/a.b") == "/orgs/x--a_2eb"
    assert folder_path("/hegemony", "") == "/hegemony"
    assert parse_base_path("/") == "/"


@pytest.mark.parametrize("name", ["", " key", "key ", "a:b", "a/b", "a\nb", "k" * 501, 7, None])
def test_secret_names_infisical_would_change_or_refuse_are_refused(name):
    with pytest.raises(ValueError):
        check_secret_name(name)


def test_secret_names_infisical_keeps_are_accepted():
    for name in ("password", "SNMP_v3_auth", "api-token", "with space", "k" * 500, "ключ"):
        assert check_secret_name(name) == name


@pytest.mark.parametrize(
    "value",
    [
        "plain",
        "",
        "  leading and trailing  ",
        "\nleading newline",
        "two trailing newlines\n\n",
        "crlf\r\n",
        "nbsp ",
        "﻿bom",
        "-----BEGIN TEST DATA-----\nabc\n-----END TEST DATA-----\n",
        VALUE_PREFIX + "looks wrapped",
        VALUE_PREFIX + '"x"',
    ],
)
def test_values_survive_infisical_trimming(value):
    stored = infisical_stored_value(encode_value(value))
    assert decode_value(stored) == value


def test_values_infisical_keeps_are_stored_as_they_are():
    for value in ("plain", "multi\nline\n", "inner  spaces kept", "${NOT_EXPANDED}"):
        assert encode_value(value) == value
    assert encode_value(42) == "42"
    assert encode_value(" x ").startswith(VALUE_PREFIX)


def test_a_stored_value_that_only_starts_like_an_envelope_reads_as_it_is():
    assert decode_value(VALUE_PREFIX + "not json") == VALUE_PREFIX + "not json"
    assert decode_value(VALUE_PREFIX + "[1]") == VALUE_PREFIX + "[1]"
    assert decode_value(VALUE_PREFIX + "[" * 100000) == VALUE_PREFIX + "[" * 100000


# --- read, write, delete, list -------------------------------------------------------


def test_write_then_read(server, backend):
    backend.write("orgs/acme/router", {"username": "admin", "password": "hunter2"})

    assert server.secrets["/hegemony/orgs/acme/router"] == {
        "username": "admin",
        "password": "hunter2",
    }
    assert backend.read("orgs/acme/router") == {"username": "admin", "password": "hunter2"}


def test_write_creates_missing_folders_marked_as_hegemony_s(server, backend):
    server.add_folder("/hegemony/orgs", "made by a person")

    backend.write("orgs/acme/router", {"password": "x"})

    assert server.folders["/hegemony/orgs"] == "made by a person"
    assert server.folders["/hegemony/orgs/acme"] == FOLDER_DESCRIPTION
    assert server.folders["/hegemony/orgs/acme/router"] == FOLDER_DESCRIPTION


def test_write_creates_the_base_path_too(server):
    backend = _backend(server, base_path="/teams/net")

    backend.write("db", {"password": "x"})

    assert server.secrets["/teams/net/db"] == {"password": "x"}


def test_a_folder_another_writer_creates_meanwhile_is_fine(server, backend):
    # The folder appears between the listing and the create: the create gets a 400.
    original = server.create_folder

    def racing_create(scope: dict[str, Any]) -> httpx.Response:
        server.add_folder("/hegemony/racy")
        return original(scope)

    server.create_folder = racing_create  # type: ignore[method-assign]
    backend.write("racy", {"password": "x"})
    assert server.secrets["/hegemony/racy"] == {"password": "x"}


def test_a_failed_folder_create_is_reported(server, backend):
    server.scripted[("POST", "/api/v2/folders")] = [_error(400, "Invalid folder name", "x")]
    with pytest.raises(InfisicalError, match="Invalid folder name"):
        backend.write("new", {"password": "x"})


def test_write_replaces_the_mapping(server, backend):
    server.put("/hegemony/db", username="admin", password="old", stale="x")

    backend.write("db", {"username": "admin", "password": "new", "added": "y"})

    assert server.secrets["/hegemony/db"] == {"username": "admin", "password": "new", "added": "y"}


def test_write_sends_only_what_changed(server, backend):
    server.put("/hegemony/db", username="admin", password="same")

    backend.write("db", {"username": "admin", "password": "same"})

    assert server.count("POST", "/api/v4/secrets/batch") == 0
    assert server.count("PATCH", "/api/v4/secrets/batch") == 0
    assert server.count("DELETE", "/api/v4/secrets/batch") == 0


def test_write_splits_large_mappings_into_batches(server, backend):
    data = {f"key_{index}": str(index) for index in range(250)}

    backend.write("big", data)

    assert server.count("POST", "/api/v4/secrets/batch") == 3
    assert backend.read("big") == data


def test_special_values_and_folder_names_round_trip(server, backend):
    values = {
        "multiline": "-----BEGIN TEST DATA-----\nbm90\n-----END TEST DATA-----\n",
        "spaces": "  leading and trailing  ",
        "unicode": "Příliš žluťoučký kůň 🐎",
        "reference_like": "${OTHER_SECRET}",
    }
    backend.write("legacy store/router.example-2", values)

    assert "/hegemony/x--legacy_20store/x--router_2eexample-2" in server.secrets
    assert backend.read("legacy store/router.example-2") == values
    assert backend.list("legacy store") == ["router.example-2"]


def test_write_refuses_keys_infisical_would_change_before_writing(server, backend):
    with pytest.raises(ValueError, match="':' or '/'"):
        backend.write("db", {"ok": "1", "a:b": "2"})
    assert server.count("POST", "/api/v4/secrets/batch") == 0
    assert "/hegemony/db" not in server.folders


def test_read_missing_folder_or_empty_folder_is_none(server, backend):
    server.add_folder("/hegemony/empty")
    assert backend.read("never/written") is None
    assert backend.read("empty") is None


def test_read_does_not_see_secrets_below_the_folder(server, backend):
    server.put("/hegemony/a/b", password="x")
    assert backend.read("a") is None


def test_a_missing_environment_is_not_a_missing_secret(server):
    backend = _backend(server, environment="staging")
    with pytest.raises(InfisicalNotFoundError, match="no environment 'staging'"):
        backend.read("db")
    with pytest.raises(InfisicalNotFoundError):
        backend.delete("db")


def test_read_refuses_hidden_values(server, backend):
    server.put("/hegemony/db", password="x")
    server.hide_values = True
    with pytest.raises(InfisicalPermissionError, match="Read Value"):
        backend.read("db")


def test_permission_denied_is_reported(server, backend):
    server.put("/hegemony/secret", password="x")
    server.forbidden_paths.add("/hegemony/secret")
    with pytest.raises(InfisicalPermissionError, match="may not list the secrets"):
        backend.read("secret")


def test_malformed_paths_send_no_request(server, backend):
    for call in (
        lambda: backend.read("a/../b"),
        lambda: backend.write("a//b", {"k": "v"}),
        lambda: backend.delete(""),
        lambda: backend.read("/"),
        lambda: backend.list("a/./b"),
    ):
        with pytest.raises(ValueError):
            call()
    assert server.requests == []


def test_delete_removes_the_secrets_and_the_folders_hegemony_made(server, backend):
    server.add_folder("/hegemony/orgs", "made by a person")
    backend.write("orgs/acme/gone", {"password": "x"})

    backend.delete("orgs/acme/gone")

    assert backend.read("orgs/acme/gone") is None
    assert "/hegemony/orgs/acme/gone" not in server.folders
    assert "/hegemony/orgs/acme" not in server.folders
    # Not Hegemony's: kept, even empty.
    assert "/hegemony/orgs" in server.folders
    assert "/hegemony" in server.folders


def test_delete_keeps_folders_that_still_hold_something(server, backend):
    backend.write("orgs/acme/gone", {"password": "x"})
    backend.write("orgs/acme/kept", {"password": "y"})
    backend.write("orgs/acme/gone/child", {"password": "z"})

    backend.delete("orgs/acme/gone")

    assert "/hegemony/orgs/acme/gone" in server.folders
    assert server.secrets["/hegemony/orgs/acme/gone"] == {}
    assert backend.read("orgs/acme/gone/child") == {"password": "z"}
    assert backend.read("orgs/acme/kept") == {"password": "y"}


def test_delete_never_removes_the_base_path(server, backend):
    server.folders["/hegemony"] = FOLDER_DESCRIPTION
    backend.write("only", {"password": "x"})
    backend.delete("only")
    assert "/hegemony" in server.folders


def test_delete_of_a_missing_secret_is_not_an_error(server, backend):
    backend.delete("never/written")
    assert server.count("DELETE", "/api/v4/secrets/batch") == 0


def test_delete_tolerates_a_concurrent_delete(server, backend):
    server.put("/hegemony/db", password="x")
    server.scripted[("DELETE", "/api/v4/secrets/batch")] = [
        _error(404, "One or more secrets does not exist: password", "NotFound")
    ]
    backend.delete("db")
    assert server.count("DELETE", "/api/v4/secrets/batch") == 2
    assert backend.read("db") is None


def test_a_folder_that_cannot_be_pruned_only_warns(server, backend, caplog):
    backend.write("orgs/gone", {"password": "x"})
    gone = server.folder_id("/hegemony/orgs/gone")
    server.scripted[("DELETE", f"/api/v2/folders/{gone}")] = [
        _error(403, "You are not allowed to delete on secretFolders", "PermissionDenied")
    ]
    backend.delete("orgs/gone")
    assert backend.read("orgs/gone") is None
    assert "left the folder" in caplog.text


def test_list_shows_folders_with_secrets_and_folders_with_folders(server, backend):
    server.put("/hegemony/orgs/acme/db", value="1")
    server.put("/hegemony/orgs/acme/lab/router-1", value="2")
    server.put("/hegemony/orgs/acme/both", value="3")
    server.put("/hegemony/orgs/acme/both/inner", value="4")
    server.add_folder("/hegemony/orgs/acme/empty")
    server.put("/hegemony/orgs/acme", direct="not a child")

    assert backend.list("orgs/acme") == ["both/", "lab/", "both", "db"]
    assert backend.list("orgs") == ["acme/", "acme"]
    assert backend.list("") == ["orgs/"]
    assert backend.list("orgs/nobody") == []


def test_list_decodes_names_and_skips_names_it_cannot_reach(server, backend):
    server.put("/hegemony/x--a_2eb", value="1")
    server.put("/hegemony/a.b", value="2")  # not a name Infisical allows

    assert backend.list() == ["a.b"]


def test_discovery_walk_finds_every_secret(server, backend):
    expected = {"orgs/acme/db", "orgs/acme/lab/router-1", "orgs/globex/db", "shared"}
    for path in expected:
        backend.write(path, {"value": path})
    found: set[str] = set()
    queue = [""]
    while queue:
        path = queue.pop()
        for entry in backend.list(path):
            child = f"{path}/{entry.rstrip('/')}" if path else entry.rstrip("/")
            (queue.append(child) if entry.endswith("/") else found.add(child))
    assert found == expected


# --- auth and failures ----------------------------------------------------------------


def test_one_login_serves_many_requests(server, backend):
    backend.write("db", {"password": "x"})
    backend.read("db")
    assert server.logins == 1


def test_an_expired_token_is_renewed_and_the_request_repeated(server, backend):
    backend.write("db", {"password": "x"})
    server.expire_tokens()

    assert backend.read("db") == {"password": "x"}
    assert server.logins == 2


def test_a_token_rejected_as_malformed_is_renewed_too(server, backend):
    backend.read("db")
    server.scripted[("GET", "/api/v4/secrets")] = [
        _error(403, "The provided access token is malformed.", "TokenError")
    ]
    assert backend.read("db") is None
    assert server.logins == 2


def test_the_token_is_renewed_before_it_expires(server, backend, monkeypatch):
    from hegemony_secret_infisical import _client

    now = [1000.0]
    monkeypatch.setattr(_client.time, "monotonic", lambda: now[0])
    server.expires_in = 600
    backend.read("db")
    now[0] += 500  # within the last minute of the token's life
    backend.read("db")
    assert server.logins == 1
    now[0] += 60
    backend.read("db")
    assert server.logins == 2


def test_a_short_lived_token_is_kept_for_half_its_life(server, backend, monkeypatch):
    from hegemony_secret_infisical import _client

    now = [0.0]
    monkeypatch.setattr(_client.time, "monotonic", lambda: now[0])
    server.expires_in = 30
    backend.read("db")
    now[0] += 14
    backend.read("db")
    assert server.logins == 1
    now[0] += 2
    backend.read("db")
    assert server.logins == 2


def test_wrong_credentials_fail_without_leaking_them(server):
    backend = _backend(server, client_secret="wrong-secret-value")
    with pytest.raises(InfisicalAuthError, match="refused the Universal Auth login") as caught:
        backend.test()
    assert "wrong-secret-value" not in str(caught.value)
    assert caught.value.status == 401


def test_a_fresh_token_refused_again_is_an_auth_error(server, backend):
    backend.read("db")
    server.scripted[("GET", "/api/v4/secrets")] = [
        _error(401, "Token expired", "UnauthorizedError"),
        _error(401, "Token revoked", "UnauthorizedError"),
    ]
    with pytest.raises(InfisicalAuthError, match="refused a fresh access token"):
        backend.read("db")


def test_a_login_answer_without_a_token_is_an_auth_error(server, backend):
    server.scripted[("POST", "/api/v1/auth/universal-auth/login")] = [
        httpx.Response(200, json={"expiresIn": 10})
    ]
    with pytest.raises(InfisicalAuthError, match="no access token"):
        backend.read("db")


def test_server_errors_do_not_echo_the_values_sent(server, backend):
    server.scripted[("POST", "/api/v4/secrets/batch")] = [
        _error(500, "could not store 'top-secret-value' for you", "InternalServerError")
    ]
    with pytest.raises(InfisicalError) as caught:
        backend.write("db", {"password": "top-secret-value"})
    assert "top-secret-value" not in str(caught.value)
    assert caught.value.status == 500


def test_a_validation_error_list_is_quoted_briefly(server, backend):
    issues = [{"code": "custom", "message": "x" * 1000}]
    server.scripted[("GET", "/api/v4/secrets")] = [
        httpx.Response(422, json={"statusCode": 422, "message": issues})
    ]
    with pytest.raises(InfisicalError) as caught:
        backend.read("db")
    assert len(str(caught.value)) < 450


def test_an_unexpected_body_is_reported(server, backend):
    server.scripted[("GET", "/api/v4/secrets")] = [httpx.Response(200, text="<html>")]
    with pytest.raises(InfisicalError, match="unexpected body"):
        backend.read("db")
    server.scripted[("GET", "/api/v4/secrets")] = [httpx.Response(200, json={"secrets": 3})]
    with pytest.raises(InfisicalError, match="without a list"):
        backend.read("db")


def test_rate_limits_are_waited_out(server):
    waits: list[float] = []
    backend = InfisicalBackend(
        InfisicalConfig.from_dict(CONFIG), transport=server.transport(), sleep=waits.append
    )
    server.scripted[("GET", "/api/v4/secrets")] = [
        httpx.Response(429, headers={"Retry-After": "2"}, json={"message": "slow down"}),
        httpx.Response(429, json={"message": "slow down"}),
    ]
    assert backend.read("db") is None
    assert waits == [2.0, 1.0]


def test_a_rate_limit_that_persists_is_an_error(server, backend):
    server.scripted[("GET", "/api/v4/secrets")] = [
        httpx.Response(429, json={"message": "slow down"}) for _ in range(4)
    ]
    with pytest.raises(InfisicalError, match="HTTP 429"):
        backend.read("db")


def test_retry_after_is_bounded():
    def response(value: str) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": value})

    assert retry_after(response("3600")) == 10.0
    assert retry_after(response("-5")) == 0.5
    assert retry_after(response("nan")) == 1.0
    assert retry_after(response("soon")) == 1.0
    assert retry_after(response("Wed, 21 Oct 2015 07:28:00 GMT")) == 0.5
    assert retry_after(response("Wed, 21 Oct 9999999999 07:28:00 GMT")) == 1.0


def test_retry_after_may_be_a_date():
    when = format_datetime(datetime.now(UTC) + timedelta(seconds=8), usegmt=True)
    assert 5 < retry_after(httpx.Response(429, headers={"Retry-After": when})) <= 8


@pytest.mark.parametrize("status", [200, 400, 403])
def test_a_body_nested_too_deeply_is_an_error_not_a_crash(server, backend, status):
    deep = b"[" * 100_000 + b"]" * 100_000
    server.scripted[("GET", "/api/v4/secrets")] = [
        httpx.Response(status, content=deep, headers={"Content-Type": "application/json"})
    ]
    with pytest.raises(InfisicalError):
        backend.read("db")


def test_redirects_are_not_followed(server, backend):
    server.scripted[("GET", "/api/v4/secrets")] = [
        httpx.Response(307, headers={"Location": "https://elsewhere.example.test/"})
    ]
    with pytest.raises(InfisicalError, match="redirect"):
        backend.read("db")
    assert all("elsewhere" not in path for _, path in server.requests)


def test_an_unreachable_server_is_reported_without_credentials():
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    backend = InfisicalBackend(
        InfisicalConfig.from_dict(CONFIG), transport=httpx.MockTransport(refuse)
    )
    with pytest.raises(InfisicalError, match="Cannot reach Infisical") as caught:
        backend.read("db")
    assert CLIENT_SECRET not in str(caught.value)


def test_a_change_held_for_approval_is_an_error(server, backend):
    server.approval = True
    with pytest.raises(InfisicalError, match="for approval"):
        backend.write("db", {"password": "x"})


def test_test_logs_in_afresh_and_checks_the_environment(server, backend):
    backend.test()
    backend.test()
    assert server.logins == 2
    with pytest.raises(InfisicalNotFoundError):
        _backend(server, environment="staging").test()
    with pytest.raises(InfisicalNotFoundError):
        _backend(server, project_id="00000000-0000-4000-8000-00000000dead").test()


def test_test_passes_before_the_base_path_exists(server):
    _backend(server, base_path="/not/yet").test()


@pytest.mark.parametrize(
    "secret", ['pa"ss', "back\\slash", "two\nlines", "žluť kůň", 'hegemony-json:" padded "']
)
def test_scrub_masks_a_secret_echoed_inside_a_structured_error(secret):
    response = httpx.Response(
        400, json={"message": [{"path": ["value"], "received": secret, "note": "bad"}]}
    )
    message = scrub(server_message(response), [secret])
    assert "***" in message and "bad" in message
    assert secret not in message
    assert json.dumps(secret)[1:-1] not in message
    assert json.dumps(secret, ensure_ascii=False)[1:-1] not in message


def test_scrub_masks_every_secret_and_shortens():
    text = scrub("a secret-1 b secret-12 c " + "x" * 1000, ["secret-1", "secret-12", ""])
    assert "secret-1" not in text
    assert text.endswith("...")
    assert len(text) == 300


# --- review fixes: token masking, direct config, odd lifetimes, key length, pruning ---


def test_an_error_masks_the_token_its_request_carried_after_a_renewal(server):
    holder: dict[str, InfisicalBackend] = {}
    first = True

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal first
        if request.url.path == "/api/v4/secrets" and first:
            first = False
            used = request.headers["Authorization"].removeprefix("Bearer ")
            # Another thread renews the token while this request is out.
            holder["backend"]._client.login()
            return _error(500, f"internal error for token {used}", "InternalServerError")
        return server.handle(request)

    backend = InfisicalBackend(
        InfisicalConfig.from_dict(CONFIG),
        transport=httpx.MockTransport(handle),
        sleep=lambda _seconds: None,
    )
    holder["backend"] = backend
    with pytest.raises(InfisicalError) as caught:
        backend.read("db")
    assert "tok-1" not in str(caught.value)
    assert "***" in str(caught.value)


def test_a_config_built_directly_refuses_http_without_the_opt_in():
    def build(allow: bool) -> InfisicalConfig:
        return InfisicalConfig(
            site_url="http://infisical.internal",
            client_id=CLIENT_ID,
            client_secret=CLIENT_SECRET,
            project_id=PROJECT,
            environment="prod",
            allow_insecure_http=allow,
        )

    with pytest.raises(ValueError, match="not HTTPS"):
        build(False)
    assert build(True).site_url == "http://infisical.internal"


@pytest.mark.parametrize("expires_in", [10**400, True, "3600"])
def test_a_token_lifetime_that_is_no_usable_number_keeps_the_token(server, backend, expires_in):
    server.expires_in = expires_in
    server.put("/hegemony/db", password="x")

    assert backend.read("db") == {"password": "x"}
    assert backend.read("db") == {"password": "x"}
    assert server.logins == 1


def test_key_length_counts_utf16_code_units_as_infisical_does():
    assert check_secret_name("k" * 500) == "k" * 500
    with pytest.raises(ValueError, match="UTF-16"):
        check_secret_name("k" * 499 + "\U0001f600")


def test_pruning_deletes_the_folder_by_its_id(server, backend):
    backend.write("orgs/gone", {"password": "x"})
    gone = server.folder_id("/hegemony/orgs/gone")

    backend.delete("orgs/gone")

    assert server.count("DELETE", f"/api/v2/folders/{gone}") == 1
    assert "/hegemony/orgs/gone" not in server.folders


def test_pruning_spares_a_folder_made_again_under_the_same_name(server, backend):
    backend.write("orgs/gone", {"password": "x"})
    real_list = server.list_secrets

    def list_then_replace(scope: dict[str, Any]) -> httpx.Response:
        response = real_list(scope)
        if scope["secretPath"] == "/hegemony/orgs/gone" and not server.secrets.get(
            "/hegemony/orgs/gone"
        ):
            # Between the emptiness check and the delete, someone replaces the
            # folder with an empty one of their own under the same name.
            del server.folders["/hegemony/orgs/gone"]
            server._folder_ids.pop("/hegemony/orgs/gone")
            server.add_folder("/hegemony/orgs/gone", "made by hand")
        return response

    server.list_secrets = list_then_replace  # type: ignore[method-assign]
    backend.delete("orgs/gone")

    assert server.folders["/hegemony/orgs/gone"] == "made by hand"


def test_the_fake_trims_keys_like_javascript():
    assert _js_key_trim("key\x85") == "key\x85"
    assert _js_key_trim("　key ") == "key"
    with pytest.raises(ValueError, match="surrounding whitespace"):
        check_secret_name(" key")
    assert check_secret_name("key\x85") == "key\x85"
