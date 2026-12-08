# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""The Conjur backend's logic, against an in-memory stand-in for the Conjur REST API.

A real Conjur server is exercised by ``tests/integration/test_conjur_integration.py``.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import unquote

import httpx
import pytest

from hegemony_secret_conjur import (
    ConjurAuthError,
    ConjurBackend,
    ConjurConfig,
    ConjurError,
    ConjurPermissionError,
    _api,
    backend as backend_module,
    build_conjur_backend,
    register,
)
from hegemony_secret_conjur._api import ConjurApi
from hegemony_secret_conjur.backend import (
    declare_policy,
    delete_policy,
    parse_variable_page,
    split_path,
)

ACCOUNT = "acme"
LOGIN = "host/hegemony/app"
API_KEY = "test-api-key-not-real"
TOKEN = base64.b64encode(b'{"protected":"not-a-real-token"}').decode()

CONFIG = {
    "url": "https://conjur.example.test",
    "account": ACCOUNT,
    "login": LOGIN,
    "api_key": API_KEY,
}

_DECLARE = re.compile(r'- !variable\n  id: (".*")\n')
_DELETE = re.compile(r'- !delete\n  record: !variable (".*")\n')


class FakeConjur:
    """The part of the Conjur API the backend uses, over in-memory variables.

    Variable ids are full ids (branch included). ``visible`` limits what the login
    can see, as Conjur lists only resources the role has a privilege on.
    """

    def __init__(self, branch: str = "hegemony") -> None:
        self.branch = branch
        self.variables: dict[str, list[str]] = {}
        self.requests: list[httpx.Request] = []
        self.logins = 0
        self.tokens_issued: list[str] = []
        self.valid_tokens: set[str] = set()
        self.can_load_policy = True
        self.can_update = True
        self.can_execute = True
        self.visible: set[str] | None = None
        self.fail_with: dict[str, httpx.Response] = {}

    # --- helpers for tests ---

    def declare(self, variable_id: str, *values: str) -> None:
        self.variables[variable_id] = list(values)

    def calls(self, method: str, path_prefix: str = "") -> list[httpx.Request]:
        return [
            request
            for request in self.requests
            if request.method == method and unquote(request.url.path).startswith(path_prefix)
        ]

    def policy_loads(self) -> list[tuple[str, str]]:
        return [
            (request.method, request.content.decode())
            for request in self.requests
            if request.url.path.startswith("/policies/")
        ]

    # --- the server ---

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        raw = request.url.raw_path.decode().split("?", 1)[0]
        parts = raw.split("/")
        for prefix, response in self.fail_with.items():
            if unquote(raw).startswith(prefix):
                return response
        if parts[1] == "authn":
            return self._authn(request, parts)
        header = request.headers.get("Authorization", "")
        match = re.fullmatch(r'Token token="(.*)"', header)
        if not match or match.group(1) not in self.valid_tokens:
            return httpx.Response(401, text="Unauthorized")
        if parts[1] == "resources":
            return self._resources(request, parts)
        if parts[1] == "secrets":
            return self._secrets(request, parts)
        if parts[1] == "policies":
            return self._policies(request, parts)
        return httpx.Response(404)

    def _authn(self, request: httpx.Request, parts: list[str]) -> httpx.Response:
        assert request.method == "POST"
        assert request.headers.get("Accept-Encoding") == "base64"
        account, login = unquote(parts[2]), unquote(parts[3])
        if account != ACCOUNT or login != LOGIN or request.content != API_KEY.encode():
            return httpx.Response(401)
        self.logins += 1
        token = base64.b64encode(f'{{"n":{self.logins}}}'.encode()).decode()
        self.tokens_issued.append(token)
        self.valid_tokens.add(token)
        return httpx.Response(200, text=token)

    def _visible(self, variable_id: str) -> bool:
        return self.visible is None or variable_id in self.visible

    def _resources(self, request: httpx.Request, parts: list[str]) -> httpx.Response:
        assert unquote(parts[2]) == ACCOUNT and parts[3] == "variable"
        limit = int(request.url.params.get("limit", "1000"))
        if limit > 1000:
            return httpx.Response(422, json={"error": {"message": "Limit too large"}})
        offset = int(request.url.params.get("offset", "0"))
        ids = sorted(i for i in self.variables if self._visible(i))
        page = [
            {
                "id": f"{ACCOUNT}:variable:{i}",
                "owner": f"{ACCOUNT}:policy:{self.branch}",
                "secrets": [{"version": n + 1} for n in range(len(self.variables[i]))],
            }
            for i in ids[offset : offset + limit]
        ]
        return httpx.Response(200, json=page)

    def _secrets(self, request: httpx.Request, parts: list[str]) -> httpx.Response:
        assert unquote(parts[2]) == ACCOUNT and parts[3] == "variable"
        assert len(parts) == 5, "the variable id must be one percent-encoded segment"
        variable_id = unquote(parts[4])
        if variable_id not in self.variables or not self._visible(variable_id):
            return httpx.Response(404, json={"error": {"message": "not found"}})
        if request.method == "GET":
            if not self.can_execute:
                return httpx.Response(403, json={"error": {"message": "Forbidden"}})
            values = self.variables[variable_id]
            if not values:
                return httpx.Response(404, json={"error": {"message": "is empty"}})
            return httpx.Response(200, content=values[-1].encode())
        assert request.headers.get("Content-Type") == "application/octet-stream"
        if not self.can_update:
            return httpx.Response(403, json={"error": {"message": "Forbidden"}})
        if not request.content:
            return httpx.Response(422, json={"error": {"message": "'value' may not be empty"}})
        self.variables[variable_id].append(request.content.decode())
        return httpx.Response(201)

    def _policies(self, request: httpx.Request, parts: list[str]) -> httpx.Response:
        assert unquote(parts[2]) == ACCOUNT and parts[3] == "policy"
        branch = unquote(parts[4])
        if not self.can_load_policy:
            return httpx.Response(404, json={"error": {"message": f"Policy '{branch}' not found"}})
        prefix = "" if branch == "root" else f"{branch}/"
        body = request.content.decode()
        declared = [json.loads(m) for m in _DECLARE.findall(body)]
        deleted = [json.loads(m) for m in _DELETE.findall(body)]
        # Every line of the policy is one of the two statements.
        assert len(declared) * 2 + len(deleted) * 2 == body.count("\n"), body
        if deleted and request.method != "PATCH":
            return httpx.Response(422, json={"error": {"message": "!delete needs PATCH"}})
        for relative in declared:
            self.variables.setdefault(prefix + relative, [])
        for relative in deleted:
            self.variables.pop(prefix + relative, None)
        return httpx.Response(201, json={"created_roles": {}, "version": 2})


@pytest.fixture
def server() -> FakeConjur:
    return FakeConjur()


def make(server: FakeConjur, **overrides: Any) -> ConjurBackend:
    config = ConjurConfig.from_dict({**CONFIG, **overrides})
    return ConjurBackend(config, transport=httpx.MockTransport(server))


@pytest.fixture
def backend(server: FakeConjur) -> ConjurBackend:
    return make(server)


# --- registration and config -------------------------------------------------------


def test_register_declares_the_backend_type() -> None:
    calls: list[dict[str, Any]] = []

    class Registry:
        api_version = 1

        def register_backend_type(self, **kwargs: Any) -> None:
            calls.append(kwargs)

    register(Registry())

    (call,) = calls
    assert call["backend_type"] == "conjur"
    schema = call["config_schema"]
    assert set(schema["required"]) == {"url", "account", "login", "api_key"}
    assert schema["properties"]["api_key"]["x_secret_ref"] is True
    assert isinstance(call["factory"](dict(CONFIG)), ConjurBackend)


def test_config_defaults_and_repr_hides_the_api_key() -> None:
    config = ConjurConfig.from_dict({**CONFIG, "url": "https://conjur.example.test/"})

    assert config.url == "https://conjur.example.test"
    assert config.policy_branch == "hegemony"
    assert config.variable_prefix == "hegemony/"
    assert config.timeout == 30
    assert API_KEY not in repr(config)
    assert isinstance(build_conjur_backend(dict(CONFIG)), ConjurBackend)


@pytest.mark.parametrize("missing", ["url", "account", "login", "api_key"])
def test_config_requires(missing: str) -> None:
    with pytest.raises(ValueError, match=f"missing {missing}"):
        ConjurConfig.from_dict({k: v for k, v in CONFIG.items() if k != missing})


@pytest.mark.parametrize(
    "url",
    [
        "conjur.example.test",
        "ftp://conjur.example.test",
        "https://admin:hunter2@conjur.example.test",
        "https://conjur.example.test/?q=1",
        "https://conjur.example.test/#f",
        "https://conjur.example.test/a\nb",
        "https://",
    ],
)
def test_config_refuses_a_bad_url(url: str) -> None:
    with pytest.raises(ValueError, match="https://") as caught:
        ConjurConfig.from_dict({**CONFIG, "url": url})
    assert "hunter2" not in str(caught.value)


def test_plain_http_needs_an_explicit_opt_in() -> None:
    with pytest.raises(ValueError, match="allow_insecure_http"):
        ConjurConfig.from_dict({**CONFIG, "url": "http://conjur.example.test"})

    config = ConjurConfig.from_dict(
        {**CONFIG, "url": "http://conjur.example.test", "allow_insecure_http": "true"}
    )
    assert config.allow_insecure_http is True


def test_a_config_built_directly_refuses_http_without_the_opt_in() -> None:
    def build(allow: bool) -> ConjurConfig:
        return ConjurConfig(
            url="http://conjur.example.test",
            account=ACCOUNT,
            login=LOGIN,
            api_key=API_KEY,
            allow_insecure_http=allow,
        )

    with pytest.raises(ValueError, match="allow_insecure_http"):
        build(False)
    assert build(True).url == "http://conjur.example.test"


@pytest.mark.parametrize("account", ["a/b", "a:b", "a b"])
def test_config_refuses_a_bad_account(account: str) -> None:
    with pytest.raises(ValueError, match="account"):
        ConjurConfig.from_dict({**CONFIG, "account": account})


@pytest.mark.parametrize("branch", ["a//b", "../root", "a/./b", "a\nb"])
def test_config_refuses_a_bad_policy_branch(branch: str) -> None:
    with pytest.raises(ValueError, match="policy_branch"):
        ConjurConfig.from_dict({**CONFIG, "policy_branch": branch})


def test_config_policy_branch_forms() -> None:
    nested = ConjurConfig.from_dict({**CONFIG, "policy_branch": "/apps/hegemony/"})
    root = ConjurConfig.from_dict({**CONFIG, "policy_branch": "root"})

    assert nested.policy_branch == "apps/hegemony"
    assert nested.variable_prefix == "apps/hegemony/"
    assert root.variable_prefix == ""


@pytest.mark.parametrize(("value", "expected"), [(None, 30), ("", 30), (" 5 ", 5), (7, 7)])
def test_config_timeout(value: Any, expected: int) -> None:
    assert ConjurConfig.from_dict({**CONFIG, "timeout": value}).timeout == expected


@pytest.mark.parametrize("value", ["soon", 0, True])
def test_config_refuses_a_bad_timeout(value: Any) -> None:
    with pytest.raises(ValueError, match="timeout"):
        ConjurConfig.from_dict({**CONFIG, "timeout": value})


# --- paths and policy text ---------------------------------------------------------


@pytest.mark.parametrize("path", ["", "/", "a//b", "../x", "a/../b", "a/./b", "a/b\x00", "a/ b", 7])
def test_malformed_paths_are_refused(backend: ConjurBackend, path: Any) -> None:
    with pytest.raises(ValueError, match="Conjur secret path"):
        backend.read(path)
    with pytest.raises(ValueError, match="Conjur secret path"):
        backend.write(path, {"a": "b"})
    with pytest.raises(ValueError, match="Conjur secret path"):
        backend.delete(path)


def test_split_path_ignores_surrounding_slashes() -> None:
    assert split_path("/orgs/acme/db/") == ["orgs", "acme", "db"]
    assert split_path("legacy store/core switch") == ["legacy store", "core switch"]


def test_policy_text_quotes_every_id() -> None:
    awkward = 'a: b/"q" \\ ✓ #x/- !host'

    declared = declare_policy([awkward])
    deleted = delete_policy([awkward])

    assert declared == f"- !variable\n  id: {json.dumps(awkward, ensure_ascii=False)}\n"
    assert deleted == f"- !delete\n  record: !variable {json.dumps(awkward, ensure_ascii=False)}\n"
    assert json.loads(_DECLARE.findall(declared)[0]) == awkward


def test_parse_variable_page_skips_what_is_not_a_variable() -> None:
    page = [
        {"id": "acme:variable:a/b", "secrets": [{"version": 1}]},
        {"id": "acme:variable:a/c", "secrets": []},
        {"id": "acme:variable:a/d"},
        {"id": "acme:host:a/e", "secrets": [{"version": 1}]},
        {"id": "other:variable:a/f", "secrets": [{"version": 1}]},
        {"id": 7},
        "junk",
    ]

    assert parse_variable_page(page, "acme") == [("a/b", True), ("a/c", False), ("a/d", False)]
    with pytest.raises(ConjurError, match="list"):
        parse_variable_page({"error": "x"}, "acme")


# --- read --------------------------------------------------------------------------


def test_read_returns_the_variables_directly_under_the_path(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/orgs/acme/db/username", "admin")
    server.declare("hegemony/orgs/acme/db/password", "old", "hunter2")
    server.declare("hegemony/orgs/acme/db/empty")  # declared, never set
    server.declare("hegemony/orgs/acme/db/nested/key", "deeper")  # another secret
    server.declare("hegemony/orgs/acme/dbx/key", "neighbour")
    server.declare("other/orgs/acme/db/username", "outside the branch")

    assert backend.read("orgs/acme/db") == {"password": "hunter2", "username": "admin"}
    assert backend.read("orgs/acme/db/nested") == {"key": "deeper"}


def test_read_sends_the_token_and_encodes_ids(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/legacy store/core switch/password", "hunter2")

    assert backend.read("legacy store/core switch") == {"password": "hunter2"}

    (fetch,) = server.calls("GET", "/secrets/")
    assert fetch.url.raw_path == (
        b"/secrets/acme/variable/hegemony%2Flegacy%20store%2Fcore%20switch%2Fpassword"
    )
    assert fetch.headers["Authorization"] == f'Token token="{server.tokens_issued[0]}"'
    (login,) = server.calls("POST", "/authn/")
    assert login.url.raw_path == b"/authn/acme/host%2Fhegemony%2Fapp/authenticate"


def test_read_missing_secret_is_none(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/orgs/acme/db/password")

    assert backend.read("orgs/acme/db") is None
    assert backend.read("orgs/nobody") is None


def test_read_skips_a_variable_deleted_since_the_listing(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/a", "1")
    server.declare("hegemony/db/b", "2")
    server.fail_with["/secrets/acme/variable/hegemony/db/b"] = httpx.Response(404)

    assert backend.read("db") == {"a": "1"}


def test_read_without_execute_is_a_permission_error(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.can_execute = False

    with pytest.raises(ConjurPermissionError, match="HTTP 403") as caught:
        backend.read("db")
    assert "hunter2" not in str(caught.value)


def test_a_login_that_may_update_but_not_read_still_writes(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.can_execute = False

    backend.write("db", {"password": "rotated"})

    assert server.variables["hegemony/db/password"][-1] == "rotated"


@pytest.mark.parametrize("status", [200, 500])
def test_a_listing_nested_too_deeply_is_an_error_not_a_crash(
    server: FakeConjur,
    backend: ConjurBackend,
    status: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Whether a given depth overflows depends on the machine's stack, so the
    # decoder is made to fail the way it does when it runs out.
    def too_deep(self: httpx.Response, **kwargs: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded while decoding a JSON array")

    server.fail_with["/resources/"] = httpx.Response(status, content=b"[[[]]]")
    monkeypatch.setattr(httpx.Response, "json", too_deep)
    with pytest.raises(ConjurError):
        backend.list("")


def test_read_of_binary_data_is_an_error(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/db/blob", "x")
    server.fail_with["/secrets/acme/variable/hegemony/db/blob"] = httpx.Response(
        200, content=b"\xff\xfe"
    )

    with pytest.raises(ConjurError, match="not UTF-8"):
        backend.read("db")


def test_server_error_is_raised_with_conjurs_message(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.fail_with["/resources/"] = httpx.Response(
        500, json={"error": {"code": "internal", "message": "database\nis down"}}
    )

    with pytest.raises(ConjurError, match=r"HTTP 500\): database is down") as caught:
        backend.read("db")
    assert not isinstance(caught.value, ConjurPermissionError)
    assert caught.value.status_code == 500


def test_listing_that_is_not_json_is_an_error(server: FakeConjur, backend: ConjurBackend) -> None:
    server.fail_with["/resources/"] = httpx.Response(200, text="<html>")

    with pytest.raises(ConjurError, match="invalid JSON"):
        backend.list("")


def test_listing_pages_through_every_variable(
    server: FakeConjur, backend: ConjurBackend, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backend_module, "PAGE_SIZE", 2)
    for name in "abcde":
        server.declare(f"hegemony/db/{name}", name)

    assert backend.read("db") == {name: name for name in "abcde"}
    offsets = [r.url.params["offset"] for r in server.calls("GET", "/resources/")]
    assert offsets == ["0", "2", "4"]


# --- write -------------------------------------------------------------------------


def test_write_declares_new_variables_then_sets_them(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    backend.write("orgs/acme/db", {"username": "admin", "password": "hunter2"})

    assert server.variables == {
        "hegemony/orgs/acme/db/username": ["admin"],
        "hegemony/orgs/acme/db/password": ["hunter2"],
    }
    ((method, policy),) = server.policy_loads()
    assert method == "POST"
    assert policy == declare_policy(["orgs/acme/db/username", "orgs/acme/db/password"])
    (load,) = server.calls("POST", "/policies/")
    assert load.url.raw_path == b"/policies/acme/policy/hegemony"


def test_write_replaces_the_keys(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/db/username", "admin")
    server.declare("hegemony/db/password", "hunter2")
    server.declare("hegemony/db/old", "x")
    server.declare("hegemony/db/declared")  # empty: a key too, so removed

    backend.write("db", {"password": "rotated", "username": "admin", "new": "n"})

    assert backend.read("db") == {"password": "rotated", "username": "admin", "new": "n"}
    assert "hegemony/db/old" not in server.variables
    assert "hegemony/db/declared" not in server.variables
    loads = server.policy_loads()
    assert loads == [
        ("POST", declare_policy(["db/new"])),
        ("PATCH", delete_policy(["db/declared", "db/old"])),
    ]


def test_write_does_not_rewrite_unchanged_values(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/username", "admin")
    server.declare("hegemony/db/password", "hunter2")

    backend.write("db", {"username": "admin", "password": "rotated"})

    assert server.variables["hegemony/db/username"] == ["admin"]
    assert server.variables["hegemony/db/password"] == ["hunter2", "rotated"]
    assert server.policy_loads() == []


def test_write_fills_a_declared_but_empty_variable_without_policy(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/password")
    server.can_load_policy = False

    backend.write("db", {"password": "hunter2"})

    assert server.variables["hegemony/db/password"] == ["hunter2"]


def test_write_stores_values_as_text(server: FakeConjur, backend: ConjurBackend) -> None:
    backend.write("db", {"port": 22, "multi": "a\nb ✓ =&"})

    assert backend.read("db") == {"port": "22", "multi": "a\nb ✓ =&"}


def test_write_under_the_root_branch(server: FakeConjur) -> None:
    backend = make(server, policy_branch="root")

    backend.write("db", {"password": "hunter2"})

    assert server.variables == {"db/password": ["hunter2"]}
    (load,) = server.calls("POST", "/policies/")
    assert load.url.raw_path == b"/policies/acme/policy/root"


def test_write_under_a_nested_branch(server: FakeConjur) -> None:
    backend = make(server, policy_branch="apps/hegemony")

    backend.write("db", {"password": "hunter2"})

    assert server.variables == {"apps/hegemony/db/password": ["hunter2"]}
    (load,) = server.calls("POST", "/policies/")
    assert load.url.raw_path == b"/policies/acme/policy/apps%2Fhegemony"


@pytest.mark.parametrize("key", ["", "a/b", ".", "..", "a\tb", 7])
def test_write_refuses_a_bad_key(server: FakeConjur, backend: ConjurBackend, key: Any) -> None:
    with pytest.raises(ValueError, match="keys"):
        backend.write("db", {key: "x"})
    assert server.requests == []


def test_write_refuses_an_empty_value(server: FakeConjur, backend: ConjurBackend) -> None:
    with pytest.raises(ValueError, match="empty value.*password"):
        backend.write("db", {"username": "admin", "password": ""})
    assert server.requests == []


def test_write_refuses_no_keys(server: FakeConjur, backend: ConjurBackend) -> None:
    with pytest.raises(ValueError, match="at least one key"):
        backend.write("db", {})


def test_write_of_a_new_key_without_policy_rights(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.can_load_policy = False

    with pytest.raises(ConjurPermissionError, match="cannot load policy into branch") as caught:
        backend.write("db", {"password": "rotated", "username": "admin"})

    message = str(caught.value)
    assert "create privilege" in message and "already exist" in message
    assert "rotated" not in message
    # Refused before any value changed.
    assert server.variables["hegemony/db/password"] == ["hunter2"]


def test_write_removing_a_key_without_policy_rights_says_what_is_left(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.declare("hegemony/db/username", "admin")
    server.can_load_policy = False

    with pytest.raises(ConjurPermissionError, match="keys username are still there"):
        backend.write("db", {"password": "rotated"})

    assert server.variables["hegemony/db/password"] == ["hunter2", "rotated"]


def test_write_without_update_privilege(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.can_update = False

    with pytest.raises(ConjurPermissionError, match="update privilege") as caught:
        backend.write("db", {"password": "rotated"})
    assert "rotated" not in str(caught.value)


def test_write_refused_value_is_an_error_without_the_value(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.fail_with["/secrets/"] = httpx.Response(
        422, json={"error": {"message": "'value' may not be empty"}}
    )

    with pytest.raises(ConjurError, match="HTTP 422") as caught:
        backend.write("db", {"password": "s3cret-value"})
    assert "s3cret-value" not in str(caught.value)


def test_policy_syntax_error_is_reported(server: FakeConjur, backend: ConjurBackend) -> None:
    server.fail_with["/policies/"] = httpx.Response(
        422, json={"error": {"code": "policy_invalid", "message": "bad policy"}}
    )

    with pytest.raises(ConjurError, match="bad policy"):
        backend.write("db", {"password": "x"})


# --- delete ------------------------------------------------------------------------


def test_delete_removes_every_variable_of_the_secret(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.declare("hegemony/db/empty")
    server.declare("hegemony/db/nested/key", "kept")

    backend.delete("db")

    assert server.variables == {"hegemony/db/nested/key": ["kept"]}
    assert server.policy_loads() == [("PATCH", delete_policy(["db/empty", "db/password"]))]


def test_delete_of_a_missing_secret_is_not_an_error(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/db/empty")
    server.can_load_policy = False

    backend.delete("db")
    backend.delete("nothing/here")

    assert server.policy_loads() == []


def test_delete_without_policy_rights(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/db/password", "hunter2")
    server.can_load_policy = False

    with pytest.raises(ConjurPermissionError, match="update privilege"):
        backend.delete("db")


# --- list --------------------------------------------------------------------------


def test_list_turns_variable_ids_into_folders_and_secrets(
    server: FakeConjur, backend: ConjurBackend
) -> None:
    server.declare("hegemony/orgs/acme/secrets/db/password", "1")
    server.declare("hegemony/orgs/acme/secrets/db/username", "1")
    server.declare("hegemony/orgs/acme/secrets/lab/router-1/password", "2")
    server.declare("hegemony/orgs/acme/secrets/declared/password")
    server.declare("hegemony/shared/value", "3")
    server.declare("hegemony/loose", "no secret path")
    server.declare("other/orgs/x/password", "outside")

    assert sorted(backend.list("")) == ["orgs/", "shared"]
    assert sorted(backend.list("orgs/acme/secrets")) == ["db", "lab/"]
    assert sorted(backend.list("/orgs/acme/secrets/")) == ["db", "lab/"]
    assert backend.list("orgs/nobody") == []


def test_list_shows_only_what_the_login_can_see(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/fixed/db/password", "1")
    server.declare("hegemony/hidden/db/password", "2")
    server.visible = {"hegemony/fixed/db/password"}

    assert backend.list("") == ["fixed/"]


def test_list_refuses_a_malformed_path(backend: ConjurBackend) -> None:
    with pytest.raises(ValueError, match="Conjur secret path"):
        backend.list("a//b")


# --- authentication ----------------------------------------------------------------


def test_token_is_reused_then_renewed(server: FakeConjur) -> None:
    now = [1000.0]
    api = ConjurApi(
        url=CONFIG["url"],
        account=ACCOUNT,
        login=LOGIN,
        api_key=API_KEY,
        timeout=5,
        transport=httpx.MockTransport(server),
        clock=lambda: now[0],
    )

    first = api.token()
    now[0] += _api.TOKEN_REFRESH_SECONDS - 1
    assert api.token() == first
    now[0] += 1
    assert api.token() != first
    assert server.logins == 2


def test_a_401_gets_a_new_token_once(server: FakeConjur, backend: ConjurBackend) -> None:
    server.declare("hegemony/db/password", "hunter2")
    backend.read("db")
    # Revoked on the server, still fresh in the backend.
    server.valid_tokens.clear()

    assert backend.read("db") == {"password": "hunter2"}
    assert server.logins == 2


def test_a_second_401_is_an_auth_error(server: FakeConjur, backend: ConjurBackend) -> None:
    server.fail_with["/resources/"] = httpx.Response(401)

    with pytest.raises(ConjurAuthError, match="fresh access token") as caught:
        backend.read("db")
    assert server.logins == 2
    for token in server.tokens_issued:
        assert token not in str(caught.value)


def test_wrong_api_key_is_an_auth_error_without_the_key(server: FakeConjur) -> None:
    backend = make(server, api_key="wrong-key-not-real")

    with pytest.raises(ConjurAuthError, match="refused the login 'host/hegemony/app'") as caught:
        backend.test()
    assert "wrong-key-not-real" not in str(caught.value)
    assert API_KEY not in str(caught.value)


def test_empty_token_is_an_auth_error(server: FakeConjur, backend: ConjurBackend) -> None:
    server.fail_with["/authn/"] = httpx.Response(200, text="")

    with pytest.raises(ConjurAuthError, match="empty access token"):
        backend.test()


def test_authn_server_error_is_reported(server: FakeConjur, backend: ConjurBackend) -> None:
    server.fail_with["/authn/"] = httpx.Response(503, text="maintenance")

    with pytest.raises(ConjurError, match="HTTP 503"):
        backend.test()


def test_check_logs_in_afresh_and_lists(server: FakeConjur, backend: ConjurBackend) -> None:
    backend.test()
    backend.test()

    assert server.logins == 2
    listings = server.calls("GET", "/resources/")
    assert [r.url.params["limit"] for r in listings] == ["1", "1"]


def test_check_reports_a_refused_listing(server: FakeConjur, backend: ConjurBackend) -> None:
    server.fail_with["/resources/"] = httpx.Response(403, json={"error": {"message": "no"}})

    with pytest.raises(ConjurPermissionError, match="list the variables"):
        backend.test()


# --- transport ---------------------------------------------------------------------


def test_redirect_is_not_followed(server: FakeConjur, backend: ConjurBackend) -> None:
    server.fail_with["/authn/"] = httpx.Response(
        307, headers={"Location": "https://elsewhere.example.test/authn"}
    )

    with pytest.raises(ConjurError, match="redirect to https://elsewhere") as caught:
        backend.test()
    assert API_KEY not in str(caught.value)
    assert len(server.requests) == 1


def test_unreachable_server_is_a_conjur_error() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    backend = ConjurBackend(
        ConjurConfig.from_dict(dict(CONFIG)), transport=httpx.MockTransport(refuse)
    )

    with pytest.raises(ConjurError, match="ConnectError: Connection refused") as caught:
        backend.test()
    assert caught.value.status_code is None
    backend.close()


def test_ca_cert_file_is_trusted_next_to_the_public_ones(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "test-ca")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    contexts: list[tuple[Any, ssl.SSLContext]] = []
    real = ssl.create_default_context

    def recording(*args: Any, **kwargs: Any) -> ssl.SSLContext:
        context = real(*args, **kwargs)
        contexts.append((kwargs.get("cafile", args[1] if len(args) > 1 else None), context))
        return context

    monkeypatch.setattr(_api.ssl, "create_default_context", recording)
    api = ConjurApi(
        url=CONFIG["url"],
        account=ACCOUNT,
        login=LOGIN,
        api_key=API_KEY,
        timeout=5,
        ca_cert_file=str(ca_file),
    )
    api.close()

    # The plugin's own context: the system's CAs (no cafile replacing them), plus ours.
    (cafile, context), *_ = contexts
    assert cafile is None
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    subjects = [cert["subject"] for cert in context.get_ca_certs()]
    assert ((("commonName", "test-ca"),),) in subjects

    with pytest.raises(FileNotFoundError):
        ConjurApi(
            url=CONFIG["url"],
            account=ACCOUNT,
            login=LOGIN,
            api_key=API_KEY,
            timeout=5,
            ca_cert_file=str(tmp_path / "missing.pem"),
        )
