# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Starting and talking to ``bw serve``, against a fake ``bw`` executable.

The fake answers the commands the plugin runs (``config``, ``--version``, ``login``,
``unlock``, ``serve``), records each call, and serves a tiny HTTP API on the Unix
socket it is given. The real CLI runs in the Vaultwarden integration tests.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import textwrap
from pathlib import Path
from typing import Any

import pytest

from hegemony_secret_bitwarden._bw import BitwardenCliError, BwServe, _last_line, parse_version

FAKE_BW = textwrap.dedent(
    """\
    import http.server, json, os, socket, socketserver, sys, time

    args = sys.argv[1:]
    with open(os.environ["FAKE_BW_LOG"], "a") as log:
        log.write(json.dumps({
            "args": args,
            "appdata": os.environ.get("BITWARDENCLI_APPDATA_DIR"),
            "env": sorted(k for k in os.environ if k.startswith(("BW_", "HEGEMONY_BW_"))),
            "ca": os.environ.get("NODE_EXTRA_CA_CERTS"),
        }) + "\\n")
    fail = os.environ.get("FAKE_BW_FAIL", "")
    if args[0] == fail:
        print("Error: something long\\n    at stack frame", file=sys.stderr)
        print(f"{fail} refused: client_id or client_secret is incorrect.", file=sys.stderr)
        sys.exit(1)
    if args == ["--version"]:
        print(os.environ.get("FAKE_BW_VERSION", "2026.11.1"))
    elif args[0] == "unlock":
        if os.environ.get(args[2]) != "pw":
            print("Invalid master password.", file=sys.stderr)
            sys.exit(1)
        print("" if fail == "empty-session" else "session-key", end="")
    elif args[0] == "serve":
        path = args[2][len("unix://"):]
        if fail == "serve-crash":
            print("Cannot serve: boom", file=sys.stderr)
            sys.exit(3)

        class Handler(http.server.BaseHTTPRequestHandler):
            unlocked = False

            def log_message(self, *a):
                pass

            def _answer(self, document):
                raw = json.dumps(document).encode()
                self.send_response(200 if document.get("success") else 400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                if self.headers.get("Host") != "localhost:8087":
                    self._answer({"success": False, "message": "bad host"})
                elif self.path == "/status":
                    locked = fail == "locked" or (
                        fail == "ignores-session" and not Handler.unlocked
                    )
                    status = "locked" if locked else "unlocked"
                    self._answer({"success": True, "data": {"template": {"status": status}}})
                elif self.path == "/unlock":
                    with open(os.environ["FAKE_BW_LOG"], "a") as log:
                        log.write(json.dumps({"args": ["POST /unlock"]}) + "\\n")
                    if fail == "ignores-session" and body == {"password": "pw"}:
                        Handler.unlocked = True
                        self._answer({"success": True, "data": {"raw": "session-key"}})
                    else:
                        self._answer({"success": False, "message": "Invalid master password."})
                elif self.path == "/die":
                    # As a crash can: the connection drops a moment before the
                    # process is gone.
                    self.request.shutdown(socket.SHUT_RDWR)
                    time.sleep(0.3)
                    os._exit(1)
                elif self.path == "/missing":
                    self._answer({"success": False, "message": "Not found."})
                elif self.path == "/text":
                    raw = b"Not Found"
                    self.send_response(404)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self._answer({"success": True, "data": {
                        "method": self.command, "path": self.path, "body": body,
                        "pid": os.getpid(), "session": os.environ.get("BW_SESSION"),
                    }})

            do_GET = do_POST = do_PUT = do_DELETE = _handle

        class Server(socketserver.UnixStreamServer):
            def get_request(self):
                request, _ = super().get_request()
                return request, ("local", 0)

        Server(path, Handler).serve_forever()
    """
)


@pytest.fixture
def fake_bw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    script = tmp_path / "fake_bw.py"
    script.write_text(FAKE_BW)
    executable = tmp_path / "bw"
    executable.write_text(f'#!/bin/sh\nexec {sys.executable} {script} "$@"\n')
    executable.chmod(0o755)
    monkeypatch.setenv("FAKE_BW_LOG", str(tmp_path / "calls.jsonl"))
    # A BW_ variable of the host process must not reach the CLI.
    monkeypatch.setenv("BW_SESSION", "host-session")
    return executable


def _calls(fake_bw: Path) -> list[dict[str, Any]]:
    log = fake_bw.parent / "calls.jsonl"
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def _serve(fake_bw: Path, **overrides: Any) -> BwServe:
    options: dict[str, Any] = {
        "bw_path": str(fake_bw),
        "server_url": "https://vault.example.test",
        "client_id": "user.test",
        "client_secret": "test-client-secret",
        "master_password": "pw",
        "timeout": 5,
        **overrides,
    }
    return BwServe(**options)


def test_first_request_logs_in_unlocks_and_serves_on_a_private_socket(fake_bw):
    serve = _serve(fake_bw, ca_cert_file="/etc/ssl/private-ca.pem")
    try:
        data = serve.request("PUT", "/object/item/x", query={"a": "b c"}, body={"k": "v"})
        assert data["method"] == "PUT"
        assert data["path"] == "/object/item/x?a=b+c"
        assert data["body"] == {"k": "v"}
        assert data["session"] == "session-key"

        calls = _calls(fake_bw)
        assert [c["args"][0] for c in calls] == ["config", "--version", "login", "unlock", "serve"]
        assert calls[0]["args"] == ["config", "server", "https://vault.example.test"]
        assert calls[2]["args"] == ["login", "--apikey"]
        assert calls[2]["env"] == ["BW_CLIENTID", "BW_CLIENTSECRET", "BW_NOINTERACTION"]
        assert calls[3]["env"] == ["BW_NOINTERACTION", "HEGEMONY_BW_MASTER_PASSWORD"]
        assert calls[4]["env"] == ["BW_NOINTERACTION", "BW_SESSION"]
        assert all(c["ca"] == "/etc/ssl/private-ca.pem" for c in calls)
        # No credential is ever on a command line.
        for call in calls:
            assert not {"test-client-secret", "pw", "session-key"} & set(call["args"])

        appdata = Path(calls[0]["appdata"])
        assert {Path(c["appdata"]) for c in calls} == {appdata}
        assert stat.S_IMODE(appdata.stat().st_mode) == 0o700
        assert calls[4]["args"] == ["serve", "--hostname", f"unix://{appdata / 'bw.sock'}"]
    finally:
        serve.close()
    assert not appdata.exists()


def test_requests_reuse_one_process(fake_bw):
    serve = _serve(fake_bw)
    try:
        first = serve.request("GET", "/one")["pid"]
        assert serve.request("GET", "/two")["pid"] == first
        assert len(_calls(fake_bw)) == 5
    finally:
        serve.close()


def test_a_dead_process_is_started_again(fake_bw):
    serve = _serve(fake_bw)
    try:
        first = serve.request("GET", "/one")["pid"]
        with pytest.raises(Exception):  # noqa: B017 - the connection drops mid-request
            serve.request("GET", "/die")
        assert serve.request("GET", "/two")["pid"] != first
    finally:
        serve.close()


def test_a_create_is_not_sent_again_when_the_process_dies_during_it(fake_bw, monkeypatch):
    # The fake drops the connection 0.3 s before it exits; a generous grace keeps a
    # busy machine from turning that gap into a different error.
    monkeypatch.setattr("hegemony_secret_bitwarden._bw._EXIT_GRACE_SECONDS", 10.0)
    serve = _serve(fake_bw)
    try:
        first = serve.request("GET", "/one")["pid"]
        with pytest.raises(BitwardenCliError, match="may or may not have been saved"):
            serve.request("POST", "/die")
        assert [c["args"][0] for c in _calls(fake_bw)].count("serve") == 1
        assert serve.request("GET", "/two")["pid"] != first
    finally:
        serve.close()


def test_restart_and_close_start_afresh_on_the_next_request(fake_bw):
    serve = _serve(fake_bw)
    try:
        first = serve.request("GET", "/one")["pid"]
        serve.restart()
        second = serve.request("GET", "/two")["pid"]
        serve.close()
        third = serve.request("GET", "/three")["pid"]
        assert len({first, second, third}) == 3
        assert [c["args"][0] for c in _calls(fake_bw)].count("login") == 3
    finally:
        serve.close()


def test_cli_errors_carry_the_message_and_not_found(fake_bw):
    serve = _serve(fake_bw)
    try:
        with pytest.raises(BitwardenCliError, match="Not found") as caught:
            serve.request("GET", "/missing")
        assert caught.value.not_found
        with pytest.raises(BitwardenCliError, match="HTTP 404 and no JSON") as caught:
            serve.request("GET", "/text")
        assert not caught.value.not_found
    finally:
        serve.close()


@pytest.mark.parametrize(
    ("fail", "message"),
    [
        ("config", "bw config failed: config refused"),
        ("login", "bw login failed: login refused: client_id or client_secret is incorrect"),
        ("empty-session", "no session key"),
        ("serve-crash", "bw serve stopped at start: Cannot serve: boom"),
    ],
)
def test_start_failures_are_reported_and_cleaned_up(fake_bw, monkeypatch, fail, message):
    monkeypatch.setenv("FAKE_BW_FAIL", fail)
    serve = _serve(fake_bw)
    with pytest.raises(BitwardenCliError, match=message) as caught:
        serve.request("GET", "/one")
    assert "test-client-secret" not in str(caught.value)
    appdata = Path(_calls(fake_bw)[0]["appdata"])
    assert not appdata.exists()


def test_wrong_master_password_is_reported_without_it(fake_bw):
    serve = _serve(fake_bw, master_password="not-it")
    with pytest.raises(BitwardenCliError, match="Invalid master password") as caught:
        serve.request("GET", "/one")
    assert "not-it" not in str(caught.value)


@pytest.mark.parametrize("version", ["2025.8.0", "1.0.0", "garbage"])
def test_too_old_or_unknown_cli_is_refused(fake_bw, monkeypatch, version):
    monkeypatch.setenv("FAKE_BW_VERSION", version)
    with pytest.raises(BitwardenCliError, match="too old"):
        _serve(fake_bw).request("GET", "/one")
    assert [c["args"][0] for c in _calls(fake_bw)] == ["config", "--version"]


def test_missing_cli_is_reported(tmp_path):
    serve = _serve(tmp_path / "no-such-bw")
    with pytest.raises(BitwardenCliError, match="Bitwarden CLI not found"):
        serve.request("GET", "/one")


def test_a_cli_that_never_unlocks_times_out(fake_bw, monkeypatch):
    monkeypatch.setenv("FAKE_BW_FAIL", "locked")
    monkeypatch.setattr("hegemony_secret_bitwarden._bw._STARTUP_TIMEOUT_SECONDS", 1)
    with pytest.raises(BitwardenCliError, match=r"did not become ready in 1 s \(vault locked; "):
        _serve(fake_bw).request("GET", "/one")


def test_a_serve_that_ignores_its_session_key_is_unlocked_through_the_api(fake_bw, monkeypatch):
    monkeypatch.setenv("FAKE_BW_FAIL", "ignores-session")
    monkeypatch.setattr("hegemony_secret_bitwarden._bw._UNLOCK_AFTER_SECONDS", 0.1)
    serve = _serve(fake_bw)
    try:
        assert serve.request("GET", "/one")["path"] == "/one"
    finally:
        serve.close()
    assert [c["args"][0] for c in _calls(fake_bw)][-2:] == ["serve", "POST /unlock"]


def test_garbage_collection_stops_the_process(fake_bw):
    serve = _serve(fake_bw)
    pid = serve.request("GET", "/one")["pid"]
    appdata = Path(_calls(fake_bw)[0]["appdata"])
    del serve
    import gc

    gc.collect()
    assert not appdata.exists()
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_repr_hides_credentials(fake_bw):
    assert "test-client-secret" not in repr(_serve(fake_bw))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026.11.1\n", (2026, 11, 1)),
        ("Could not find dir\n2025.9.0\n", (2025, 9, 0)),
        ("no version", None),
    ],
)
def test_parse_version(text, expected):
    assert parse_version(text) == expected


CRASH = """\
[Encrypted Migrator] Error running migrations for user: 0dd83f98 Error [KeyIdBackfillError]: \
API call failed during user key id backfill
    at __wbg_new_49124310f240061b (/usr/lib/node_modules/@bitwarden/cli/build/bw.js:10499:21)
    at node:internal/process/task_queues:149:7 {
  variant: 'Api'
}

Node.js v22.23.5
"""


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("Invalid master password.\n", "Invalid master password."),
        ("Error: boom\n    at x (y.js:1:2)\n\nNode.js v22.0.0\n", "Error: boom"),
        ("", "no output"),
    ],
)
def test_error_message_is_the_line_naming_the_error(output, expected):
    assert _last_line(output) == expected


def test_a_cli_too_new_for_the_server_says_so():
    message = _last_line(CRASH)
    assert message.startswith("[Encrypted Migrator] Error running migrations")
    assert "needs a newer server" in message
