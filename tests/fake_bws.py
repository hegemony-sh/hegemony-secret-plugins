# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A fake ``bws`` (Bitwarden Secrets Manager CLI) for the unit tests.

It answers the commands the plugin runs, the way ``bws`` 2.1 does (arguments,
JSON shapes, the checks it makes before sending anything, and its error report:
``Error:`` and a numbered chain of causes), and keeps its secrets in the JSON
file named by ``HEGEMONY_FAKE_BWS_STATE``. Every call is recorded there, with
its arguments, whether the access token came in the environment, and the
config file it was given. No real token, server or secret is involved.

``tests/test_bitwarden_sm_backend.py`` runs it through a small launcher script
named ``bws``; :func:`make_state` writes a fresh state.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any, NoReturn

ORGANIZATION_ID = "00000000-0000-4000-8000-0000000000aa"
#: Plainly fake: version 0, an id, a secret, a 16-byte key in base64.
TOKEN = "0.11111111-2222-4333-8444-555555555555.not-a-real-secret:AAAAAAAAAAAAAAAAAAAAAA=="
PROJECT_ID = "22222222-3333-4444-8555-66666666abcd"
READ_ONLY_PROJECT_ID = "33333333-4444-4555-8666-777777777777"


def make_state(path: Path, **overrides: Any) -> Path:
    """Write a fresh fake state to ``path`` and return it."""
    state: dict[str, Any] = {
        "token": TOKEN,
        "version": "bws 2.1.0",
        "mode": "",
        "projects": {
            PROJECT_ID: {"name": "hegemony", "write": True},
            READ_ONLY_PROJECT_ID: {"name": "read-only", "write": False},
        },
        "secrets": [],
        "calls": [],
    }
    state.update(overrides)
    path.write_text(json.dumps(state))
    return path


def _fail(message: str, code: int = 1) -> NoReturn:
    print(f"Error: \n   0: {message}\n\nLocation:\n   crates/bws/src/main.rs:99\n", file=sys.stderr)
    sys.exit(code)


def _api_error(status: int) -> NoReturn:
    reason = {401: "Unauthorized", 403: "Forbidden", 404: "Not Found"}[status]
    message = {404: "Resource not found."}.get(status, reason)
    _fail(f"error in response: status code {status} {reason}: {message}")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime())


def _options(args: list[str]) -> tuple[dict[str, str], list[str]]:
    """Long options (``--name=value``) and positionals, honouring ``--``."""
    options: dict[str, str] = {}
    positionals: list[str] = []
    rest = False
    for arg in args:
        if rest:
            positionals.append(arg)
        elif arg == "--":
            rest = True
        elif arg.startswith("--") and "=" in arg:
            name, _, value = arg[2:].partition("=")
            options[name] = value
        elif arg.startswith("-"):
            # clap refuses an argument that looks like an option it does not know.
            print(f"error: unexpected argument '{arg}' found", file=sys.stderr)
            sys.exit(2)
        else:
            positionals.append(arg)
    return options, positionals


def _validate(key: str, value: str, note: str) -> None:
    # What bws checks before it sends a secret (in characters).
    for name, text, limit in (("key", key, 500), ("value", value, 25_000), ("note", note, 7_000)):
        if len(text) > limit:
            _fail(f"{name} must not exceed {limit} characters in length")
    if not key.strip():
        _fail("key must not be empty")


def _output(document: Any) -> None:
    print(json.dumps(document, indent=2, ensure_ascii=False))


def main() -> None:
    state_path = Path(os.environ["HEGEMONY_FAKE_BWS_STATE"])
    state = json.loads(state_path.read_text())
    args = sys.argv[1:]
    token = os.environ.get("BWS_ACCESS_TOKEN", "")
    config_file = os.environ.get("BWS_CONFIG_FILE", "")
    config_text = (
        Path(config_file).read_text() if config_file and os.path.exists(config_file) else ""
    )
    state["calls"].append(
        {
            "args": args,
            "token_in_args": any(state["token"] in arg for arg in args),
            "token_in_env": token == state["token"],
            "bws_env": sorted(k for k in os.environ if k.startswith("BWS_")),
            "profile": os.environ.get("BWS_PROFILE"),
            "config": config_text,
        }
    )
    state_path.write_text(json.dumps(state))

    def save() -> None:
        state_path.write_text(json.dumps(state))

    mode = state["mode"]
    if args == ["--version"]:
        print(state["version"])
        return
    if mode == "timeout":
        time.sleep(30)
    if mode == "garbage":
        print("this is not JSON")
        return
    if mode == "crash":
        print("thread 'main' panicked at src/main.rs:1:1", file=sys.stderr)
        sys.exit(101)
    if mode == "echo-args":
        # A failure whose report quotes every argument it was given.
        _fail("bad request: " + " ".join(args))

    if args[:4] != ["--output", "json", "--color", "no"]:
        print("error: the plugin must ask for JSON without colours", file=sys.stderr)
        sys.exit(2)
    args = args[4:]
    if not token:
        _fail("Missing access token")
    if os.environ.get("BWS_PROFILE") != "hegemony" or "[profiles.hegemony]" not in config_text:
        _fail("The specified profile does not exist")
    state_dir = next(
        (
            json.loads(line.split("=", 1)[1])
            for line in config_text.splitlines()
            if line.startswith("state_dir")
        ),
        None,
    )
    if not state_dir or not os.path.isdir(state_dir):
        _fail("No such file or directory (os error 2)")
    # Bitwarden's rate limiter, before the server acts on anything; for every
    # command, or only the one named in rate_limited_command ("secret create").
    limited_command = state.get("rate_limited_command", "")
    if state.get("rate_limited", 0) > 0 and (
        not limited_command or " ".join(args[:2]) == limited_command
    ):
        state["rate_limited"] -= 1
        save()
        _fail(
            "Received error message from server: [429 Too Many Requests] "
            '{"object":"error","message":"Slow down! Too many requests. Try again in 1m.",'
            '"validationErrors":null,"exceptionMessage":null,"exceptionStackTrace":null,'
            '"innerExceptionMessage":null}'
        )
    if token != state["token"] or mode == "unauthorized":
        _fail("Error parsing Identity response: invalid_client")
    if mode == "forbidden":
        _api_error(403)

    projects: dict[str, Any] = state["projects"]
    secrets: list[dict[str, Any]] = state["secrets"]
    command, options_and_args = args[:2], args[2:]
    options, positionals = _options(options_and_args)

    def find(secret_id: str) -> dict[str, Any]:
        for secret in secrets:
            if secret["id"] == secret_id:
                return secret
        _api_error(404)

    if command == ["project", "get"]:
        project_id = positionals[0]
        if project_id not in projects:
            _api_error(404)
        _output(
            {
                "id": project_id,
                "organizationId": ORGANIZATION_ID,
                "name": projects[project_id]["name"],
                "creationDate": _now(),
                "revisionDate": _now(),
            }
        )
    elif command == ["secret", "list"]:
        project_id = positionals[0]
        if project_id not in projects:
            _api_error(404)
        _output([secret for secret in secrets if secret["projectId"] == project_id])
    elif command == ["secret", "get"]:
        _output(find(positionals[0]))
    elif command == ["secret", "create"]:
        key, value, project_id = positionals
        note = options.get("note", "")
        _validate(key, value, note)
        if project_id not in projects or not projects[project_id]["write"]:
            _api_error(404)
        secret = {
            "id": str(uuid.uuid4()),
            "organizationId": ORGANIZATION_ID,
            "projectId": project_id,
            "key": key.strip(),
            "value": value,
            "note": note.strip(),
            "creationDate": _now(),
            "revisionDate": _now(),
        }
        if mode == "create-lies":
            secret["key"] = "something else"
        secrets.append(secret)
        save()
        _output(secret)
    elif command == ["secret", "edit"]:
        (secret_id,) = positionals
        secret = find(secret_id)
        if not projects[secret["projectId"]]["write"]:
            _api_error(404)
        key = options.get("key", secret["key"])
        value = options.get("value", secret["value"])
        note = options.get("note", secret["note"])
        _validate(key, value, note)
        secret.update(key=key.strip(), value=value, note=note.strip(), revisionDate=_now())
        save()
        _output(secret)
    elif command == ["secret", "delete"]:
        for secret_id in positionals:
            find(secret_id)
        denied = [i for i in positionals if not projects[find(i)["projectId"]]["write"]]
        state["secrets"] = [s for s in secrets if s["id"] not in positionals or s["id"] in denied]
        save()
        if denied:
            print(f"{len(denied)} secret had an error:", file=sys.stderr)
            for secret_id in denied:
                print(f"{secret_id}: access denied", file=sys.stderr)
            _fail("Errors when attempting to delete secrets.")
        print(f"{len(positionals)} secret deleted successfully.")
    else:
        print(f"error: unrecognized subcommand '{' '.join(command)}'", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
