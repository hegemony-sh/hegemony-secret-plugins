# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""CyberArk Conjur secret backend: one Conjur variable per key of a Hegemony secret.

A Hegemony secret is a path holding a few keys (``orgs/acme/secrets/db`` with
``username`` and ``password``). Conjur keeps one value per variable, so the secret
at ``<path>`` with keys ``k1..kn`` is the variables ``<branch>/<path>/k1`` ..
``<branch>/<path>/kn``, where ``<branch>`` is the policy branch the backend is
configured with. That is how Conjur users lay out variables anyway, so variables
created outside Hegemony can be claimed as they are.

- ``read`` lists the variables directly under ``<branch>/<path>/`` that hold a value
  and fetches each one.
- ``write`` declares missing variables by loading policy into the branch, sets the
  values that changed, then removes the variables of keys no longer in the mapping
  with a policy ``!delete``: replace, not merge.
- ``delete`` removes every variable of the secret with a policy ``!delete``; Conjur
  has no call that only empties a variable.
- ``list`` reads the ids of the variables the identity can see and turns them into
  folders and secrets.

A variable that is declared but holds no value does not count: Conjur cannot store
an empty value, and a write that stopped half-way can leave one behind.

An identity that may not load policy into the branch can still read, and can change
the values of variables that already exist; adding or removing a key, and deleting a
secret, then fail with :class:`ConjurPermissionError` saying so.
"""

from __future__ import annotations

import builtins
import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from hegemony_secret_sdk import folder_children

from ._api import ConjurApi, ConjurError, ConjurPermissionError, segment

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_SECONDS = 30
DEFAULT_POLICY_BRANCH = "hegemony"
ROOT_POLICY = "root"

#: The largest page ``GET /resources`` serves (Conjur refuses a larger ``limit``).
PAGE_SIZE = 1000

_PATH_FORMAT = (
    "Conjur secret path must be '/'-separated non-empty segments, without '.' or '..' "
    "segments or control characters"
)


def _bad_character(text: str) -> bool:
    """Whether ``text`` holds a character that has no place in a variable id.

    Control and format characters, line and paragraph separators and non-ASCII
    spaces: a policy is YAML, where some of them end a line or vanish.
    """
    return any(not (character == " " or character.isprintable()) for character in text)


def split_path(path: str) -> builtins.list[str]:
    """The segments of a Hegemony secret path; surrounding ``/`` are ignored.

    Raises:
        ValueError: If the path is empty, has an empty, ``.`` or ``..`` segment, or a
            control character (it could then name a variable outside the branch).
    """
    if not isinstance(path, str):
        raise ValueError(f"{_PATH_FORMAT}, got {type(path).__name__}")
    segments = path.strip("/").split("/")
    if not segments or any(part in ("", ".", "..") for part in segments) or _bad_character(path):
        raise ValueError(f"{_PATH_FORMAT}, got: {path!r}")
    return segments


def check_key(key: Any) -> str:
    """``key`` if it can be the last segment of a variable id, else raise ValueError."""
    if (
        not isinstance(key, str)
        or not key
        or "/" in key
        or key in (".", "..")
        or _bad_character(key)
    ):
        raise ValueError(
            "Conjur secret keys must be non-empty strings without '/' or control "
            f"characters, and not '.' or '..'; got {key!r}"
        )
    return key


def _yaml_string(text: str) -> str:
    """``text`` as a YAML double-quoted scalar (JSON's string syntax is a subset)."""
    # ensure_ascii=False: YAML parsers need not join JSON's UTF-16 surrogate escapes.
    return json.dumps(text, ensure_ascii=False)


def declare_policy(ids: Iterable[str]) -> str:
    """Policy that declares the variables ``ids``, relative to the branch it is loaded into."""
    return "".join(f"- !variable\n  id: {_yaml_string(i)}\n" for i in ids)


def delete_policy(ids: Iterable[str]) -> str:
    """Policy that deletes the variables ``ids``, relative to the branch it is loaded into."""
    return "".join(f"- !delete\n  record: !variable {_yaml_string(i)}\n" for i in ids)


def parse_variable_page(body: Any, account: str) -> builtins.list[tuple[str, bool]]:
    """``(variable id, holds a value)`` for each variable in a ``GET /resources`` page.

    Entries of another account or kind, or of an unexpected shape, are skipped.

    Raises:
        ConjurError: If the page is not a JSON array.
    """
    if not isinstance(body, list):
        raise ConjurError("Conjur answered the variable listing with something other than a list")
    prefix = f"{account}:variable:"
    variables: list[tuple[str, bool]] = []
    for entry in body:
        if not isinstance(entry, Mapping):
            continue
        full_id = entry.get("id")
        if not isinstance(full_id, str) or not full_id.startswith(prefix):
            continue
        secrets = entry.get("secrets")
        variables.append((full_id[len(prefix) :], isinstance(secrets, list) and bool(secrets)))
    return variables


def _normalize_int(name: str, value: Any, default: int, minimum: int) -> int:
    """Coerce a configured integer, or raise a clear error."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    try:
        if isinstance(value, bool):
            raise ValueError
        number = int(str(value).strip())
    except ValueError:
        raise ValueError(f"Conjur backend config has a non-numeric {name}") from None
    if number < minimum:
        raise ValueError(f"Conjur backend config {name} must be at least {minimum}")
    return number


def _required(config: Mapping[str, Any], name: str) -> str:
    value = config.get(name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Conjur backend config is missing {name}")
    return value.strip()


def _optional(config: Mapping[str, Any], name: str) -> str | None:
    value = config.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _flag(config: Mapping[str, Any], name: str) -> bool:
    value = config.get(name, False)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _check_url(url: str, allow_insecure_http: bool) -> str:
    """Return the scheme of ``url`` if the backend may use it; raise otherwise."""
    try:
        parts = urlsplit(url)
    except ValueError:
        # The parser's message quotes the address, credentials included.
        parts = None
    if (
        parts is None
        or _bad_character(url)
        or " " in url
        or parts.scheme not in ("https", "http")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            "Conjur backend config url must be an https:// address without "
            "credentials, query or fragment, e.g. https://conjur.example.com"
        )
    # Plain HTTP puts the API key, the access token and every value on the wire.
    if parts.scheme == "http" and not allow_insecure_http:
        raise ValueError(
            f"Conjur backend url {url} is not HTTPS: the API key and secret values "
            "would be sent in cleartext. Use an https:// address, or set "
            "allow_insecure_http to true to accept the risk (dev servers only)."
        )
    return parts.scheme


@dataclass(frozen=True, repr=False)
class ConjurConfig:
    """Configuration for a Conjur backend.

    Attributes:
        url: Base address of the Conjur server (e.g. "https://conjur.example.com")
        account: Conjur organization account name
        login: Login of the identity, "host/<host id>" for a host
        api_key: API key of that identity
        policy_branch: Policy branch the variables live under; "root" for none
        timeout: Per-request timeout in seconds
        ca_cert_file: Optional CA certificate bundle trusted next to the public ones
        allow_insecure_http: Opt in to a plain-HTTP url
    """

    url: str
    account: str
    login: str
    api_key: str
    policy_branch: str = DEFAULT_POLICY_BRANCH
    timeout: int = DEFAULT_TIMEOUT_SECONDS
    ca_cert_file: str | None = None
    allow_insecure_http: bool = False

    def __post_init__(self) -> None:
        # from_dict checks this too; repeat it for a config built directly, so an
        # http:// url never carries the API key without the explicit opt-in.
        _check_url(self.url, self.allow_insecure_http)

    def __repr__(self) -> str:
        # The dataclass default would print the API key.
        return (
            f"ConjurConfig(url={self.url!r}, account={self.account!r}, login={self.login!r}, "
            f"policy_branch={self.policy_branch!r}, <api_key redacted>)"
        )

    @property
    def variable_prefix(self) -> str:
        """What every variable id the backend manages starts with."""
        return "" if self.policy_branch == ROOT_POLICY else f"{self.policy_branch}/"

    @classmethod
    def from_dict(cls, config: Mapping[str, Any]) -> ConjurConfig:
        """Create a :class:`ConjurConfig` from a dictionary resolved by the host.

        Raises:
            ValueError: If a required value is missing or a value is malformed.
        """
        url = _required(config, "url").rstrip("/")
        allow_insecure_http = _flag(config, "allow_insecure_http")
        if _check_url(url, allow_insecure_http) == "http":
            logger.warning(
                "Conjur backend url %s is not HTTPS and allow_insecure_http is set: the API "
                "key and secret values are sent in cleartext.",
                url,
            )

        account = _required(config, "account")
        if "/" in account or ":" in account or _bad_character(account) or " " in account:
            raise ValueError("Conjur backend config account must not contain '/', ':' or spaces")
        login = _required(config, "login")
        if _bad_character(login):
            raise ValueError("Conjur backend config login contains a control character")

        branch = (_optional(config, "policy_branch") or DEFAULT_POLICY_BRANCH).strip("/")
        try:
            split_path(branch)
        except ValueError:
            raise ValueError(
                "Conjur backend config policy_branch must be a policy id such as "
                f"'hegemony' or 'apps/hegemony', or 'root'; got {branch!r}"
            ) from None

        return cls(
            url=url,
            account=account,
            login=login,
            # API keys are printable; surrounding whitespace is a copy-paste artefact.
            api_key=_required(config, "api_key"),
            policy_branch=branch,
            timeout=_normalize_int("timeout", config.get("timeout"), DEFAULT_TIMEOUT_SECONDS, 1),
            ca_cert_file=_optional(config, "ca_cert_file"),
            allow_insecure_http=allow_insecure_http,
        )


class ConjurBackend:
    """Secrets backend for CyberArk Conjur Open Source, over its REST API.

    Example:
        config = ConjurConfig.from_dict({
            "url": "https://conjur.example.com",
            "account": "acme",
            "login": "host/hegemony/app",
            "api_key": "...",
            "policy_branch": "hegemony",
        })
        backend = ConjurBackend(config)

        # Reads variables hegemony/network/core-switch/{username,password}
        data = backend.read("network/core-switch")
        password = data["password"]
    """

    def __init__(
        self,
        config: ConjurConfig,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Initialize the backend. Nothing is sent until the first call.

        Args:
            config: Conjur backend configuration
            transport: Optional httpx transport, for tests
        """
        self._config = config
        self._prefix = config.variable_prefix
        self._api = ConjurApi(
            url=config.url,
            account=config.account,
            login=config.login,
            api_key=config.api_key,
            timeout=config.timeout,
            ca_cert_file=config.ca_cert_file,
            transport=transport,
        )

    def close(self) -> None:
        """Close the HTTP connections."""
        self._api.close()

    # --- Conjur calls -------------------------------------------------------------

    def _variables(self) -> builtins.list[tuple[str, bool]]:
        """Every variable under the branch the identity can see, with whether it has a value.

        Ids are relative to the branch. Conjur lists only resources the identity has
        some privilege on.
        """
        account = self._api.account
        found: list[tuple[str, bool]] = []
        offset = 0
        while True:
            response = self._api.check(
                self._api.request(
                    "GET",
                    f"/resources/{segment(account)}/variable",
                    params={"limit": PAGE_SIZE, "offset": offset},
                ),
                "list the variables of account",
                account,
            )
            try:
                body = response.json()
            except (ValueError, RecursionError):  # nested too deeply counts as invalid
                raise ConjurError(
                    "Conjur answered the variable listing with invalid JSON"
                ) from None
            page = parse_variable_page(body, account)
            found.extend(
                (variable_id[len(self._prefix) :], has_value)
                for variable_id, has_value in page
                if variable_id.startswith(self._prefix)
            )
            # Conjur refuses a limit above its maximum instead of lowering it, so a
            # short page is the last one.
            if len(body) < PAGE_SIZE:
                return found
            offset += len(body)

    def _keys(self, segments: builtins.list[str]) -> dict[str, bool]:
        """The keys of the secret at ``segments``: variable name to whether it has a value."""
        prefix = "/".join(segments) + "/"
        keys: dict[str, bool] = {}
        for variable_id, has_value in self._variables():
            if variable_id.startswith(prefix):
                key = variable_id[len(prefix) :]
                if key and "/" not in key:
                    keys[key] = has_value
        return keys

    def _secret_url(self, relative_id: str) -> str:
        account = segment(self._api.account)
        return f"/secrets/{account}/variable/{segment(self._prefix + relative_id)}"

    def _fetch(self, relative_id: str) -> str | None:
        """The value of a variable; ``None`` if it is gone or empty."""
        response = self._api.request("GET", self._secret_url(relative_id))
        if response.status_code == 404:
            # Deleted since the listing, or never set: Conjur answers both alike.
            return None
        self._api.check(response, "read the variable", self._prefix + relative_id)
        try:
            return response.content.decode("utf-8")
        except UnicodeDecodeError:
            raise ConjurError(
                f"Conjur variable {self._prefix + relative_id!r} holds binary data, not "
                "UTF-8 text; Hegemony secrets are text"
            ) from None

    def _current_value(self, relative_id: str) -> str | None:
        """The value to compare a write with; ``None`` when the login may not read it.

        A login with ``update`` but no ``execute`` may set a variable it cannot
        read: then every value counts as changed and is stored.
        """
        try:
            return self._fetch(relative_id)
        except ConjurPermissionError:
            return None

    def _store(self, relative_id: str, value: str) -> None:
        response = self._api.request("POST", self._secret_url(relative_id), content=value.encode())
        if response.status_code in (403, 404):
            raise ConjurPermissionError(
                f"Conjur login {self._config.login!r} may not set variable "
                f"{self._prefix + relative_id!r} (HTTP {response.status_code}): it needs "
                "the update privilege on it",
                status_code=response.status_code,
            )
        # Conjur's message for a refused value names the problem, never the value.
        self._api.check(response, "set the variable", self._prefix + relative_id)

    def _load_policy(self, method: str, policy: str, what: str) -> None:
        """Load ``policy`` into the branch: POST adds records, PATCH may also delete them."""
        branch = self._config.policy_branch
        response = self._api.request(
            method,
            f"/policies/{segment(self._api.account)}/policy/{segment(branch)}",
            content=policy.encode(),
        )
        if response.status_code in (403, 404):
            privilege = "create" if method == "POST" else "update"
            reason = (
                "it does not exist, or the login cannot see it"
                if response.status_code == 404
                else "permission denied"
            )
            raise ConjurPermissionError(
                f"Conjur login {self._config.login!r} cannot load policy into branch "
                f"{branch!r} (HTTP {response.status_code}: {reason}), which {what} needs. "
                f"It needs the {privilege} privilege on policy {branch!r} (or to own it). Without "
                "it, the backend can only change the values of variables that already "
                "exist; declare and delete variables in Conjur policy yourself.",
                status_code=response.status_code,
            )
        self._api.check(response, "load policy into branch", branch)

    # --- SecretBackend ------------------------------------------------------------

    def read(self, path: str) -> dict[str, str] | None:
        """Read the variables of a secret.

        Args:
            path: Secret path, relative to the policy branch.

        Returns:
            Mapping of key (the last segment of each variable id) to value for the
            variables directly under ``<branch>/<path>/`` that hold a value, or
            ``None`` if there are none.

        Raises:
            ValueError: If ``path`` is malformed.
            ConjurPermissionError: If the identity may see a variable but not read it.
        """
        segments = split_path(path)
        base = "/".join(segments)
        values: dict[str, str] = {}
        for key, has_value in self._keys(segments).items():
            if not has_value:
                continue
            value = self._fetch(f"{base}/{key}")
            if value is not None:
                values[key] = value
        return values or None

    def write(self, path: str, data: Mapping[str, Any]) -> None:
        """Make the secret at ``path`` hold exactly ``data``.

        Missing variables are declared first (one policy load), then each value that
        differs from the stored one is set, then the variables of keys not in
        ``data`` are deleted (one policy load). Replace, not merge: the host deletes
        a key by writing the reduced mapping. Unchanged values are not written again,
        so Conjur's version history only records real changes.

        Args:
            path: Secret path, relative to the policy branch.
            data: Mapping of key to value. Values are stored as text and must not be
                empty (Conjur cannot store an empty value).

        Raises:
            ValueError: If ``path`` or a key is malformed, a value is empty, or
                ``data`` is empty.
            ConjurPermissionError: If a key must be added or removed and the
                identity may not load policy into the branch, or it may not set a
                variable.
        """
        segments = split_path(path)
        base = "/".join(segments)
        wanted = {check_key(key): str(value) for key, value in data.items()}
        if not wanted:
            raise ValueError("Conjur secret must have at least one key")
        empty = sorted(key for key, value in wanted.items() if value == "")
        if empty:
            raise ValueError(f"Conjur cannot store an empty value (keys: {', '.join(empty)})")

        existing = self._keys(segments)
        added = [key for key in wanted if key not in existing]
        removed = sorted(key for key in existing if key not in wanted)

        if added:
            self._load_policy(
                "POST", declare_policy(f"{base}/{key}" for key in added), "adding a key"
            )
        for key, value in wanted.items():
            relative_id = f"{base}/{key}"
            if existing.get(key) and self._current_value(relative_id) == value:
                continue
            self._store(relative_id, value)
        if removed:
            try:
                self._load_policy(
                    "PATCH", delete_policy(f"{base}/{key}" for key in removed), "removing a key"
                )
            except ConjurError as exc:
                raise type(exc)(
                    f"{exc} The new values were saved, but the keys "
                    f"{', '.join(removed)} are still there.",
                    status_code=exc.status_code,
                ) from None

    def delete(self, path: str) -> None:
        """Delete the variables of the secret at ``path``; a missing secret is not an error.

        Conjur cannot empty a variable, so the variables themselves are removed with
        a policy ``!delete``, values and history included.

        Args:
            path: Secret path, relative to the policy branch.

        Raises:
            ValueError: If ``path`` is malformed.
            ConjurPermissionError: If the identity may not load policy into the branch.
        """
        segments = split_path(path)
        keys = self._keys(segments)
        if not any(keys.values()):
            # Nothing readable there. Declared but empty variables stay: they hold
            # nothing, and removing them needs rights the identity may not have.
            return
        base = "/".join(segments)
        self._load_policy(
            "PATCH", delete_policy(f"{base}/{key}" for key in sorted(keys)), "deleting a secret"
        )

    # builtins.list because the method name shadows the builtin in class scope.
    def list(self, path: str = "") -> builtins.list[str]:
        """List the folders and secrets directly under ``path``.

        Every variable with a value is a key of the secret named by its id without
        the last segment; the ``/`` in those secret paths are folders.

        Args:
            path: ``""`` for the top of the branch, or a folder path.

        Returns:
            Folders (with a trailing ``"/"``) and secrets, each once; ``[]`` for a
            path that leads nowhere.

        Raises:
            ValueError: If ``path`` is malformed.
        """
        folder = "/".join(split_path(path)) if path.strip("/") else ""
        secrets = (
            variable_id.rsplit("/", 1)[0]
            for variable_id, has_value in self._variables()
            if has_value and "/" in variable_id
        )
        return folder_children(secrets, folder)

    def test(self) -> None:
        """Log in afresh and list one variable: checks the address, account, login and key.

        Raises:
            ConjurAuthError: If the login or API key is not accepted.
            ConjurError: If the server cannot be reached or refuses the listing.
        """
        self._api.token(renew=True)
        self._api.check(
            self._api.request(
                "GET", f"/resources/{segment(self._api.account)}/variable", params={"limit": 1}
            ),
            "list the variables of account",
            self._api.account,
        )
