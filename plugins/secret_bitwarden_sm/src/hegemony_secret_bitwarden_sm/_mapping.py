# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""How Hegemony paths and mappings become Bitwarden Secrets Manager secrets.

Pure functions, without I/O, so the fuzz target and the unit tests reach every rule.

**One secret per path.** A Secrets Manager secret is flat: an id, a key, a value
and a note, in one project. Each Hegemony secret path is one Secrets Manager
secret whose *key* is the path (under ``base_path``), whose *value* is the
Hegemony mapping as compact JSON with sorted keys, and whose *note* starts with
:data:`MANAGED_NOTE`. Writing a whole mapping is then one create or one edit, and
a ``/`` in a key is read as a folder when listing.

**Keys.** Secrets Manager keys are not unique within a project, and the CLI trims
surrounding whitespace off a key. A path segment may hold any printable
character but ``/``; empty, ``.`` and ``..`` segments, control characters and a
key that would not survive trimming are refused, never changed.

**Limits.** The CLI refuses a key over 500 characters, a value over 25,000 and a
note over 7,000. The server refuses a key whose encrypted form is longer than
1,000 characters, a value's longer than 35,000 and a note's longer than 10,000;
for text that is not ASCII the encrypted limit is the tighter one. Both are
checked here before anything is sent.

**Values.** Values are kept exactly: surrounding whitespace and newlines stay,
inside the JSON string.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

#: The start of the note on every secret this plugin writes.
MANAGED_NOTE = "Managed by Hegemony"
NOTE = (
    f"{MANAGED_NOTE}: the value holds this secret's fields as JSON. "
    "Change it in Hegemony, not here."
)

# What the bws CLI checks (in characters) and the server checks (encrypted length).
MAX_KEY_CHARS = 500
MAX_VALUE_CHARS = 25_000
MAX_NOTE_CHARS = 7_000
MAX_ENCRYPTED_KEY = 1_000
MAX_ENCRYPTED_VALUE = 35_000
MAX_ENCRYPTED_NOTE = 10_000

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")


def encrypted_length(text: str) -> int:
    """How long ``text`` is once encrypted: ``2.<iv>|<data>|<mac>``, each in base64.

    AES-CBC pads the UTF-8 bytes to the next 16-byte block; the IV is 16 bytes and
    the HMAC 32.
    """
    padded = (len(text.encode()) // 16 + 1) * 16
    return len("2.") + 24 + len("|") + 4 * -(-padded // 3) + len("|") + 44


def max_plain_bytes(limit: int) -> int:
    """The longest UTF-8 text, in bytes, whose encrypted form fits in ``limit``."""
    size = 0
    while encrypted_length("x" * (size + 1)) <= limit:
        size += 1
    return size


def fits(text: str, max_chars: int, max_encrypted: int) -> bool:
    """Whether both the CLI and the server accept ``text`` in a field."""
    return len(text) <= max_chars and encrypted_length(text) <= max_encrypted


#: The longest value, in UTF-8 bytes, one Secrets Manager secret holds (ASCII text).
MAX_VALUE_BYTES = min(MAX_VALUE_CHARS, max_plain_bytes(MAX_ENCRYPTED_VALUE))
#: The longest key, in UTF-8 bytes (ASCII text).
MAX_KEY_BYTES = min(MAX_KEY_CHARS, max_plain_bytes(MAX_ENCRYPTED_KEY))

assert fits(NOTE, MAX_NOTE_CHARS, MAX_ENCRYPTED_NOTE)


def _segments(path: str, what: str) -> list[str]:
    stripped = path.strip("/")
    if not stripped:
        return []
    segments = stripped.split("/")
    for segment in segments:
        if not segment:
            raise ValueError(f"Bitwarden Secrets Manager {what} has an empty segment")
        if segment in (".", ".."):
            raise ValueError(f"Bitwarden Secrets Manager {what} has a '.' or '..' segment")
        if _CONTROL_CHAR_RE.search(segment):
            raise ValueError(f"Bitwarden Secrets Manager {what} contains a control character")
    return segments


def parse_base_path(base_path: str | None) -> str:
    """The canonical form of a configured ``base_path``: no surrounding ``/``.

    Raises:
        ValueError: If a segment is empty, ``.``/``..`` or holds a control character.
    """
    if base_path is not None and not isinstance(base_path, str):
        raise ValueError("Bitwarden Secrets Manager backend config base_path must be a string")
    return "/".join(_segments((base_path or "").strip(), "base_path"))


def folder_key(base_path: str, path: str) -> str:
    """The key prefix of the folder ``path`` (``""`` for the top), without a trailing ``/``.

    Raises:
        ValueError: If ``path`` has an empty, ``.`` or ``..`` segment or a control character.
    """
    if not isinstance(path, str):
        raise ValueError(
            f"Bitwarden Secrets Manager secret path must be a string, got {type(path).__name__}"
        )
    return "/".join([*([base_path] if base_path else []), *_segments(path, "secret path")])


def secret_key(base_path: str, path: str) -> str:
    """The Secrets Manager key that holds the Hegemony secret at ``path``.

    Raises:
        ValueError: If ``path`` is empty or malformed, or the key would be trimmed
            or is longer than Bitwarden stores.
    """
    if isinstance(path, str) and not path.strip("/"):
        raise ValueError("Bitwarden Secrets Manager secret path must not be empty")
    key = folder_key(base_path, path)
    if key != key.strip():
        raise ValueError(
            "Bitwarden Secrets Manager secret path must not start or end with whitespace: "
            "Bitwarden trims it off the key"
        )
    if not fits(key, MAX_KEY_CHARS, MAX_ENCRYPTED_KEY):
        raise ValueError(
            "Bitwarden Secrets Manager secret path is too long: with base_path the key "
            f"may hold at most {MAX_KEY_BYTES} bytes (UTF-8)"
        )
    return key


def relative_key(base_path: str, key: str) -> str | None:
    """``key`` relative to ``base_path``, or ``None`` when it lies outside it."""
    if not base_path:
        return key
    prefix = f"{base_path}/"
    return key[len(prefix) :] if key.startswith(prefix) and len(key) > len(prefix) else None


def encode_value(data: Mapping[str, Any]) -> str:
    """A mapping as the value of its secret: compact JSON, keys sorted.

    Raises:
        ValueError: If a key is not a non-empty string, or the JSON is longer than
            Bitwarden stores. The message never holds a value.
    """
    fields: dict[str, str] = {}
    for name, value in data.items():
        if not isinstance(name, str) or not name:
            raise ValueError("Bitwarden Secrets Manager secret keys must be non-empty strings")
        fields[name] = str(value)
    encoded = json.dumps(fields, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    if not fits(encoded, MAX_VALUE_CHARS, MAX_ENCRYPTED_VALUE):
        raise ValueError(
            "Bitwarden Secrets Manager secret is too large: its keys and values, as JSON, "
            f"may take at most {MAX_VALUE_BYTES} bytes (UTF-8, {MAX_VALUE_CHARS} characters)"
        )
    return encoded


def is_managed(note: Any) -> bool:
    """Whether a secret's note marks it as written by this plugin."""
    return isinstance(note, str) and note.startswith(MANAGED_NOTE)


def _text(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def decode_value(value: Any, note: Any) -> dict[str, str]:
    """A secret's value as a Hegemony mapping.

    A secret this plugin wrote (see :func:`is_managed`) holds a JSON object. Any
    other secret reads as one field, ``value``, holding its value unchanged: that
    is how Hegemony references a secret made in Bitwarden.

    Raises:
        ValueError: If a secret this plugin wrote does not hold a JSON object of
            text. The message never holds the value.
    """
    if not isinstance(value, str):
        raise ValueError("Bitwarden Secrets Manager secret has no text value")
    if not is_managed(note):
        return {"value": value}
    try:
        document = json.loads(value)
    except (ValueError, RecursionError):
        document = None
    if not isinstance(document, dict):
        raise ValueError(
            "Bitwarden Secrets Manager secret is marked as Hegemony's but its value is "
            "not a JSON object; fix or delete it in Bitwarden"
        )
    fields: dict[str, str] = {}
    for name, field in document.items():
        text = _text(field)
        if text is None:
            raise ValueError(
                "Bitwarden Secrets Manager secret is marked as Hegemony's but a field in "
                "its value is not text; fix or delete it in Bitwarden"
            )
        fields[name] = text
    return fields
