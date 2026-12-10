# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""How Hegemony paths and mappings become Doppler secrets.

Pure functions, without I/O, so the fuzz target and the unit tests reach every rule.

**One secret per path.** A Doppler config holds flat secrets: a name and a value.
Each Hegemony secret path is one Doppler secret whose *name* is the path, encoded
under a prefix, and whose *value* is the Hegemony mapping as compact JSON with
sorted keys. Writing a whole mapping is then one change, and the encoded ``/``
reads as a folder when listing.

**Names.** Doppler's default ("Classic") naming allows only upper-case letters,
digits and ``_``, and no leading digit. A name is the prefix (``HEGEMONY`` by
default), ``__``, then the path with:

========================  ===========================
Path                      Name
========================  ===========================
``a``-``z``               ``A``-``Z``
``0``-``9``               ``0``-``9``
``/``                     ``__``
``-``                     ``_H``
``.``                     ``_D``
``_``                     ``_U``
space                     ``_S``
``A``-``Z``               ``_C`` and the letter
anything else             ``_X`` and two hex digits per UTF-8 byte
========================  ===========================

so ``orgs/acme/secrets/router-admin`` is ``HEGEMONY__ORGS__ACME__SECRETS__ROUTER_HADMIN``.
Every path has one name and every name at most one path: a name that does not
decode, or decodes to a path that encodes differently, is not Hegemony's and is
not listed. Such names suit "Permissive" naming too.

**Values.** The mapping is JSON with every ``$`` written as ``\\u0024``: Doppler
reads ``${NAME}`` in a value as a reference to another secret, and the escape
keeps a value such as ``${x}`` literal. JSON decoding turns it back.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

DEFAULT_NAME_PREFIX = "HEGEMONY"
SEPARATOR = "__"
# A prefix: an upper-case letter, then letters and digits, with single "_" between.
_PREFIX_RE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*")
MAX_PREFIX_CHARS = 64

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")

_ESCAPES = {"/": "__", "-": "_H", ".": "_D", "_": "_U", " ": "_S"}
_UNESCAPES = {"_": "/", "H": "-", "D": ".", "U": "_", "S": " "}
_HEX = frozenset("0123456789ABCDEF")


def parse_name_prefix(prefix: Any) -> str:
    """The configured name prefix, checked.

    Raises:
        ValueError: Unless it is upper-case letters and digits with single ``_``
            between, starts with a letter, and is not Doppler's own ``DOPPLER``.
    """
    if prefix is None or (isinstance(prefix, str) and not prefix.strip()):
        return DEFAULT_NAME_PREFIX
    if not isinstance(prefix, str):
        raise ValueError("Doppler backend config name_prefix must be a string")
    prefix = prefix.strip()
    if len(prefix) > MAX_PREFIX_CHARS or not _PREFIX_RE.fullmatch(prefix):
        raise ValueError(
            "Doppler backend config name_prefix must be upper-case letters and digits, "
            "starting with a letter, with single '_' between words (e.g. HEGEMONY or "
            f"NETOPS_HEGEMONY), at most {MAX_PREFIX_CHARS} characters"
        )
    if prefix.startswith("DOPPLER"):
        raise ValueError(
            "Doppler backend config name_prefix must not start with DOPPLER: Doppler "
            "reserves those names"
        )
    return prefix


def segments(path: Any) -> list[str]:
    """The segments of a Hegemony path (surrounding ``/`` ignored).

    Raises:
        ValueError: If ``path`` is not a string, or a segment is empty, ``.`` or
            ``..``, or holds a control character.
    """
    if not isinstance(path, str):
        raise ValueError(f"Doppler secret path must be a string, got {type(path).__name__}")
    stripped = path.strip("/")
    if not stripped:
        return []
    parts = stripped.split("/")
    for part in parts:
        if not part:
            raise ValueError("Doppler secret path has an empty segment")
        if part in (".", ".."):
            raise ValueError("Doppler secret path has a '.' or '..' segment")
        if _CONTROL_CHAR_RE.search(part):
            raise ValueError("Doppler secret path contains a control character")
    return parts


def encode_path(parts: list[str]) -> str:
    """The name form of path segments, without the prefix."""
    out: list[str] = []
    for index, part in enumerate(parts):
        if index:
            out.append(SEPARATOR)
        for char in part:
            if "a" <= char <= "z":
                out.append(char.upper())
            elif "0" <= char <= "9":
                out.append(char)
            elif char in _ESCAPES:
                out.append(_ESCAPES[char])
            elif "A" <= char <= "Z":
                out.append("_C" + char)
            else:
                out.extend(f"_X{byte:02X}" for byte in char.encode())
    return "".join(out)


def secret_name(prefix: str, path: str) -> str:
    """The Doppler secret name that holds the Hegemony secret at ``path``.

    Raises:
        ValueError: If ``path`` is empty or malformed.
    """
    parts = segments(path)
    if not parts:
        raise ValueError("Doppler secret path must not be empty")
    return prefix + SEPARATOR + encode_path(parts)


def decode_name(prefix: str, name: str) -> str | None:
    """The Hegemony path a Doppler secret name holds, or ``None`` when it holds none.

    ``None`` for a name outside the prefix, one that does not decode, and one whose
    path encodes to another name (so each path is reached by one name only).
    """
    start = prefix + SEPARATOR
    if not isinstance(name, str) or not name.startswith(start):
        return None
    encoded = name[len(start) :]
    raw = bytearray()
    index = 0
    while index < len(encoded):
        char = encoded[index]
        if "A" <= char <= "Z":
            raw += char.lower().encode()
            index += 1
            continue
        if "0" <= char <= "9":
            raw += char.encode()
            index += 1
            continue
        if char != "_" or index + 1 >= len(encoded):
            return None
        code = encoded[index + 1]
        if code in _UNESCAPES:
            raw += _UNESCAPES[code].encode()
            index += 2
        elif code == "C" and index + 2 < len(encoded) and "A" <= encoded[index + 2] <= "Z":
            raw += encoded[index + 2].encode()
            index += 3
        elif (
            code == "X" and index + 3 < len(encoded) and set(encoded[index + 2 : index + 4]) <= _HEX
        ):
            raw.append(int(encoded[index + 2 : index + 4], 16))
            index += 4
        else:
            return None
    try:
        path = raw.decode("utf-8")
        parts = segments(path)
    except (UnicodeDecodeError, ValueError):
        return None
    if not parts or "/".join(parts) != path or encode_path(parts) != encoded:
        return None
    return path


def encode_value(data: Mapping[str, Any]) -> str:
    """A mapping as the value of its secret: compact JSON, keys sorted, ``$`` escaped.

    Raises:
        ValueError: If a key is not a non-empty string. The message never holds a value.
    """
    fields: dict[str, str] = {}
    for name, value in data.items():
        if not isinstance(name, str) or not name:
            raise ValueError("Doppler secret keys must be non-empty strings")
        fields[name] = str(value)
    encoded = json.dumps(fields, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    # "$" appears only inside JSON strings, where $ decodes back to it.
    return encoded.replace("$", "\\u0024")


def decode_mapping(raw: Any) -> dict[str, str] | None:
    """The mapping a value holds, if it is a JSON object of text; otherwise ``None``."""
    if not isinstance(raw, str) or not raw.startswith("{"):
        return None
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or not all(
        isinstance(value, str) for value in document.values()
    ):
        return None
    return document


def is_hegemony_value(raw: Any) -> bool:
    """Whether a value is one Hegemony writes: a JSON object of text."""
    return decode_mapping(raw) is not None


def field_values(value: Any) -> list[str]:
    """Every text an error must not show for ``value``: a mapping's field values,
    or a raw secret value with, when it holds one, its mapping's field values."""
    if isinstance(value, Mapping):
        return [str(field) for field in value.values()]
    if not isinstance(value, str):
        return []
    return [value, *(decode_mapping(value) or {}).values()]
