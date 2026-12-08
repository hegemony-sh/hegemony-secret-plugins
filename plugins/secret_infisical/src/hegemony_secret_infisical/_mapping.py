# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""How Hegemony paths, keys and values become Infisical folders, secret names and values.

Pure functions, without I/O, so the fuzz target and the unit tests reach every rule.

**Folders.** A Hegemony path is a folder path under ``base_path``; each of its
segments is one Infisical folder. Infisical allows only ``A-Z a-z 0-9 - _`` in a
folder name (at most 255 characters), while a Hegemony path may also hold ``.``,
spaces and any other printable character. A segment Infisical would accept is
used as it is. Any other segment is stored as ``x--`` followed by the segment
with every character outside ``A-Z a-z 0-9 -`` written as ``_`` and two
lowercase hex digits per UTF-8 byte (``router.example`` becomes
``x--router_2eexample``), in the spirit of IDNA's ``xn--``. A valid name that
already looks like such an encoding is itself encoded, so every Infisical folder
name maps back to exactly one Hegemony segment, and every segment to one name.

**Secret names.** The keys of a secret's mapping are the names of the secrets in
its folder. Infisical trims them and refuses an empty name, a ``:`` or a ``/``
and names over 500 characters; such keys are refused here, before anything is
written, rather than changed.

**Values.** Infisical trims surrounding whitespace off a value (keeping one
trailing newline). A value that would not come back unchanged, or that starts
with :data:`VALUE_PREFIX`, is stored as that prefix plus the value as a JSON
string, and read back as the original value.
"""

from __future__ import annotations

import json
import re

#: Characters Infisical allows in a folder name.
_FOLDER_NAME_RE = re.compile(r"[A-Za-z0-9_-]+")
#: Characters an encoded segment keeps as they are.
_PLAIN_CHAR_RE = re.compile(r"[A-Za-z0-9-]")
_ESCAPE_RE = re.compile(r"_([0-9a-f]{2})")
FOLDER_ESCAPE_PREFIX = "x--"
MAX_FOLDER_NAME_LENGTH = 255
#: Infisical refuses deeper folders.
MAX_FOLDER_DEPTH = 20

MAX_SECRET_NAME_LENGTH = 500
VALUE_PREFIX = "hegemony-json:"

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

# What JavaScript's String.prototype.trim removes: WhiteSpace and LineTerminator.
_JS_WHITESPACE = "\t\n\v\f\r                  　﻿"


# --- folders -----------------------------------------------------------------------


def is_folder_name(name: str) -> bool:
    """Whether Infisical accepts ``name`` as a folder name."""
    return len(name) <= MAX_FOLDER_NAME_LENGTH and _FOLDER_NAME_RE.fullmatch(name) is not None


def _escape(segment: str) -> str:
    out: list[str] = []
    for character in segment:
        if _PLAIN_CHAR_RE.fullmatch(character):
            out.append(character)
        else:
            out.extend(f"_{byte:02x}" for byte in character.encode("utf-8"))
    return "".join(out)


def _raw_decode(name: str) -> str | None:
    """The segment ``name`` spells as an encoding, ignoring whether it is canonical."""
    if not name.startswith(FOLDER_ESCAPE_PREFIX):
        return None
    body = name[len(FOLDER_ESCAPE_PREFIX) :]
    decoded = bytearray()
    index = 0
    while index < len(body):
        character = body[index]
        if character == "_":
            match = _ESCAPE_RE.match(body, index)
            if match is None:
                return None
            decoded.append(int(match.group(1), 16))
            index = match.end()
        elif _PLAIN_CHAR_RE.fullmatch(character):
            decoded.extend(character.encode("ascii"))
            index += 1
        else:
            return None
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _is_canonical_encoding(name: str) -> bool:
    """Whether ``name`` is what :func:`encode_segment` makes of some valid segment.

    A name that decodes to a segment Hegemony refuses (``.``, a control character,
    a ``/``, which would split it into two segments) is no encoding: it stays a
    plain name, so the folder is still reachable.
    """
    segment = _raw_decode(name)
    return (
        segment is not None
        and segment not in ("", ".", "..")
        and "/" not in segment
        and not _CONTROL_CHAR_RE.search(segment)
        and _encode_unchecked(segment) == name
    )


def _encode_unchecked(segment: str) -> str:
    if _FOLDER_NAME_RE.fullmatch(segment) and not _is_canonical_encoding(segment):
        return segment
    return FOLDER_ESCAPE_PREFIX + _escape(segment)


def encode_segment(segment: str) -> str:
    """The Infisical folder name for one Hegemony path segment.

    Raises:
        ValueError: The segment is empty, ``.`` or ``..``, holds a control
            character, or is too long once encoded.
    """
    if not segment:
        raise ValueError("Infisical secret path has an empty segment")
    if segment in (".", ".."):
        raise ValueError("Infisical secret path has a '.' or '..' segment")
    if _CONTROL_CHAR_RE.search(segment):
        raise ValueError("Infisical secret path contains a control character")
    # Encoding never shortens a segment, so a long one fails before any work.
    name = segment if len(segment) > MAX_FOLDER_NAME_LENGTH else _encode_unchecked(segment)
    if len(name) > MAX_FOLDER_NAME_LENGTH:
        raise ValueError(
            f"Infisical secret path segment is too long: it needs {len(name)} characters "
            f"as an Infisical folder name, at most {MAX_FOLDER_NAME_LENGTH} are allowed"
        )
    return name


def decode_segment(name: str) -> str | None:
    """The Hegemony path segment an Infisical folder name stands for.

    ``None`` when ``name`` is not a folder name Infisical allows (no segment
    maps to it, so Hegemony cannot reach it).
    """
    if not is_folder_name(name):
        return None
    if _is_canonical_encoding(name):
        return _raw_decode(name)
    return name


def split_path(path: str) -> list[str]:
    """The segments of a Hegemony path; surrounding ``/`` are ignored.

    Raises:
        ValueError: ``path`` is not a string, or a segment is malformed.
    """
    if not isinstance(path, str):
        raise ValueError(f"Infisical secret path must be a string, got {type(path).__name__}")
    stripped = path.strip("/")
    if not stripped:
        return []
    segments = stripped.split("/")
    for segment in segments:
        encode_segment(segment)
    return segments


def parse_base_path(base_path: str | None) -> str:
    """Normalize ``base_path`` to ``/a/b`` (``/`` for the root).

    The base path is an Infisical path, so its folder names are used as they are
    and must be names Infisical accepts.

    Raises:
        ValueError: A segment is not a valid Infisical folder name.
    """
    stripped = (base_path or "").strip().strip("/")
    if not stripped:
        return "/"
    segments = stripped.split("/")
    for segment in segments:
        if not is_folder_name(segment):
            raise ValueError(
                "Infisical backend config base_path must be a folder path whose names "
                "use only letters, digits, '-' and '_', e.g. /hegemony"
            )
    if len(segments) > MAX_FOLDER_DEPTH:
        raise ValueError(f"Infisical backend config base_path is deeper than {MAX_FOLDER_DEPTH}")
    return "/" + "/".join(segments)


def join_folder(base_path: str, names: list[str]) -> str:
    """The Infisical folder path of ``names`` (already encoded) under ``base_path``."""
    parts = [part for part in base_path.split("/") if part] + names
    if len(parts) > MAX_FOLDER_DEPTH:
        raise ValueError(
            f"Infisical secret path is too deep: Infisical allows at most {MAX_FOLDER_DEPTH} "
            "nested folders, base_path included"
        )
    return "/" + "/".join(parts)


def folder_path(base_path: str, path: str) -> str:
    """The Infisical folder path a Hegemony path maps to.

    Raises:
        ValueError: ``path`` is malformed or too deep.
    """
    return join_folder(base_path, [encode_segment(s) for s in split_path(path)])


def secret_folder_path(base_path: str, path: str) -> str:
    """Like :func:`folder_path`, for a path that must name a secret (not the root)."""
    if not split_path(path):
        raise ValueError("Infisical secret path must name a folder, got an empty path")
    return folder_path(base_path, path)


# --- secret names and values ------------------------------------------------------


def check_secret_name(name: object) -> str:
    """Return ``name`` if Infisical stores it unchanged as a secret name.

    Raises:
        ValueError: It is not a string, is empty, has surrounding whitespace,
            holds ``:``, ``/`` or a control character, or is too long.
    """
    if not isinstance(name, str) or not name:
        raise ValueError("Infisical secret keys must be non-empty strings")
    if name.strip(_JS_WHITESPACE) != name:
        raise ValueError(f"Infisical secret key {name!r} has surrounding whitespace")
    if ":" in name or "/" in name:
        raise ValueError(f"Infisical secret key {name!r} contains ':' or '/'")
    if _CONTROL_CHAR_RE.search(name):
        raise ValueError(f"Infisical secret key {name!r} contains a control character")
    # Infisical counts JavaScript string length: UTF-16 code units.
    if len(name.encode("utf-16-le")) // 2 > MAX_SECRET_NAME_LENGTH:
        raise ValueError(
            f"Infisical secret key is longer than {MAX_SECRET_NAME_LENGTH} characters "
            "(counted as UTF-16 code units, as Infisical counts them)"
        )
    return name


def infisical_stored_value(value: str) -> str:
    """What Infisical makes of ``value`` when it stores it (its trim rule)."""
    trimmed = value.strip(_JS_WHITESPACE)
    return f"{trimmed}\n" if value.endswith("\n") else trimmed


def encode_value(value: object) -> str:
    """The string to send to Infisical for one value."""
    text = value if isinstance(value, str) else str(value)
    if text.startswith(VALUE_PREFIX) or infisical_stored_value(text) != text:
        return VALUE_PREFIX + json.dumps(text, ensure_ascii=False)
    return text


def decode_value(stored: str) -> str:
    """The value a stored string stands for (see :func:`encode_value`)."""
    if stored.startswith(VALUE_PREFIX):
        try:
            decoded = json.loads(stored[len(VALUE_PREFIX) :])
        except (ValueError, RecursionError):
            return stored
        if isinstance(decoded, str):
            return decoded
    return stored
