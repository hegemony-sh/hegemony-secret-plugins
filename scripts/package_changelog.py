# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Prepend this release's section to the CHANGELOG.md of each released package.

The repository's CHANGELOG.md lists every release; a package's own changelog
lists only the commits that touched that package, so someone upgrading one
plugin reads only what concerns it. A plugin released only because the SDK was
gets a "Dependencies" line instead.

Usage:
    python scripts/package_changelog.py 0.8.0 --since v0.7.1
"""

from __future__ import annotations

import argparse
import datetime
import re
import tomllib
from pathlib import Path

from package_paths import ROOT
from release_scope import SDK_DIR, Commit, is_breaking, scope

HEADER = "# Changelog\n"

_TYPE = re.compile(r"^(?P<type>[a-z]+)(?:\((?P<scope>[^)]*)\))?(?P<bang>!)?:\s*(?P<text>.*)$")
_SECTIONS = (
    ("breaking", "Breaking changes"),
    ("feat", "Features"),
    ("fix", "Bug fixes"),
    ("perf", "Performance"),
    ("revert", "Reverts"),
)


_FOOTER = re.compile(r"^BREAKING[ -]CHANGE:[ \t]*", re.MULTILINE)
# A git trailer (Signed-off-by:, Refs:) or an issue reference (Closes #12)
# ends the footer's text.
_TRAILER = re.compile(r"^[A-Za-z][A-Za-z0-9-]*(?::\s| #\d)")


def _breaking_note(message: str) -> str:
    """The description of a ``BREAKING CHANGE:`` footer, on one line ("" without one).

    It ends at a trailer such as ``Signed-off-by:``.
    """
    footer = _FOOTER.search(message)
    if footer is None:
        return ""
    words = []
    # The text may start on the next line and run over several paragraphs.
    for line in message[footer.end() :].splitlines():
        if words and _TRAILER.match(line):
            break
        if line.strip():
            words.append(line.strip())
    return " ".join(words)


def _section_of(commit: Commit) -> tuple[str, str]:
    """(section key, entry text) of a releasable commit."""
    match = _TYPE.match(commit.subject)
    if match is None:  # a plain git revert: Revert "..."
        return ("revert", commit.subject)
    if is_breaking(commit.message):
        note = _breaking_note(commit.message)
        return ("breaking", f"{match['text']}: {note}" if note else match["text"])
    return (match["type"], match["text"])


def section(version: str, date: str, commits: list[Commit], sdk_version: str | None) -> str:
    """The Markdown section for one package and release."""
    lines = [f"## {version} ({date})", ""]
    grouped: dict[str, list[str]] = {}
    for commit in commits:
        key, text = _section_of(commit)
        grouped.setdefault(key, []).append(f"- {text} ({commit.sha})")
    for key, title in _SECTIONS:
        if key in grouped:
            lines += [f"### {title}", "", *grouped[key], ""]
    if sdk_version is not None:
        lines += ["### Dependencies", "", f"- hegemony-secret-sdk {sdk_version}", ""]
    return "\n".join(lines) + "\n"


def prepend(changelog: Path, text: str) -> None:
    """Insert ``text`` after the changelog's title, creating the file if needed."""
    body = changelog.read_text(encoding="utf-8") if changelog.exists() else HEADER
    body = body.removeprefix(HEADER).lstrip("\n")
    changelog.write_text(f"{HEADER}\n{text}\n{body}".rstrip("\n") + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("version", help="Release version without a leading v")
    parser.add_argument("--since", default="", help="Last release tag (empty: none)")
    args = parser.parse_args(argv)
    version = args.version.removeprefix("v")
    date = datetime.datetime.now(datetime.UTC).date().isoformat()
    released = scope(args.since or None)
    sdk_version = None
    if SDK_DIR in released:
        with (SDK_DIR / "pyproject.toml").open("rb") as fh:
            sdk_version = tomllib.load(fh)["project"]["version"]
    for package_dir, commits in released.items():
        dependency = sdk_version if package_dir != SDK_DIR else None
        prepend(package_dir / "CHANGELOG.md", section(version, date, commits, dependency))
        print(f"{(package_dir / 'CHANGELOG.md').relative_to(ROOT)}: {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
