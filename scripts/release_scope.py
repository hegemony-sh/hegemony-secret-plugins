# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Decide which packages the next release bumps.

A package is released when a commit since the last release tag touches its
directory and is releasable under ``.releaserc.json``: ``feat``, ``fix``,
``perf``, a revert that names the reverted commit (as ``git revert`` writes
it) or a breaking change. A ``ci``, ``test`` or ``docs`` commit,
or a ``fix`` that touches no package directory, releases nothing. When the SDK
is released every plugin is released too, because each pins the SDK's exact
version.

Usage:
    python scripts/release_scope.py                    # since the last v* tag
    python scripts/release_scope.py --since v0.7.1
    python scripts/release_scope.py --github-output    # any=… and packages=… lines
    python scripts/release_scope.py --notes 0.8.0      # the release notes' package table

The default output lists one package directory per line with the commit
subjects that release it, for a person to read.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple

from package_paths import PACKAGE_DIRS, PLUGIN_DIRS, ROOT

SDK_DIR = PACKAGE_DIRS[0]


class Commit(NamedTuple):
    sha: str  # abbreviated
    message: str

    @property
    def subject(self) -> str:
        return self.message.split("\n", 1)[0]


# The types .releaserc.json releases, with an optional scope; "!" before the
# colon marks a breaking change of any type.
_RELEASABLE_HEADER = re.compile(r"^(?:feat|fix|perf)(?:\([^)]*\))?!?:\s")
_BREAKING_HEADER = re.compile(r"^[a-z]+(?:\([^)]*\))?!:\s")
_BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE:\s", re.MULTILINE)
# The conventionalcommits preset's revertPattern: semantic-release's
# `revert: true` rule matches only a message that names the reverted commit
# ("This reverts commit <sha>."), as `git revert` writes it. A bare
# "revert: ..." header has the type "revert", which no rule releases.
_REVERT = re.compile(
    r'^(?:Revert|revert:)\s"?([\s\S]+?)"?\s*This reverts commit (\w*)\.', re.IGNORECASE
)


def is_breaking(message: str) -> bool:
    """Whether a commit message marks a breaking change: ``!`` before the colon,
    or a ``BREAKING CHANGE:`` footer at the start of a line."""
    header = message.split("\n", 1)[0]
    return bool(_BREAKING_HEADER.match(header) or _BREAKING_FOOTER.search(message))


def is_releasable(message: str) -> bool:
    """Whether a commit message releases under the repository's release rules."""
    header = message.split("\n", 1)[0]
    return bool(_RELEASABLE_HEADER.match(header) or _REVERT.match(message) or is_breaking(message))


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout


def last_tag() -> str | None:
    """The newest v* tag reachable from HEAD, or None before the first release."""
    result = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() or None


def releasable_commits(since: str | None, package_dir: Path) -> list[Commit]:
    """Releasable non-merge commits since ``since`` touching ``package_dir``, newest first.

    ``--full-history`` keeps a branch's commit that git's history
    simplification would hide behind a merge whose tree matches its first
    parent. A commit reverted within the range is dropped with its revert,
    as semantic-release's commit analyzer drops the pair.
    """
    revisions = f"{since}..HEAD" if since else "HEAD"
    path = package_dir.relative_to(ROOT).as_posix()
    log = _git(
        "log", "--no-merges", "--full-history", "--format=%H%x1f%h%x1f%B%x1e", revisions, "--", path
    )
    entries = []
    for entry in log.split("\x1e"):
        fields = entry.strip().split("\x1f", 2)
        if len(fields) == 3:
            entries.append((fields[0], fields[1], fields[2].strip()))
    headers = {full_sha: message.split("\n", 1)[0].strip() for full_sha, _, message in entries}
    dropped: set[str] = set()
    # Newest first, as semantic-release reads them. A revert cancels the commit
    # whose full hash and header it names, once: a revert already cancelled by a
    # later revert of it cancels nothing, so a reverted revert restores the
    # original commit, and an edited revert message cancels nothing.
    for full_sha, _, message in entries:
        if full_sha in dropped:
            continue
        revert = _REVERT.match(message)
        if revert is None:
            continue
        reverted = revert.group(2)
        if (
            reverted != full_sha
            and reverted not in dropped
            and headers.get(reverted) == revert.group(1).strip()
        ):
            dropped |= {full_sha, reverted}
    return [
        Commit(sha, message)
        for full_sha, sha, message in entries
        if full_sha not in dropped and is_releasable(message)
    ]


def scope(since: str | None) -> dict[Path, list[Commit]]:
    """Package directory -> the commits that release it, for released packages only.

    Before the first release (``since`` is None) every package is released.
    A plugin released only because the SDK is gets an empty commit list.
    """
    released: dict[Path, list[Commit]] = {}
    for package_dir in PACKAGE_DIRS:
        commits = releasable_commits(since, package_dir)
        if commits or since is None:
            released[package_dir] = commits
    if SDK_DIR in released:
        for plugin_dir in PLUGIN_DIRS:
            released.setdefault(plugin_dir, [])
    return {
        package_dir: released[package_dir]
        for package_dir in PACKAGE_DIRS
        if package_dir in released
    }


def _project(package_dir: Path) -> dict:
    with (package_dir / "pyproject.toml").open("rb") as file:
        return tomllib.load(file)["project"]


def notes(released: dict[Path, list[Commit]], version: str) -> str:
    """The release notes' table of every package and its version after the release.

    semantic-release appends it to the notes of the commits. The release tag
    names a snapshot of the whole repository, which the platform pins; each
    package keeps its own version, the tag of the release that last published
    it. The table shows both: a released package gets ``version``, any other
    keeps the version its ``pyproject.toml`` holds, and the last column marks
    what this release publishes.
    """
    lines = [
        "### Package versions at this tag",
        "",
        "| Package | Version | Published by this release |",
        "| --- | --- | --- |",
    ]
    for package_dir in PACKAGE_DIRS:
        project = _project(package_dir)
        if package_dir not in released:
            mark, package_version = "", project["version"]
        elif released[package_dir]:
            mark, package_version = "yes", version
        else:
            mark, package_version = "yes, for the new SDK version", version
        lines.append(f"| `{project['name']}` | {package_version} | {mark} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Decide which packages the next release bumps.")
    parser.add_argument("--since", help="Last release tag (default: the newest v* tag)")
    parser.add_argument(
        "--github-output",
        action="store_true",
        help="Print any=true|false and packages=<space-separated directories>",
    )
    parser.add_argument(
        "--notes",
        metavar="VERSION",
        help="Print the release notes' table of every package, the released ones at VERSION",
    )
    args = parser.parse_args(argv)
    since = args.since or last_tag()
    released = scope(since)
    names = [package_dir.relative_to(ROOT).as_posix() for package_dir in released]
    if args.notes:
        if released:
            print(notes(released, args.notes))
        return 0
    if args.github_output:
        print(f"any={'true' if released else 'false'}")
        print(f"packages={' '.join(names)}")
        return 0
    if not released:
        print(f"Nothing to release since {since}.")
        return 0
    print(f"Released since {since or 'the start'}:")
    for name, commits in zip(names, released.values(), strict=True):
        reasons = [commit.subject for commit in commits] or ["SDK dependency"]
        print(f"  {name}")
        for reason in reasons:
            print(f"    - {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
