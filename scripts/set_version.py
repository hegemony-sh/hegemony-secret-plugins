# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Set the release version on the packages a release bumps.

With ``--since TAG`` only the packages ``release_scope.py`` picks get the new
version; the others keep theirs. Without it every package does (the first
release, or a deliberate bump of the whole repository). Every plugin's SDK pin
then names the SDK's version, whether or not the SDK was bumped.
"""

from __future__ import annotations

import argparse
import re

from package_paths import PACKAGE_DIRS, PLUGIN_DIRS, SDK_VERSION_FILE
from release_scope import SDK_DIR, scope

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[a-zA-Z0-9.+-]+)?$")


def _replace(pattern: str, replacement: str, text: str, *, path: str) -> str:
    next_text, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"Could not update {path}: pattern not found")
    return next_text


def _set_project_version(pyproject, version: str) -> None:
    text = pyproject.read_text(encoding="utf-8")
    text = _replace(
        r'^version = "[^"]+"$',
        f'version = "{version}"',
        text,
        path=str(pyproject),
    )
    pyproject.write_text(text, encoding="utf-8")


def _set_plugin_sdk_pin(pyproject, version: str) -> None:
    text = pyproject.read_text(encoding="utf-8")
    text = _replace(
        r"hegemony-secret-sdk(?:==|>=)[^\",<\]]*(?:,<\d+\.\d+(?:\.\d+)?)?",
        f"hegemony-secret-sdk=={version}",
        text,
        path=str(pyproject),
    )
    pyproject.write_text(text, encoding="utf-8")


def _project_version(pyproject) -> str:
    match = re.search(r'^version = "([^"]+)"$', pyproject.read_text(encoding="utf-8"), re.MULTILINE)
    if match is None:
        raise SystemExit(f"No version in {pyproject}")
    return match.group(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("version", help="Release version without a leading v, e.g. 0.2.0")
    parser.add_argument(
        "--since",
        help="Last release tag: bump only the packages released since it (empty: all)",
    )
    args = parser.parse_args()

    version = args.version.removeprefix("v")
    if not SEMVER.fullmatch(version):
        raise SystemExit(f"Invalid semver release version: {args.version}")

    if args.since is None:
        bumped = list(PACKAGE_DIRS)
    else:
        bumped = list(scope(args.since or None))
        if not bumped:
            raise SystemExit(f"No package to release since {args.since}")
    for package_dir in bumped:
        _set_project_version(package_dir / "pyproject.toml", version)
        print(f"{package_dir.name}: {version}")

    sdk_version = _project_version(SDK_DIR / "pyproject.toml")
    for plugin_dir in PLUGIN_DIRS:
        _set_plugin_sdk_pin(plugin_dir / "pyproject.toml", sdk_version)

    text = SDK_VERSION_FILE.read_text(encoding="utf-8")
    text = _replace(
        r'^__version__ = "[^"]+"$',
        f'__version__ = "{sdk_version}"',
        text,
        path=str(SDK_VERSION_FILE),
    )
    SDK_VERSION_FILE.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
