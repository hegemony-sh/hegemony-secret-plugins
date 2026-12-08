# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Verify the package versions and plugin SDK pins against a release tag.

Without ``--since`` every package must carry the tag's version. With
``--since LAST_TAG`` (what the release does) the packages ``release_scope.py``
picks must carry it and every other package must keep its version from
LAST_TAG. Either way every plugin must pin the SDK's exact version and the
SDK's ``__version__`` must match its package version.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import tomllib

from package_paths import PACKAGE_DIRS, PLUGIN_DIRS, ROOT, SDK_VERSION_FILE
from release_scope import SDK_DIR, scope


def _project_metadata(pyproject) -> dict:
    return tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]


def _version_at(tag: str, pyproject) -> str:
    path = pyproject.relative_to(ROOT).as_posix()
    text = subprocess.run(
        ["git", "show", f"{tag}:{path}"], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout
    return tomllib.loads(text)["project"]["version"]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "tag",
        nargs="?",
        default=os.environ.get("GITHUB_REF_NAME", ""),
        help="Release tag, usually vX.Y.Z",
    )
    parser.add_argument(
        "--since",
        help="Last release tag: only the packages released since it carry the new version",
    )
    args = parser.parse_args()

    version = args.tag.removeprefix("v")
    if not version:
        raise SystemExit("Release tag is required")

    since = args.since or None
    bumped = set(PACKAGE_DIRS) if args.since is None else set(scope(since))
    failures: list[str] = []
    for package_dir in PACKAGE_DIRS:
        pyproject = package_dir / "pyproject.toml"
        metadata = _project_metadata(pyproject)
        if package_dir in bumped or since is None:
            expected = version
        else:
            expected = _version_at(since, pyproject)
        if metadata["version"] != expected:
            failures.append(
                f"{metadata['name']} version is {metadata['version']}, expected {expected}"
            )

    sdk_version = _project_metadata(SDK_DIR / "pyproject.toml")["version"]
    expected_sdk_dependency = f"hegemony-secret-sdk=={sdk_version}"
    for plugin_dir in PLUGIN_DIRS:
        metadata = _project_metadata(plugin_dir / "pyproject.toml")
        if expected_sdk_dependency not in metadata["dependencies"]:
            failures.append(f"{metadata['name']} must depend on {expected_sdk_dependency}")

    sdk_version_text = SDK_VERSION_FILE.read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"$', sdk_version_text, re.MULTILINE)
    if match is None or match.group(1) != sdk_version:
        failures.append(f"{SDK_VERSION_FILE} __version__ must be {sdk_version}")

    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
