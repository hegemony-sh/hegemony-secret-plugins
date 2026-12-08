# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Keep in dist/ only the wheels and sdists of the version being released.

The release builds and smoke-installs every package together, then publishes
only the packages it bumped: those carry the release version, the others keep
an older one that is already on PyPI.

Usage:
    python scripts/prune_dist.py 0.8.0
"""

from __future__ import annotations

import argparse
from pathlib import Path

from package_paths import ROOT


def prune(dist: Path, version: str) -> list[Path]:
    """Delete the other versions' files and return the kept ones, sorted."""
    keep = {f"-{version}-py3-none-any.whl", f"-{version}.tar.gz"}
    kept = []
    for path in sorted([*dist.glob("*.whl"), *dist.glob("*.tar.gz")]):
        if any(path.name.endswith(suffix) for suffix in keep):
            kept.append(path)
        else:
            path.unlink()
    return kept


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("version", help="Release version without a leading v")
    args = parser.parse_args(argv)
    version = args.version.removeprefix("v")
    kept = prune(ROOT / "dist", version)
    if not kept:
        raise SystemExit(f"No {version} wheel or sdist in dist/")
    for path in kept:
        print(path.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
