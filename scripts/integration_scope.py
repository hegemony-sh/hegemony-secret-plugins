# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Decide which backends' integration jobs a change needs.

Reads the changed paths, one per line, on stdin and prints one ``<backend>=true``
or ``<backend>=false`` line per backend, the format of ``$GITHUB_OUTPUT``. A
backend's jobs run when its plugin or its integration test changed, and every
backend's jobs run when something they all use changed: the SDK, the shared
contract suite, the runner script, the workflow or the dependencies. Anything
else (documentation, unit tests, another plugin) runs none.

Usage:
    git diff --name-only BASE HEAD | python3 scripts/integration_scope.py
    python3 scripts/integration_scope.py --all   # every backend, e.g. nightly

Standard library only: the workflow runs it before installing anything.
"""

from __future__ import annotations

import sys

# Backend -> path prefixes whose change runs its jobs.
BACKENDS: dict[str, tuple[str, ...]] = {
    "vault": (
        "plugins/secret_vault/",
        "tests/integration/test_vault_integration.py",
    ),
    "bitwarden": (
        "plugins/secret_bitwarden/",
        "tests/integration/test_bitwarden_integration.py",
        "tests/integration/vaultwarden_setup.py",
    ),
    "conjur": (
        "plugins/secret_conjur/",
        "tests/integration/test_conjur_integration.py",
    ),
    "infisical": (
        "plugins/secret_infisical/",
        "tests/integration/test_infisical_integration.py",
    ),
}

# Paths every backend's jobs depend on. A new plugin adds its jobs to the
# workflow, so its first pull request runs everything.
SHARED: tuple[str, ...] = (
    "packages/secret_sdk/",
    "tests/integration/contract.py",
    "tests/integration/conftest.py",
    "scripts/run_integration.py",
    "scripts/integration_scope.py",
    ".github/workflows/integration.yml",
    "pyproject.toml",
    "uv.lock",
)


def _matches(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in prefixes)


def scope(paths: list[str]) -> dict[str, bool]:
    """Which backends' integration jobs the changed ``paths`` need."""
    if any(_matches(path, SHARED) for path in paths):
        return dict.fromkeys(BACKENDS, True)
    return {
        name: any(_matches(path, prefixes) for path in paths) for name, prefixes in BACKENDS.items()
    }


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--all"]:
        result = dict.fromkeys(BACKENDS, True)
    elif not argv:
        result = scope([line.strip() for line in sys.stdin if line.strip()])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for name, needed in result.items():
        print(f"{name}={'true' if needed else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
