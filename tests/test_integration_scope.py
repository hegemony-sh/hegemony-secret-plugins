# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A pull request runs the integration jobs of the backends it can affect."""

from __future__ import annotations

import io

import pytest

from scripts.integration_scope import BACKENDS, main, scope

NONE = dict.fromkeys(BACKENDS, False)
ALL = dict.fromkeys(BACKENDS, True)


@pytest.mark.parametrize(
    ("path", "backend"),
    [
        ("plugins/secret_vault/src/hegemony_secret_vault/backend.py", "vault"),
        ("tests/integration/test_vault_integration.py", "vault"),
        ("plugins/secret_bitwarden/README.md", "bitwarden"),
        ("tests/integration/vaultwarden_setup.py", "bitwarden"),
        ("plugins/secret_conjur/pyproject.toml", "conjur"),
        ("tests/integration/test_infisical_integration.py", "infisical"),
    ],
)
def test_a_plugin_change_runs_only_its_backend(path: str, backend: str):
    assert scope([path]) == {**NONE, backend: True}


@pytest.mark.parametrize(
    "path",
    [
        "packages/secret_sdk/src/hegemony_secret_sdk/__init__.py",
        "tests/integration/contract.py",
        "scripts/run_integration.py",
        ".github/workflows/integration.yml",
        "uv.lock",
        "pyproject.toml",
    ],
)
def test_a_shared_change_runs_every_backend(path: str):
    assert scope(["README.md", path]) == ALL


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "tests/test_vault_backend.py",
        "plugins/secret_1password/src/hegemony_secret_1password/backend.py",
        ".github/workflows/ci.yml",
        # Only the root pyproject.toml is shared; a plugin's belongs to the plugin.
        "plugins/secret_vault_extra/pyproject.toml",
    ],
)
def test_anything_else_runs_nothing(path: str):
    assert scope([path]) == NONE


def test_two_plugins_run_both():
    paths = ["plugins/secret_vault/x.py", "plugins/secret_conjur/y.py"]
    assert scope(paths) == {**NONE, "vault": True, "conjur": True}


def test_main_prints_github_output_lines(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("plugins/secret_infisical/a.py\n\n"))
    assert main([]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "vault=false",
        "bitwarden=false",
        "conjur=false",
        "infisical=true",
    ]


def test_main_all_runs_every_backend(capsys):
    assert main(["--all"]) == 0
    assert set(capsys.readouterr().out.split()) == {f"{name}=true" for name in BACKENDS}


def test_main_refuses_unknown_arguments(capsys):
    assert main(["--nope"]) == 2
