# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""A release bumps only the packages whose directory a releasable commit touched.

The scope runs against a throwaway git repository with the same layout as
this one: an SDK and two plugins.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _script(name: str):
    # The scripts import each other by bare name, as they do when run.
    sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


release_scope = _script("release_scope")
package_changelog = _script("package_changelog")
prune_dist = _script("prune_dist")
Commit = release_scope.Commit
is_releasable = release_scope.is_releasable


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def _commit(root: Path, path: str, message: str) -> None:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(file.read_text() + "x\n" if file.exists() else "x\n")
    _git(root, "add", path)
    _git(root, "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repository with an SDK and two plugins, released once as v0.1.0."""
    _git(tmp_path, "init", "-q")
    sdk = tmp_path / "packages" / "sdk"
    alpha = tmp_path / "plugins" / "alpha"
    beta = tmp_path / "plugins" / "beta"
    for package_dir in (sdk, alpha, beta):
        package_dir.mkdir(parents=True)
        (package_dir / "pyproject.toml").write_text(
            f'[project]\nname = "hegemony-{package_dir.name}"\nversion = "0.1.0"\n'
        )
        _commit(tmp_path, f"{package_dir.relative_to(tmp_path)}/src.py", "feat: start")
    _git(tmp_path, "tag", "v0.1.0")
    monkeypatch.setattr(release_scope, "ROOT", tmp_path)
    monkeypatch.setattr(release_scope, "PACKAGE_DIRS", (sdk, alpha, beta))
    monkeypatch.setattr(release_scope, "PLUGIN_DIRS", (alpha, beta))
    monkeypatch.setattr(release_scope, "SDK_DIR", sdk)
    return tmp_path


def _names(root: Path, released) -> list[str]:
    return [package_dir.relative_to(root).as_posix() for package_dir in released]


@pytest.mark.parametrize(
    "message",
    [
        "feat: add",
        "fix(vault): mend",
        "perf: speed up",
        'Revert "feat: add"\n\nThis reverts commit 0123abc.',
        'revert: "feat: add"\n\nThis reverts commit 0123abc.',
        "refactor!: drop an option",
        "chore(deps): bump\n\nBREAKING CHANGE: needs Python 3.13",
    ],
)
def test_releasable_messages(message):
    assert is_releasable(message)


@pytest.mark.parametrize(
    "message",
    [
        "ci: run less",
        "docs: explain",
        "test: cover",
        "chore: tidy",
        "featx: no",
        # semantic-release releases neither without the reverted commit's hash.
        "revert: undo",
        'Revert "feat: add"',
    ],
)
def test_other_messages_release_nothing(message):
    assert not is_releasable(message)


def test_only_the_touched_plugin_is_released(repo):
    _commit(repo, "plugins/alpha/src.py", "fix(alpha): mend")
    _commit(repo, "plugins/beta/src.py", "docs(beta): explain")
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == ["plugins/alpha"]
    assert [commit.subject for commit in released[repo / "plugins" / "alpha"]] == [
        "fix(alpha): mend"
    ]


def test_a_fix_outside_the_packages_releases_nothing(repo):
    # The case behind 0.7.1: a fix(ci) commit that changed only CI files.
    _commit(repo, ".github/workflows/ci.yml", "fix(ci): count both sides of a move")
    _commit(repo, "tests/test_alpha.py", "fix(tests): steady a test")
    assert release_scope.scope("v0.1.0") == {}


def test_an_sdk_release_releases_every_plugin(repo):
    _commit(repo, "packages/sdk/src.py", "feat(sdk): add a helper")
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == ["packages/sdk", "plugins/alpha", "plugins/beta"]
    assert released[repo / "plugins" / "beta"] == []


def test_a_branch_commit_hidden_by_history_simplification_is_found(repo):
    # The branch's feat and an identical chore on main: the merge's tree
    # matches its first parent, which plain path-limited git log simplifies away.
    _git(repo, "checkout", "-q", "-b", "topic")
    _commit(repo, "plugins/alpha/src.py", "feat(alpha): add")
    _git(repo, "checkout", "-q", "-")
    _commit(repo, "plugins/alpha/src.py", "chore: sync tree")
    _git(repo, "merge", "-q", "--no-ff", "-m", "Merge branch topic", "topic")
    assert _names(repo, release_scope.scope("v0.1.0")) == ["plugins/alpha"]


def _revert_last(root: Path) -> None:
    _git(root, "revert", "--no-edit", "HEAD")


def _revert_the_revert(root: Path) -> None:
    """Revert HEAD with the message git before 2.43 wrote ("Reapply" since)."""
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()
    _git(root, "revert", "--no-commit", "HEAD")
    subject = 'Revert "Revert "feat(alpha): add""'
    _git(root, "commit", "-m", f"{subject}\n\nThis reverts commit {head}.")


def test_a_commit_reverted_in_the_same_release_releases_nothing(repo):
    _commit(repo, "plugins/alpha/src.py", "feat(alpha): add")
    _revert_last(repo)
    assert release_scope.scope("v0.1.0") == {}


def test_a_revert_of_an_earlier_release_still_releases(repo):
    _git(repo, "tag", "-d", "v0.1.0")
    _commit(repo, "plugins/alpha/src.py", "feat(alpha): add")
    _git(repo, "tag", "v0.1.0")
    _revert_last(repo)
    assert _names(repo, release_scope.scope("v0.1.0")) == ["plugins/alpha"]


def test_a_reverted_revert_restores_the_commit(repo):
    _commit(repo, "plugins/alpha/src.py", "feat(alpha): add")
    _revert_last(repo)
    _revert_the_revert(repo)
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == ["plugins/alpha"]
    assert [c.subject for c in released[repo / "plugins/alpha"]] == ["feat(alpha): add"]


def test_an_edited_revert_message_cancels_nothing(repo):
    _commit(repo, "plugins/alpha/src.py", "feat(alpha): add")
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()
    _git(repo, "revert", "--no-commit", "HEAD")
    _git(repo, "commit", "-m", f"revert: disable it\n\nThis reverts commit {head}.")
    released = release_scope.scope("v0.1.0")
    assert _names(repo, released) == ["plugins/alpha"]
    assert len(released[repo / "plugins/alpha"]) == 2


def test_a_revert_of_a_subject_with_trailing_spaces_still_cancels(repo):
    (repo / "plugins/alpha/src.py").write_text("trailing spaces\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "--cleanup=verbatim", "-m", "feat(alpha): add  \n\nBody.\n")
    _revert_last(repo)
    assert release_scope.scope("v0.1.0") == {}


def test_the_first_release_releases_everything(repo):
    assert len(release_scope.scope(None)) == 3


def test_github_output(repo, capsys):
    _commit(repo, "plugins/beta/src.py", "feat(beta): add")
    assert release_scope.main(["--since", "v0.1.0", "--github-output"]) == 0
    assert capsys.readouterr().out.splitlines() == ["any=true", "packages=plugins/beta"]


def test_github_output_when_nothing_changed(repo, capsys):
    assert release_scope.main(["--since", "v0.1.0", "--github-output"]) == 0
    assert capsys.readouterr().out.splitlines() == ["any=false", "packages="]


_TABLE_HEAD = [
    "### Package versions at this tag",
    "",
    "| Package | Version | Published by this release |",
    "| --- | --- | --- |",
]


def test_notes_list_every_package_and_mark_the_released_one(repo, capsys):
    _commit(repo, "plugins/beta/src.py", "fix(beta): mend")
    assert release_scope.main(["--since", "v0.1.0", "--notes", "0.2.0"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        *_TABLE_HEAD,
        "| `hegemony-sdk` | 0.1.0 |  |",
        "| `hegemony-alpha` | 0.1.0 |  |",
        "| `hegemony-beta` | 0.2.0 | yes |",
    ]


def test_notes_after_an_sdk_release_say_why_the_plugins_moved(repo, capsys):
    _commit(repo, "packages/sdk/src.py", "feat(sdk): add")
    _commit(repo, "plugins/alpha/src.py", "fix(alpha): mend")
    assert release_scope.main(["--since", "v0.1.0", "--notes", "0.2.0"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        *_TABLE_HEAD,
        "| `hegemony-sdk` | 0.2.0 | yes |",
        "| `hegemony-alpha` | 0.2.0 | yes |",
        "| `hegemony-beta` | 0.2.0 | yes, for the new SDK version |",
    ]


def test_notes_are_empty_when_nothing_is_released(repo, capsys):
    assert release_scope.main(["--since", "v0.1.0", "--notes", "0.2.0"]) == 0
    assert capsys.readouterr().out == ""


def test_changelog_section_groups_commits():
    commits = [
        Commit("aaa1111", "feat(alpha): add a field"),
        Commit("bbb2222", "fix(alpha): mend a path"),
        Commit("ccc3333", "feat(alpha)!: drop an option"),
    ]
    text = package_changelog.section("0.2.0", "2026-01-02", commits, sdk_version=None)
    assert text.startswith("## 0.2.0 (2026-01-02)\n")
    assert "### Breaking changes\n\n- drop an option (ccc3333)" in text
    assert "### Features\n\n- add a field (aaa1111)" in text
    assert "### Bug fixes\n\n- mend a path (bbb2222)" in text
    assert text.index("Breaking") < text.index("Features") < text.index("Bug fixes")


def test_changelog_names_the_sdk_for_a_dependency_only_release():
    text = package_changelog.section("0.2.0", "2026-01-02", [], sdk_version="0.2.0")
    assert "### Dependencies\n\n- hegemony-secret-sdk 0.2.0" in text


def test_changelog_keeps_a_fix_that_only_mentions_the_breaking_token_a_fix():
    commits = [Commit("aaa1111", "fix: handle the literal BREAKING CHANGE: token")]
    text = package_changelog.section("0.2.0", "2026-12-10", commits, None)
    assert "### Bug fixes" in text and "### Breaking changes" not in text


def test_changelog_gives_the_breaking_footer_note():
    message = (
        "chore(deps)!: bump\n\nBody.\n\nBREAKING CHANGE: needs\nPython 3.13\n"
        "Signed-off-by: Test <test@example.invalid>"
    )
    text = package_changelog.section("0.2.0", "2026-12-10", [Commit("bbb2222", message)], None)
    assert "### Breaking changes\n\n- bump: needs Python 3.13 (bbb2222)\n" in text


def test_changelog_reads_a_breaking_note_that_starts_on_the_next_line():
    message = (
        "chore(deps)!: bump\n\nBREAKING CHANGE:\nneeds Python 3.13.\n\nRun uv sync.\n\n"
        "Signed-off-by: Test <test@example.invalid>"
    )
    text = package_changelog.section("0.2.0", "2026-12-10", [Commit("bbb2222", message)], None)
    assert "- bump: needs Python 3.13. Run uv sync. (bbb2222)\n" in text


def test_changelog_keeps_trailers_and_issue_references_out_of_the_note():
    message = (
        "chore(deps)!: bump\n\nBREAKING CHANGE: needs Python 3.13.\n\n"
        "Closes #34\nRefs: #12\nSigned-off-by: Test <test@example.invalid>"
    )
    text = package_changelog.section("0.2.0", "2026-12-10", [Commit("bbb2222", message)], None)
    assert "- bump: needs Python 3.13. (bbb2222)\n" in text


def test_changelog_prepends_after_the_title(tmp_path):
    changelog = tmp_path / "CHANGELOG.md"
    package_changelog.prepend(changelog, "## 0.1.0 (2026-01-01)\n\n- old\n")
    package_changelog.prepend(changelog, "## 0.2.0 (2026-01-02)\n\n- new\n")
    text = changelog.read_text()
    assert text.startswith("# Changelog\n\n## 0.2.0")
    assert text.index("0.2.0") < text.index("0.1.0")


def test_prune_keeps_only_the_release_version(tmp_path):
    for name in (
        "hegemony_secret_vault-0.8.0-py3-none-any.whl",
        "hegemony_secret_vault-0.8.0.tar.gz",
        "hegemony_secret_conjur-0.7.0-py3-none-any.whl",
        "hegemony_secret_conjur-0.7.0.tar.gz",
        "hegemony_secret_sdk-0.8.0rc1-py3-none-any.whl",
    ):
        (tmp_path / name).write_text("x")
    kept = prune_dist.prune(tmp_path, "0.8.0")
    assert [path.name for path in kept] == [
        "hegemony_secret_vault-0.8.0-py3-none-any.whl",
        "hegemony_secret_vault-0.8.0.tar.gz",
    ]
    assert sorted(path.name for path in tmp_path.iterdir()) == [path.name for path in kept]
