<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Contributing

This repository is part of the Hegemony project. Its source is licensed under
`AGPL-3.0-or-later`. Your contribution is licensed under the same terms, and
contributing it transfers no copyright to the project. There is no Contributor
License Agreement. See [LICENSING.md](LICENSING.md).

The project's own files name Rexonix s.r.o. as the copyright holder, and those
with an SPDX header also name Jakub Trávník as the author (see
[LICENSING.md](LICENSING.md)). If you do not write on behalf of Rexonix s.r.o.,
you keep the copyright in your contribution and may add your own
`SPDX-FileCopyrightText` line to the header of a file you change, as REUSE
recommends.

## Code of Conduct and security

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Report vulnerabilities privately through the process in
[SECURITY.md](SECURITY.md). Do **not** open public issues for vulnerabilities,
leaked secrets, exploit details, or suspected compromise.

## Licensing and DCO

The [Code of Conduct](CODE_OF_CONDUCT.md) is adapted third-party documentation
under CC-BY-4.0; preserve its attribution and license when editing it. The
source-code licensing and contribution rules below continue to apply to code.

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/) (DCO),
version 1.1. A `Signed-off-by:` line certifies that you wrote the change, or
otherwise have the right to submit it under the project licence. Sign off with
`git commit -s`, which adds a trailer like this:

```text
Signed-off-by: Your Name <your.email@example.com>
```

The DCO GitHub App checks every commit in a pull request: the
sign-off's name and email must match the commit's author. Merge
commits and commits by GitHub bot accounts are skipped. To add a missing
sign-off to every commit on your branch, run
`git rebase --signoff origin/main` and force-push the branch.

A commit written by an AI coding agent is signed off by the person who directs
the agent and submits the work, as its author; the agent is credited in a
`Co-authored-by:` trailer and never signs off in its own name. See the
platform's
[CONTRIBUTING.md](https://github.com/hegemony-sh/hegemony/blob/HEAD/CONTRIBUTING.md#licensing-and-dco).

Licensing questions: [contact@hegemony.sh](mailto:contact@hegemony.sh).

## Development setup

You need Python 3.11 or newer (CI runs 3.14, the version the Hegemony images run) and [uv](https://docs.astral.sh/uv/);
[Task](https://taskfile.dev/) is optional. You do not need a checkout of the
Hegemony platform, and no Vault, OpenBao, 1Password, Bitwarden, Conjur,
Doppler or Infisical server, nor the Bitwarden CLIs: the unit tests mock the
clients, and stand in small fakes for `bw`, for `bws` (`tests/fake_bws.py`,
which the shared contract suite also runs against), for Doppler's API (which it
runs against too) and for Infisical's API.

```bash
git clone https://github.com/hegemony-sh/hegemony-secret-plugins.git
cd hegemony-secret-plugins
uv sync --all-packages
uv run pre-commit install --install-hooks
```

Before you open a pull request, run the checks CI runs (`task ci` runs the same
set):

```bash
uv run ruff check packages plugins tests scripts fuzz
uv run ruff format --check packages plugins tests scripts fuzz
uv run reuse lint
uv run ty check
uv run pytest -v --tb=short -m "not integration" --cov --cov-report=term
uv run python scripts/build_wheels.py
uv run python scripts/smoke_install_wheels.py
```

The test command measures line and branch coverage of `packages/` and
`plugins/` by the unit tests and fails below `fail_under` in `pyproject.toml`
(`task test:coverage` runs it). When a change raises coverage, raise the floor
with it; a pull request that lowers the floor says why.

`task md:lint` lints the Markdown, and `task precommit` runs every pre-commit
hook, including typos, Zizmor and Gitleaks. Gitleaks reads
[`.gitleaks.toml`](.gitleaks.toml): it extends the default ruleset, and the one
file it allowlists is listed there with the reason. A scan failure is never
fixed by disabling a rule.

The repository is [REUSE](https://reuse.software/) compliant. Every file carries
an `SPDX-FileCopyrightText` and an `SPDX-License-Identifier` tag: copy the
header of a neighbouring file into a new one. Files that cannot carry a comment
(JSON, lockfiles) are covered by `REUSE.toml`.

A first-party file with an SPDX header names Rexonix s.r.o. as the copyright
holder and Jakub Trávník as the author, in the file's own comment syntax:

<!-- REUSE-IgnoreStart -->

```python
# SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later
```

<!-- REUSE-IgnoreEnd -->

## Integration tests

The integration tests in `tests/integration/` run a plugin against a real
server. A plain `uv run pytest` skips them. To run them, you need Docker:
`scripts/run_integration.py` starts a throwaway dev server on a loopback port,
runs the tests against it and removes it again.

```bash
uv run python scripts/run_integration.py vault --image hashicorp/vault:1.21
uv run python scripts/run_integration.py openbao --image openbao/openbao:2.7
uv run python scripts/run_integration.py vaultwarden --image vaultwarden/server:1.37.5
uv run python scripts/run_integration.py conjur --image cyberark/conjur:1.27.0
uv run python scripts/run_integration.py infisical --image infisical/infisical:v0.167.23
```

Conjur keeps its data in PostgreSQL, so for `conjur` the script also starts a
`postgres` container on a Docker network of their own, has the server create
the account at startup, and passes the tests the account admin's API key. The
tests then load a policy that creates their own hosts and policy branch.

Infisical needs PostgreSQL and Redis: the script starts them as sidecar
containers on a Docker network made for the run, gives the server encryption
keys made for the run, and waits for its database migrations (about a minute).
The tests then bootstrap the server through its admin API: an admin, an
organization, a project and the machine identities they log in as.

The Bitwarden tests drive the real Bitwarden CLI, so they also need `bw` 2025.9.0
or newer (`npm install -g @bitwarden/cli`, or set `HEGEMONY_IT_BW_PATH`). They
run against Vaultwarden, the Bitwarden-compatible server, in Docker; the script
makes a certificate for the run, because `bw` refuses plain `http://`. The tests
create their own throwaway accounts and organization on it
([`tests/integration/vaultwarden_setup.py`](tests/integration/vaultwarden_setup.py)
does the client-side encryption this needs). `bw` 2026.9.0 and later needs
Vaultwarden 1.37 or later; the CI matrix pairs older servers with an older CLI.
`bw` uses `HTTPS_PROXY` but ignores `NO_PROXY`: unset the proxy variables when
the server is on loopback.

Every backend runs the same shared suite,
[`tests/integration/contract.py`](tests/integration/contract.py). It replays
what the Hegemony UI does with a secret, with the same calls in the same order
as the platform API: create, reveal, update and rotate, add and remove keys,
delete, claim, discovery and the connection check, with multi-line, non-ASCII
and long values. A backend that cannot do something (Terraform state key
wrapping needs Vault Transit) declares that, so losing a capability fails the
suite instead of skipping it. A new backend plugin subclasses
`SecretBackendContract` in its own integration module and adds tests only for
what is unique to it.

Without `--image`, each backend's `latest` image is used (`task test:integration`
runs them all). The [Integration workflow](.github/workflows/integration.yml)
runs every supported server version on each push to `main` and nightly; when
you change which versions are supported, change its matrix. A pull request runs
only the backends it can affect: the plugin it changes, or all of them when it
changes shared code such as the SDK or the contract.
[`scripts/integration_scope.py`](scripts/integration_scope.py) holds the path
lists; add a new backend there when you add its integration job.

1Password cannot run locally, so its integration tests use a real account: a
vault with only test data and a service account limited to that vault. CI runs
them nightly from `main`, with the token from the `integration-saas` GitHub
environment. To run them yourself, use your own test vault, never one with real
secrets in it:

```bash
HEGEMONY_IT_OP_SERVICE_ACCOUNT_TOKEN=... HEGEMONY_IT_OP_VAULT=hegemony-ci \
  uv run pytest tests/integration/test_1password_integration.py -v
```

The 1Password Connect tests start a Connect server in Docker
([`tests/integration/onepassword-connect.compose.yml`](tests/integration/onepassword-connect.compose.yml)),
which syncs the same account. They need a Secrets Automation Connect server
with access to the test vault: its `1password-credentials.json` and a Connect
token for that vault. CI keeps them in the `integration-saas` environment as
the `OP_CONNECT_CREDENTIALS` and `OP_CONNECT_TOKEN` secrets. To run them
yourself:

```bash
OP_SESSION=$(base64 -w0 1password-credentials.json) HEGEMONY_IT_OP_CONNECT_TOKEN=... \
  HEGEMONY_IT_OP_VAULT=hegemony-ci task test:integration:onepassword-connect
```

The Bitwarden cloud tests use a Bitwarden account made for them, on
`vault.bitwarden.eu`: its personal API key and master password, and an
organization with one collection the tests write in. CI keeps the key and the
password in the `integration-saas` environment as the `BW_CLIENTID`,
`BW_CLIENTSECRET` and `BW_PASSWORD` secrets, with the `BW_ORGANIZATION` (name or
id), `BW_COLLECTION` and, optionally, `BW_SERVER_URL` variables. To run them
yourself, against your own test account:

```bash
HEGEMONY_IT_BW_SERVER_URL=https://vault.bitwarden.eu HEGEMONY_IT_BW_CLIENTID=user.... \
  HEGEMONY_IT_BW_CLIENTSECRET=... HEGEMONY_IT_BW_PASSWORD=... \
  HEGEMONY_IT_BW_ORGANIZATION=... HEGEMONY_IT_BW_COLLECTION=hegemony-ci \
  task test:integration:bitwarden-cloud
```

The Infisical Cloud tests use a machine identity with Universal Auth, made for
them, that is a member of one test project. They write only under
`/hegemony-it` in the given environment. CI keeps its credentials in the
`integration-saas` environment as the `INFISICAL_CLIENT_ID` and
`INFISICAL_CLIENT_SECRET` secrets, with the `INFISICAL_PROJECT_ID`,
`INFISICAL_ENVIRONMENT` and, optionally, `INFISICAL_SITE_URL` (default
`https://app.infisical.com`) variables; the nightly job skips with a notice
until they are set. To run them yourself:

```bash
HEGEMONY_IT_INFISICAL_SITE_URL=https://app.infisical.com HEGEMONY_IT_INFISICAL_CLIENT_ID=... \
  HEGEMONY_IT_INFISICAL_CLIENT_SECRET=... HEGEMONY_IT_INFISICAL_PROJECT_ID=... \
  HEGEMONY_IT_INFISICAL_ENVIRONMENT=dev task test:integration:infisical-cloud
```

The Bitwarden Secrets Manager tests run against bitwarden.com only: Vaultwarden
does not implement Secrets Manager, and a self-hosted Bitwarden server needs an
Enterprise licence for it. They use a machine account made for them, with
*Can read, write* access to one project that holds only test data; they write
under the key prefix `hegemony-it/` and clear what runs that died left there.
CI keeps the account's access token in the `integration-saas` environment as
the `BWS_ACCESS_TOKEN` secret, with the `BWS_PROJECT_ID` and, optionally,
`BWS_SERVER_URL` (default `https://vault.bitwarden.com`) variables; the nightly
job installs a pinned `bws` release, checks its SHA-256, and skips with a notice
until the account is set. To run them yourself, with `bws` on the PATH (or
`HEGEMONY_IT_BWS_PATH` set):

```bash
HEGEMONY_IT_BWS_ACCESS_TOKEN=... HEGEMONY_IT_BWS_PROJECT_ID=... \
  task test:integration:bitwarden-sm-cloud
```

The Doppler tests run against api.doppler.com only: Doppler has no server to
run locally. They use a project that holds only test data, on any plan (the
free Developer plan is enough), and a *Read/Write* service token for one of its
configs; they write only secrets named under `HEGEMONY_IT` and clear what runs
that died left there. CI keeps the token in the `integration-saas` environment
as the `DOPPLER_TOKEN` secret; the nightly job skips with a notice until it is
set. To run them yourself:

```bash
HEGEMONY_IT_DOPPLER_TOKEN=... task test:integration:doppler-cloud
```

## Commits and pull requests

Use [Conventional Commits](https://www.conventionalcommits.org/) for every
commit. The commit-msg hook and CI enforce it through `commitlint.config.mjs`;
a scope is optional and free-form (lower-case letters, digits and single dashes,
at most 20 characters, comma-separated).

The commit type matters more here than in most projects, because **commits
decide releases**: at the next release, a `fix`, `perf` or `feat` commit, or a
revert, publishes a new version of each package whose directory it touches, and
the other types publish nothing. A revert counts only when its message carries
the `This reverts commit <sha>.` line that `git revert` writes; a bare
`revert:` header releases nothing. The table under
[Releasing](#releasing) lists them. Use `docs`, `ci`, `test`, `refactor` and
`chore` for changes that must not ship, and `fix` or `feat` only for a change to
the packages themselves.

Keep a pull request small and tied to an issue or a clear problem. A change to
a backend comes with tests for its success and failure paths. Say in the
description what you ran.

## Test fixtures

Test data and examples are synthetic. Never commit a real token, role or secret
ID, password, service account token, Connect token, API key, master password,
client secret or private key, even one that
has been revoked or is only ever used in a test, and never the address of a real
server.

- Use values that cannot be mistaken for real credentials: short and plainly
  fake, such as `tok`, `rid` and `sid`, `hunter2`, `ops_test`, `minted-token`.
  A string shaped like a real token (a Vault `hvs.` token, a JWT, a 1Password
  `ops_` token with a real-looking body) is not acceptable, even if it is fake.
- Use reserved names and addresses: `example.com` and `*.example` hostnames,
  Docker-style service names such as `vault` and `openbao`, and the private
  ranges of RFC 1918 for addresses.
- Use made-up people and organizations (`alice`, `acme`), never real ones.
- Never paste output captured from a real Vault, OpenBao, 1Password, Bitwarden,
  Conjur, Doppler or Infisical server, or from the Bitwarden CLIs (`bw`, `bws`).
  Write the smallest response the test needs by hand.

If a scanner reports a fixture, change the fixture; do not suppress the finding
unless it is a false positive, and then say why next to the suppression.

## Adding a backend

A secret backend does not have to live in this repository: any wheel that
depends on `hegemony-secret-sdk` and registers under the
`hegemony.secret_backends` entry-point group is discovered by the platform. The
[SDK README](packages/secret_sdk/README.md) shows how. Open an issue before you
start on a new backend here, so we can agree whether it belongs in this
repository or in a package of its own. A backend added here runs the shared
[integration suite](#integration-tests) against a real server or account.

## Releasing

A maintainer starts a release with `task release:run` (the `Release` workflow
on `main`); merges collect on `main` until then. `task release:scope` shows
beforehand what a release would bump.

The workflow first lists the packages to release (`scripts/release_scope.py`):
those with a releasable commit (see the table below) that touches the
package's directory since the last tag, plus every plugin when the SDK is one
of them, because each plugin pins the SDK's exact version. The paths decide,
not the scope: a commit that changes only files outside the package
directories, such as a `fix(ci)` touching only workflows, releases nothing. When no package
qualifies the run stops there. Otherwise it calls the shared
`plugin-release.yml` release workflow of the Hegemony organization, pinned by
commit in `.github/workflows/release.yml`, which runs
[semantic-release](https://semantic-release.gitbook.io/):
it reads the Conventional Commits since the last tag, derives the next
version from them, sets it on the packages to release and moves every plugin's
SDK pin to the SDK's version (`scripts/set_version.py --since`), refreshes
`uv.lock`, prepends each released package's own `CHANGELOG.md`
(`scripts/package_changelog.py`) and the repository's, builds and
smoke-installs every package together, keeps only the released packages'
wheels and sdists (`scripts/prune_dist.py`), commits
`chore(release): X.Y.Z [skip ci]`, tags `vX.Y.Z` and publishes those files and
`SHA256SUMS` as the GitHub Release. The release notes end with a table of
every package and its version at the tag, marking the ones the release
publishes (`scripts/release_scope.py --notes`): the tag names a snapshot of the
repository, and each package's version is the tag that last published it. A package left out keeps its version, so
versions can skip numbers (a plugin can go from 0.7.0 to 0.9.0); the tag
names the release, which the Hegemony platform pins. The `pypi` job of `release.yml` then uploads the same wheels and
sdists to PyPI with trusted publishing and PEP 740 attestations; it runs in
the `pypi` environment, so a maintainer approves it. That job lives in this
repository's workflow because trusted publishing does not work inside a
reusable workflow. Do not bump versions or push `v*` tags by hand. The workflow releases as the organization's
`hegemony-release` GitHub App, from the `RELEASE_APP_CLIENT_ID` variable and the
`RELEASE_APP_PRIVATE_KEY` secret set at organization level; the shared workflow
fails fast with a clear message when the key is empty.

| Commits since the last tag (touching a package) | Release |
|---|---|
| `fix`, `perf`, a revert with its `This reverts commit <sha>.` line | patch |
| `feat` | minor |
| breaking change (any type with `!`, such as `feat!:` or `refactor!:`, or a `BREAKING CHANGE:` footer) | **minor, while the major is 0** |
| `chore`, `docs`, `ci`, `test`, `refactor`, `build`, `style` | none |

The 0.x rule is the `"breaking": true` entry in `.releaserc.json`'s
`releaseRules`; once the packages reach 1.0, change its `release` to
`major`. Deleting it is not enough: the analyzer applies every matching
rule and keeps the largest, so a breaking `feat` would still release a minor
through the `feat` rule. The list has no `"release": false` rules, because a
matching one overrides all the others: a breaking `refactor!:` would release
nothing.

Releases are immutable. The pipeline refuses to run when a GitHub Release for
the next tag already exists and never replaces published assets: fix forward
with a new commit, which becomes the next release. PyPI is immutable in the
same way: a file once uploaded cannot be replaced, only yanked. Attestations
are created only while the repository is public, so a release cut while it was
private ships checksums only.

One failure a re-run cannot repair: semantic-release pushes the release
commit and the `vX.Y.Z` tag before it publishes the GitHub Release, so if
publication fails after that push the tag exists without a Release, and the
next run reads the tag as the last release. Maintainers publish that tag's
assets by hand from a checkout of the tag: rebuild the wheels and sdists at
that tag (`uv run python scripts/build_wheels.py`), keep only that release's
packages (`uv run python scripts/prune_dist.py X.Y.Z`), write the checksums with
`(cd dist && sha256sum *.whl *.tar.gz > SHA256SUMS)`, and run
`gh release create vX.Y.Z --verify-tag ... dist/*.whl dist/*.tar.gz dist/SHA256SUMS`.
The `pypi` job does not run in that case, because the workflow did not
publish the Release, so that version reaches PyPI only through a separate
upload.

When the `pypi` job cannot do the upload, a maintainer uploads that Release's
files to PyPI by hand. This covers a tag recovered by hand (the job does not
run for it), a Release cut while the repository was private (it has no
attestations, and the job refuses files without one), and a failed `pypi` job
whose run is older than 30 days (GitHub no longer re-runs it):

```bash
(
  set -euo pipefail
  mkdir pypi-upload
  cd pypi-upload
  gh release download vX.Y.Z --repo hegemony-sh/hegemony-secret-plugins \
    --pattern '*.whl' --pattern '*.tar.gz' --pattern SHA256SUMS
  sha256sum --check --strict SHA256SUMS
  shopt -s nullglob
  files=(*.whl *.tar.gz)
  for file in "${files[@]}"; do
    awk -v f="$file" '$2 == f {found = 1} END {exit !found}' SHA256SUMS || { echo "${file} is not in SHA256SUMS" >&2; exit 1; }
  done
  TWINE_USERNAME=__token__ uvx twine upload --skip-existing "${files[@]}"
)
```

The subshell stops at the first failed step, so nothing is uploaded unless
every file downloaded, matched `SHA256SUMS` and is listed there.

Check the files with `gh attestation verify` first when the Release has
attestations. A PyPI token scoped to one project can upload only that
project, and the command above uploads every project in the Release. So
either create a short-lived account-wide token, paste it when twine asks for
the password and delete it right after, or keep project tokens and run the
upload once per project with only that project's files. A hand upload
carries no PEP 740 attestations.

After the upload, the release workflow's `pypi-verify` job checks what PyPI
serves, with `pypi-verify.yml` from hegemony-github-workflows: every wheel and
sdist in the Release's `SHA256SUMS` must be on PyPI under its project and
version with the same sha256, or the job fails. A file without PEP 740
provenance is a warning. After a hand upload, run the same check from a
checkout of
[hegemony-github-workflows](https://github.com/hegemony-sh/hegemony-github-workflows):

```bash
gh release download vX.Y.Z --repo hegemony-sh/hegemony-secret-plugins \
  --pattern SHA256SUMS --dir /tmp/vX.Y.Z
python3 pypi-check/verify_pypi_release.py /tmp/vX.Y.Z/SHA256SUMS
```

A change merged to the shared workflow reaches this repository through a pull
request that bumps the pinned SHA.

### Maintenance branches

Fixes are released from `main`. A maintenance branch, named `X.Y.x` (`0.9.x`
for the 0.9 releases), is created only when it is needed: a Hegemony
long-term-support line needs a security fix, and it cannot move to the newest
release of this repository. The platform's
[security policy](https://github.com/hegemony-sh/hegemony/blob/main/SECURITY.md#supported-versions)
says which lines are supported.

A maintenance branch takes the security fix, what the fix needs to work, and
repairs that keep the branch buildable. It releases patch versions only:
semantic-release refuses a `feat` or a breaking change there, because the
version would leave the `X.Y` range.

1. Check that `main` has already released a newer minor version. Until it has,
   semantic-release refuses to release from the branch, and the fix belongs on
   `main`.
2. Create the branch from the last tag of that minor version (`v0.9.2` here):

   ```bash
   git fetch origin --tags
   git push origin 'refs/tags/v0.9.2^{commit}:refs/heads/0.9.x'
   ```

3. A repository admin protects the branch with the same rules and required
   checks as `main`, keeps the release GitHub App as a bypass actor, and
   allows the branch in the `pypi` environment. Rules for the pattern `*.*.x`
   cover every later branch too.
4. Open a pull request into the branch with the fix, cherry-picked with
   `git cherry-pick -x`. When the tag is older than this section, first
   cherry-pick the commit that added it: the workflows and `.releaserc.json`
   run as they are on the branch.
5. Start the release on the branch:

   ```bash
   gh workflow run release.yml --ref 0.9.x
   ```

6. Check that the newest release still has GitHub's "Latest" mark, and set it
   back if it moved: `gh release edit <newest tag> --latest`.
7. Move the plugin pin on the platform's `N.x` branch to the new tag.

## Fuzzing

Atheris targets in `fuzz/` exercise Vault Transit keys and timeout configuration, Vault secret paths (the request URL must stay under `path_prefix` and the KV mount), 1Password reference paths and lookup errors, Bitwarden collection paths, server addresses and Bitwarden CLI output, Bitwarden Secrets Manager keys, values, config and `bws` error output, Conjur secret paths and keys, the policy text built from them, server addresses and variable listings, Doppler secret names, values, config and error bodies, and Infisical folder-name encoding, secret names, value wrapping, site addresses and error bodies.
Each target combines malformed raw inputs with generated valid cases and
checks semantic properties. Targets use only synthetic data and perform no
network requests, secret lookups or notification delivery.

```bash
uv sync --frozen --all-packages --group fuzz
uv run --frozen --group fuzz python fuzz/run_campaign.py --seconds 60
```

On Python 3.14 the `fuzz` group installs Atheris 3.1.0, which publishes wheels
for Linux x86-64 only and no source archive. Below 3.14 it installs Atheris
3.0.0, which builds from source where no wheel fits (that needs Clang with
libFuzzer).

On macOS, or on Linux on another processor, fuzz with Python 3.13 instead, with
Clang and libFuzzer installed (Apple's Clang does not include libFuzzer).
Atheris does not support Windows.

```bash
export UV_PYTHON=3.13
uv sync --frozen --all-packages --group fuzz
uv run --frozen --group fuzz python fuzz/run_campaign.py --seconds 60
```

`--seconds 0` replays all corpus inputs, reports each failing filename and
fails after completing replay. CI replays the deterministic seed corpus on
every change. A PR that changes `fuzz/`, `.clusterfuzzlite/`, `.dockerignore` or the workflow
also runs ClusterFuzzLite, for one minute shared by all targets.
`fuzz/seed_corpus.py` generates readable UTF-8 seeds, including boundary cases.
When fixing a discovered bug, add both a seed and a unit regression.

The default-branch nightly workflow spends ten minutes per target, minimizes
the accumulated corpus and caches successful results. PR builds restore it
read-only and add it to their seed archives. No extra credentials or storage
repository are needed. Cache eviction is safe: seed recipes remain in git.
The schedule becomes active after merge.

Nightly `fuzz-results` artifacts contain crash reproducers and Python branch
coverage reports. Local reports are in `build/fuzz-coverage/html/index.html`.
They cover the target modules, including functions outside the fuzzed entry
points; use missing branches to guide target improvements, not as a whole
project coverage claim. Replay a crash with
`uv run --group fuzz python fuzz/<target>_fuzzer.py <crash-file>`.
Bump the workflow corpus cache prefix if changing the input encoding.

To verify the packaged targets used by ClusterFuzzLite:

```bash
docker build -t cflite -f .clusterfuzzlite/Dockerfile .
docker run --rm -e SANITIZER=address -e FUZZING_LANGUAGE=python \
  -v "$PWD/build/fuzz:/out" cflite compile
```
