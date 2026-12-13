<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-secret-plugins

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/License-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![CI](https://github.com/hegemony-sh/hegemony-secret-plugins/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/hegemony-sh/hegemony-secret-plugins/actions/workflows/ci.yml)
[![REUSE status](https://api.reuse.software/badge/github.com/hegemony-sh/hegemony-secret-plugins)](https://api.reuse.software/info/github.com/hegemony-sh/hegemony-secret-plugins)
[![Latest release](https://img.shields.io/github/v/release/hegemony-sh/hegemony-secret-plugins?label=Release)](https://github.com/hegemony-sh/hegemony-secret-plugins/releases)
[![PyPI](https://img.shields.io/pypi/v/hegemony-secret-sdk?label=PyPI)](https://pypi.org/project/hegemony-secret-sdk/)
[![FOSSA license scan](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-secret-plugins.svg?type=shield&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-secret-plugins?ref=badge_shield&issueType=license)
[![FOSSA security scan](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-secret-plugins.svg?type=shield&issueType=security)](https://app.fossa.com/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-secret-plugins?ref=badge_shield&issueType=security)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hegemony-sh/hegemony-secret-plugins/badge)](https://scorecard.dev/viewer/?uri=github.com/hegemony-sh/hegemony-secret-plugins)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16405/badge)](https://www.bestpractices.dev/projects/16405)

Secret-backend SDK and plugin wheels for [Hegemony](https://github.com/hegemony-sh/hegemony),
a self-hosted orchestration platform for long-running infrastructure changes.
Hegemony flows carry secret *references*, such as `{{ secret('vault://orgs/default/secrets/db/password') }}`,
never values; a secret backend is what resolves a reference at run time.

| Package | What it is |
| --- | --- |
| [`hegemony-secret-sdk`](packages/secret_sdk/README.md) | The public SDK a backend is written against: the `SecretBackend` protocol, the registry and the entry-point group. Depends only on `pydantic`. |
| [`hegemony-secret-vault`](plugins/secret_vault/README.md) | HashiCorp Vault and OpenBao KV v2 backends (`vault`, the hidden legacy alias `vault_kv2`, and `openbao`), plus optional Transit data-key wrapping. |
| [`hegemony-secret-1password`](plugins/secret_1password/README.md) | 1Password backends: `onepassword_connect` (Connect server) and `onepassword_service_account`. |
| [`hegemony-secret-bitwarden`](plugins/secret_bitwarden/README.md) | Bitwarden Password Manager backend (`bitwarden`): the items in one organization's collections, on Bitwarden's cloud, a self-hosted Bitwarden server or Vaultwarden. Runs the Bitwarden CLI. |
| [`hegemony-secret-bitwarden-sm`](plugins/secret_bitwarden_sm/README.md) | Bitwarden Secrets Manager backend (`bitwarden_sm`): one secret per Hegemony path in one project, on Bitwarden's cloud or a self-hosted Bitwarden server, as a machine account. Runs the Secrets Manager CLI (`bws`). |
| [`hegemony-secret-conjur`](plugins/secret_conjur/README.md) | CyberArk Conjur Open Source backend (`conjur`): one Conjur variable per key of a secret, under a policy branch, over the REST API as a host with an API key. |
| [`hegemony-secret-doppler`](plugins/secret_doppler/README.md) | Doppler backend (`doppler`): one Doppler secret per Hegemony path in one config, through Doppler's REST API with a service token. Works on Doppler's free plan. |
| [`hegemony-secret-infisical`](plugins/secret_infisical/README.md) | Infisical backend (`infisical`): the secrets of one project environment, a folder per Hegemony secret, on Infisical Cloud or a self-hosted server, through Infisical's REST API. |

Each release is one semver tag, `vX.Y.Z`, started by a maintainer. It bumps and
publishes only the packages with a releasable change since the last release, and
every plugin when the SDK changes, so a package's versions can skip numbers. Each
plugin depends on the exact SDK version it was built with.

The tag and a package's version are two different things. The tag names a
snapshot of the whole repository, the one the platform pins. A package's version
is the tag of the release that last published it, so `hegemony-secret-vault`
0.7.1 is in Release v0.7.1 even when a later tag left it unchanged. Each Release's
notes end with a table of every package and its version at that tag, marking the
ones that Release published.

A plugin depends only on `hegemony-secret-sdk` (which depends only on `pydantic`) and
exposes a `register(registry)` callable under the `hegemony.secret_backends`
entry-point group. Secret backends are leaf components — the host injects no services or
context into them; a registered factory receives only an already-resolved configuration
dict and returns a backend instance directly. See the
[SDK README](packages/secret_sdk/README.md).

## How this relates to Hegemony

The platform, [`hegemony-sh/hegemony`](https://github.com/hegemony-sh/hegemony),
owns the secret references, the Settings → Secret Backends screens and the
registry that loads plugins. This repository owns the backends and the SDK they
register through, so a backend can be released, and installed, without a
platform release.

- The platform pins this repository by release tag and commit in its
  `.github/plugin-pins.json`, and builds `hegemony-secret-sdk` and
  `hegemony-secret-vault` into its API and worker images from a checkout at
  that tag.
- Version numbers here are independent of the platform's. These packages have
  their own 0.x line, so a platform release does not imply a release here.
- The other plugin kinds live in sibling repositories:
  [`hegemony-step-plugins`](https://github.com/hegemony-sh/hegemony-step-plugins),
  [`hegemony-inventory-plugins`](https://github.com/hegemony-sh/hegemony-inventory-plugins) and
  [`hegemony-notification-plugins`](https://github.com/hegemony-sh/hegemony-notification-plugins).

## What is auto-installed vs opt-in

- **Auto-installed** with the platform (already present in Hegemony API and worker
  images): `hegemony-secret-sdk` and `hegemony-secret-vault` (the built-in KV v2
  backends — `vault`, the hidden legacy alias `vault_kv2`, and `openbao`). One `hvac`
  client serves both products because OpenBao keeps Vault's HTTP API. See its
  [README](plugins/secret_vault/README.md).
- **Opt-in**: `hegemony-secret-1password` adds the 1Password backend
  (`onepassword_connect` / `onepassword_service_account` backend types). Install it in any
  deployment that wants a 1Password-backed secrets backend. See its
  [README](plugins/secret_1password/README.md).
- **Opt-in**: `hegemony-secret-bitwarden` adds the Bitwarden backend (`bitwarden`
  backend type). It runs the Bitwarden CLI (`bw`), which is not a Python package:
  install `bw` 2025.9.0 or newer in the API and worker images as well. See its
  [README](plugins/secret_bitwarden/README.md).
- **Opt-in**: `hegemony-secret-bitwarden-sm` adds the Bitwarden Secrets Manager
  backend (`bitwarden_sm` backend type). It runs the Secrets Manager CLI (`bws`),
  which is not a Python package and is not under an open-source licence:
  install `bws` 1.0.0 or newer in the API and worker images yourself. See its
  [README](plugins/secret_bitwarden_sm/README.md).
- **Opt-in**: `hegemony-secret-conjur` adds the CyberArk Conjur backend (`conjur`
  backend type). It needs only `httpx`. See its
  [README](plugins/secret_conjur/README.md).
- **Opt-in**: `hegemony-secret-doppler` adds the Doppler backend (`doppler`
  backend type), with a service token. It needs only `httpx`. See its
  [README](plugins/secret_doppler/README.md).
- **Opt-in**: `hegemony-secret-infisical` adds the Infisical backend (`infisical`
  backend type), with a machine identity's Universal Auth credentials. Its only
  dependency besides the SDK is `httpx`. See its
  [README](plugins/secret_infisical/README.md).

Both the **API** (to list/validate the backend type and resolve secrets) and the
**worker** (to resolve secrets at run time) must have an opt-in plugin installed to use it.
Restart both after installing so each registry reloads its entry points. Do not use
`--system`; Hegemony runs from `/opt/venv`.

## Install From A Release

The packages are on PyPI:
[`hegemony-secret-sdk`](https://pypi.org/project/hegemony-secret-sdk/),
[`hegemony-secret-vault`](https://pypi.org/project/hegemony-secret-vault/),
[`hegemony-secret-1password`](https://pypi.org/project/hegemony-secret-1password/),
[`hegemony-secret-bitwarden`](https://pypi.org/project/hegemony-secret-bitwarden/),
[`hegemony-secret-bitwarden-sm`](https://pypi.org/project/hegemony-secret-bitwarden-sm/),
[`hegemony-secret-conjur`](https://pypi.org/project/hegemony-secret-conjur/),
[`hegemony-secret-doppler`](https://pypi.org/project/hegemony-secret-doppler/) and
[`hegemony-secret-infisical`](https://pypi.org/project/hegemony-secret-infisical/)
(each from its first release).
The release workflow uploads each release's wheels and sdists there with
trusted publishing and [PEP 740](https://peps.python.org/pep-0740/)
attestations, which PyPI shows on each file's page. 0.3.6 was uploaded to
PyPI by hand from its GitHub Release, without PEP 740 attestations; earlier
releases are only on the
[Releases page](https://github.com/hegemony-sh/hegemony-secret-plugins/releases).
From the first release after 0.3.6, every GitHub Release carries the same
wheels and sdists and a `SHA256SUMS` file; earlier Releases carry only the
wheels and `SHA256SUMS`. A Release cut by the release workflow while the
repository is public also carries the SLSA provenance bundle; a Release
recovered by hand (see [CONTRIBUTING.md](https://github.com/hegemony-sh/hegemony-secret-plugins/blob/main/CONTRIBUTING.md))
has none.

`hegemony-secret-sdk` and `hegemony-secret-vault` are already in the API and
worker images, so only an opt-in package is installed here:
`hegemony-secret-1password` in the example below. It is installed *with*
dependencies so its 1Password SDKs (`onepasswordconnectsdk`, `onepassword-sdk`)
are pulled in. For Bitwarden, install `hegemony-secret-bitwarden` instead of, or
next to, it, and install the Bitwarden CLI in the same images (see the plugin's
README); for Bitwarden Secrets Manager, `hegemony-secret-bitwarden-sm` and the
`bws` CLI. For Conjur, install `hegemony-secret-conjur` the same way; for Doppler,
`hegemony-secret-doppler`; for Infisical, `hegemony-secret-infisical`, each with
its dependency `httpx`.

```bash
VERSION=X.Y.Z   # the package's version, not the release tag; see Compatibility
API_CONTAINER=<your API container name>
WORKER_CONTAINER=<your worker container name>

failed=
for CONTAINER in "${API_CONTAINER}" "${WORKER_CONTAINER}"; do
  docker exec -u root -it "${CONTAINER}" bash -lc \
    "uv pip install --python /opt/venv/bin/python hegemony-secret-1password==${VERSION}"
  [ $? -eq 0 ] || { echo "Install failed in ${CONTAINER}; not restarting it." >&2; failed=1; break; }
  docker restart "${CONTAINER}"
done
[ -z "${failed}" ]   # non-zero exit status if an install failed
```

Outside the images, `uv pip install hegemony-secret-1password==X.Y.Z` or
`pip install hegemony-secret-1password==X.Y.Z` works the same way.

To install from the GitHub Release instead, which is the only source for releases
before 0.3.6, download the wheel and check it against `SHA256SUMS` before
installing it:

```bash
VERSION=X.Y.Z   # the package's version; its wheel is in Release vX.Y.Z
API_CONTAINER=<your API container name>
WORKER_CONTAINER=<your worker container name>

failed=
for CONTAINER in "${API_CONTAINER}" "${WORKER_CONTAINER}"; do
  docker exec -u root -it "${CONTAINER}" bash -lc "
set -euo pipefail
version=${VERSION}
base=https://github.com/hegemony-sh/hegemony-secret-plugins/releases/download/v\${version}
tmp=\$(mktemp -d)
cd \"\${tmp}\"
curl -fsSLO \"\${base}/SHA256SUMS\"
for wheel in \
  hegemony_secret_1password-\${version}-py3-none-any.whl
do
  curl -fsSLO \"\${base}/\${wheel}\"
  grep \"  \${wheel}$\" SHA256SUMS | sha256sum -c -
done
uv pip install --python /opt/venv/bin/python ./*.whl
rm -rf \"\${tmp}\"
"
  [ $? -eq 0 ] || { echo "Install failed in ${CONTAINER}; not restarting it." >&2; failed=1; break; }
  docker restart "${CONTAINER}"
done
[ -z "${failed}" ]   # non-zero exit status if an install failed
```

For a stronger supply-chain guarantee than checksums alone, also verify the build
provenance attestation generated by the release workflow (requires the `gh` CLI).
It covers every wheel and sdist of a release, and a file downloaded from PyPI is
byte-for-byte the file on the GitHub Release, so the same command checks either:

```bash
gh attestation verify hegemony_secret_1password-${VERSION}-py3-none-any.whl \
  --repo hegemony-sh/hegemony-secret-plugins \
  --signer-workflow hegemony-sh/hegemony-github-workflows/.github/workflows/plugin-release.yml
```

The release workflow of this repository calls the shared `plugin-release.yml`
workflow in `hegemony-sh/hegemony-github-workflows`, and that shared workflow
signs the attestation. So `gh` needs both flags: `--repo` checks that the file
was built from this repository, and `--signer-workflow` checks which workflow
signed it.

Attestations are bound to the repository path at publish time: files from
releases published before the move to the `hegemony-sh` organization are bound
to the path this repository carried then, so verifying one means passing that
path to `--repo` instead, and the workflow that signed that release to
`--signer-workflow`. The release workflow creates attestations only while
the repository is public (the feature needs a public repository or an
Enterprise plan), and creates them when it publishes. A release published while
the repository was private therefore has none, and making the repository public
afterwards does not add one: `gh attestation verify` has nothing to check on it.
`SHA256SUMS` still ships beside every release's assets, but it
checks integrity against a manifest published in the same release rather than
provenance, so where there is no attestation treat it as a consistency check and
not as a stand-in for one.

Or build local wheels from this repository and copy them into the running dev containers:

```bash
cd ../hegemony-secret-plugins
task build

failed=
for CONTAINER in hegemony-dev-api-1 hegemony-dev-worker-1; do
  docker exec -u root "${CONTAINER}" mkdir -p /tmp/secret-wheels
  docker cp dist/. "${CONTAINER}:/tmp/secret-wheels/"
  docker exec -u root -it "${CONTAINER}" bash -lc '
  uv pip install --python /opt/venv/bin/python \
    /tmp/secret-wheels/hegemony_secret_1password-*.whl
  '
  [ $? -eq 0 ] || { echo "Install failed in ${CONTAINER}; not restarting it." >&2; failed=1; break; }
  docker restart "${CONTAINER}"
done
[ -z "${failed}" ]   # non-zero exit status if an install failed
```

These Docker-command installs are runtime changes. Re-run them after recreating a container
or replacing the image.

## Compatibility

Each Hegemony release pins one release of this repository in its
`.github/plugin-pins.json` and is built and tested against exactly that
release. Install the packages at the versions that release holds; the newest
release is on the
[Releases page](https://github.com/hegemony-sh/hegemony-secret-plugins/releases).

A release bumps only the packages that changed in it, so a package's version is
the one in its `pyproject.toml` at the pinned tag, which can be older than the
tag. That version was published on PyPI and as Release `v<version>`. To read
it, for example for `hegemony-secret-1password` at `v0.8.0`:

```bash
curl -fsSL https://raw.githubusercontent.com/hegemony-sh/hegemony-secret-plugins/v0.8.0/plugins/secret_1password/pyproject.toml \
  | grep -m1 '^version'
```

[hegemony.sh/docs/compatibility](https://hegemony.sh/docs/compatibility) shows,
for the current stable Hegemony release, the release of this repository it
pins and every package at its tested version, marked bundled in the
platform images or optional. It is generated from that release's
`hegemony-release.json`. The table below lists the first public pin.

| Hegemony | hegemony-secret-plugins |
| --- | --- |
| 1.0.0 | 0.3.4 |

Hegemony versions before 1.0.0 were not released publicly.

## Build a secret backend

A backend does not have to live in this repository: any wheel that depends on
`hegemony-secret-sdk` and registers a `register(registry)` callable under the
`hegemony.secret_backends` entry-point group is discovered by the platform
(install it into the API and the worker, as above, and restart both). The
[SDK README](packages/secret_sdk/README.md) has the entry-point declaration, a
complete minimal backend (`read`, `write`, `test`), and the config-schema keys
the host form understands. The plugins here are worked examples:
[Vault and OpenBao](plugins/secret_vault/README.md) for a backend with several
auth methods, [1Password](plugins/secret_1password/README.md) for one that
wraps an SDK, [Bitwarden](plugins/secret_bitwarden/README.md) for one that
drives a command-line tool it starts and stops itself, and
[Conjur](plugins/secret_conjur/README.md) for one that maps a secret's keys onto
a store with one value per entry, over a plain REST API, and
[Infisical](plugins/secret_infisical/README.md) and
[Doppler](plugins/secret_doppler/README.md) for ones that talk to a REST API
directly.

## Documentation

- [Hegemony documentation](https://hegemony.sh): the documentation site.
- [Secrets](https://github.com/hegemony-sh/hegemony/blob/HEAD/docs/features/secrets.md):
  secret references, backends and how they are configured in the platform.
- [Internal OpenBao lifecycle](https://github.com/hegemony-sh/hegemony/blob/HEAD/docs/features/openbao-internal.md):
  the bundled OpenBao backend.
- [Installed plugins](https://github.com/hegemony-sh/hegemony/blob/HEAD/docs/guides/plugins.md):
  where the platform lists what is installed.
- Per-package configuration reference: the package READMEs linked above.

## Development

```bash
uv sync --all-packages
uv run pre-commit install --install-hooks
```

If you have [Task](https://taskfile.dev/) installed, the common workflow is:

```bash
task setup
task lint
task test
task build
task smoke
task md:lint
```

The hook set mirrors Hegemony where applicable for this package-only repo: general file
hygiene, pyproject validation, typos, Zizmor, workflow schema checks, REUSE, Ruff,
typecheck, tests, Gitleaks, and commitlint. UI, Docker, OpenAPI, and task-runner hooks stay
in Hegemony because those surfaces are not present here. Gitleaks reads
[`.gitleaks.toml`](.gitleaks.toml), which extends the default ruleset and lists
the one file it allowlists, with the reason.

Run the local equivalent of CI:

```bash
task ci
```

Run every configured pre-commit hook manually:

```bash
task precommit
```

A maintainer starts a release with `task release:run`; it bumps and publishes
only the packages with a releasable change since the last one (`task
release:scope` lists them). See [Contributing](CONTRIBUTING.md#releasing). Do
not bump versions or push tags by hand.

## Contributing, security and licence

- Read [Contributing](CONTRIBUTING.md) first. Every commit needs a DCO sign-off
  (`git commit -s`) and follows Conventional Commits, because commits drive
  releases: a `feat`, `fix` or `perf` commit, or a `git revert` (with its
  `This reverts commit <sha>.` line), touching a package publishes a new
  version of it at the next release.
- Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, and
  do not open public issues for them.
- Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
- Licensed under `AGPL-3.0-or-later`. See [Licensing](LICENSING.md).

[![FOSSA license report](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-secret-plugins.svg?type=large&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fhegemony-sh%2Fhegemony-secret-plugins?ref=badge_large&issueType=license)
