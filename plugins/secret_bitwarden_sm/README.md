<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-secret-bitwarden-sm

Bitwarden Secrets Manager secret backend plugin for Hegemony, packaged as an
out-of-tree wheel. It is discovered at runtime via the `hegemony.secret_backends`
entry-point group (`bitwarden_sm = "hegemony_secret_bitwarden_sm:register"`) and
contributes one backend type:

| Backend type | Notes |
|--------------|-------|
| `bitwarden_sm` | The secrets of one Secrets Manager project, one secret per Hegemony path, as a machine account |

It works with Bitwarden's cloud (bitwarden.com, US or EU) and a self-hosted
Bitwarden server that has Secrets Manager. Unit tests run it against a fake
`bws` on every change, the shared contract suite included; the same suite runs
against bitwarden.com through the real `bws` every night.

[Bitwarden Secrets Manager](https://bitwarden.com/products/secrets-manager/) is
not Bitwarden Password Manager: it has machine accounts, access tokens, projects
and flat secrets (an id, a key, a value and a note). For password-vault items,
use [`hegemony-secret-bitwarden`](../secret_bitwarden/README.md).
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) does not implement
Secrets Manager (its source says so, as of its December 2026 main branch, after
the 1.37.5 release), so this plugin cannot use it.

## How it works

Secrets Manager encrypts every secret on the client; the server only stores the
encrypted form. The plugin does not do that work itself: it runs the
**Secrets Manager CLI, `bws`**, which the operator installs, the way the
Bitwarden plugin runs `bw`. Each read, write, delete or listing runs one or two
short `bws` commands:

| Operation | `bws` commands |
|---|---|
| `read(path)` | `secret list <project>` (it returns every secret of the project with its value) |
| `write(path, data)` | `secret list <project>`, then `secret create` or `secret edit --value=…` |
| `delete(path)` | `secret list <project>`, then `secret delete <id>` |
| `list(path)` | `secret list <project>` |
| `test()` | `bws --version`, then `project get <project>` |

Every command runs with `--output json --color no`. Nothing is cached: each call
sees the project as it is.

- The **access token** reaches `bws` only through its environment
  (`BWS_ACCESS_TOKEN`), never its command line, so `ps` does not show it.
- `bws` keeps a config file and a login **state file** (by default under
  `~/.config/bws`; the state file lets it skip a fresh login, and Bitwarden's
  rate limits on logins, on every command). The plugin gives each backend a
  private directory (mode 0700) for both: a config file with one profile that
  names the server and puts the state file there. The operator's own
  `~/.config/bws` is never read or written, and the directory is removed when
  the backend is closed or garbage-collected, or the process exits.
- Every `BWS_*`, `RUST_*` and `COLORBT_*` variable of the Hegemony process is
  dropped from `bws`'s environment, so no other token, profile or server leaks
  in; backtraces and colours are off.
- Commands run one at a time per backend, with a timeout (`timeout`); a command
  that runs over is killed.

### What `bws` puts on its command line

`bws` takes a secret's value only as a command-line argument (`bws secret create
KEY VALUE PROJECT_ID`, `bws secret edit --value VALUE ID`): it has no option to
read it from standard input or a file. So **while a write runs, the secret's
value (the whole mapping, as JSON) is in the `bws` process's arguments**, which
other users on the same machine can read (`ps`, `/proc/<pid>/cmdline`) unless
`/proc` is mounted with `hidepid=2`. Run the Hegemony API and worker in their own
containers or as their own user, as the platform's images do, so no other user
shares the process table. Reads, listings and deletes put no value on a command
line. The access token never is on one.

### Licences

This package is AGPL-3.0-or-later and contains no Bitwarden code. `bws` is
**not** open source: it is built from the
[`bitwarden/sdk-sm`](https://github.com/bitwarden/sdk-sm) repository, whose
`LICENSE` (and so the `bws` crate's, which points at it) is the *Bitwarden
Software Development Kit License Agreement*, a proprietary licence. The same
holds for Bitwarden's Secrets Manager SDKs (`bitwarden-sdk` on PyPI and the
`bitwarden-sm` Rust crate), which is why the plugin uses none of them. The
operator downloads and installs `bws` and accepts its licence; the plugin only
runs the executable it is given, as it would any program on the `PATH`.

## Install `bws`

The plugin needs `bws` **1.0.0 or newer** (CI uses 2.1.0) on the `PATH` of the
API and the worker, or at the path set in `bws_path`. Get it from the
[`bws` releases](https://github.com/bitwarden/sdk-sm/releases) (`bws-v<version>`,
a zip per platform with a `bws-sha256-checksums-<version>.txt` beside them), or
the Bitwarden help page *Secrets Manager CLI*. Check the zip against the
checksums file before you install it:

```bash
VERSION=2.1.0
curl -fLO "https://github.com/bitwarden/sdk-sm/releases/download/bws-v$VERSION/bws-x86_64-unknown-linux-gnu-$VERSION.zip"
curl -fLO "https://github.com/bitwarden/sdk-sm/releases/download/bws-v$VERSION/bws-sha256-checksums-$VERSION.txt"
grep " bws-x86_64-unknown-linux-gnu-$VERSION.zip\$" "bws-sha256-checksums-$VERSION.txt" | sha256sum --check
unzip "bws-x86_64-unknown-linux-gnu-$VERSION.zip" -d /usr/local/bin
```

## Set up Bitwarden

1. In the organization's Secrets Manager, create a **project** for Hegemony's
   secrets. Its id is in the project's URL and on its settings page.
2. Create a **machine account** and give it **Can read, write** access to that
   project. With *Can read* only, reads work and every write fails: Bitwarden
   answers "not found" rather than "forbidden", and the plugin says the account
   may only read.
3. Create an **access token** for the machine account and store it in a
   bootstrap secret backend (see [Configure](#configure)). Give it an expiry
   date you will act on: an expired token fails every call.

A machine account writes only into projects it has write access to, so the
plugin always creates secrets in the configured project.

## Paths, keys and values

**One Secrets Manager secret per Hegemony secret path.** The secret's **key** is
the path (after `base_path`, if set, and a `/`), its **value** is the Hegemony
mapping as compact JSON with sorted keys, and its **note** starts with
`Managed by Hegemony`:

| Hegemony | Secrets Manager |
|---|---|
| path `orgs/acme/secrets/db`, `base_path` `hegemony` | key `hegemony/orgs/acme/secrets/db` |
| `{"username": "admin", "password": "hunter2"}` | value `{"password":"hunter2","username":"admin"}` |
| written by Hegemony | note `Managed by Hegemony: the value holds this secret's fields as JSON. …` |

Why this mapping, rather than one Secrets Manager secret per key of a mapping:

- A **write is one atomic create or edit**: a mapping never ends up half
  updated, and replacing it (the host removes a key by writing the reduced
  mapping) needs no deletes.
- A **read is one command**, and only one secret per path is ever looked up.
- `list` derives **folders from key prefixes**, so the project browses like a
  tree in Hegemony, and other secrets of the project (outside `base_path`)
  are not touched.

Rules:

- **Keys.** A path segment may hold any printable character but `/` (spaces,
  dots, Unicode). An empty, `.` or `..` segment, a control character, or a path
  that starts or ends with whitespace (`bws` would trim it off the key) is
  refused. A key that starts with `-` is passed after `--`, so `bws` does not
  read it as an option.
- **Values** are kept exactly as given, leading and trailing whitespace and
  newlines included, inside the JSON (as the other plugins keep them). Every
  value is stored as text.
- **Limits.** `bws` refuses a key over 500 characters, a value over 25,000 and a
  note over 7,000; the server refuses a key longer than 1,000 characters once
  encrypted, a value longer than 35,000 and a note longer than 10,000. The
  plugin checks both before it runs `bws`, so the path (with `base_path`) may be
  at most 500 characters (fewer for non-ASCII text) and a mapping's JSON at most
  25,000 characters (`MAX_VALUE_BYTES`; fewer for non-ASCII text: 4-byte
  characters such as emoji count about four times against the encrypted limit).
- **Duplicate keys.** Secrets Manager does not keep keys unique within a
  project. When more than one secret has the key of a path, the plugin refuses
  to read, write or delete it, and names the secrets' ids: picking one silently
  could read or overwrite the wrong secret. Keep one and delete or rename the
  others.

## Reading, writing, deleting and browsing

- **read** returns the mapping a secret Hegemony wrote holds, or `None` when no
  secret has the key. A secret made in Bitwarden (its note does not start with
  `Managed by Hegemony`) reads as one field, `value`, holding its value
  unchanged, so Hegemony can reference secrets people already keep there. A secret
  marked as Hegemony's whose value is not a JSON object of text is refused,
  without quoting it.
- **write** creates the secret with Hegemony's note, or edits the value of the
  one Hegemony wrote. It refuses to overwrite a secret made in Bitwarden: that
  secret may be used by `bws run` or another tool that expects its plain value.
- **delete** deletes the secret Hegemony wrote; Bitwarden moves it to the
  organization's Secrets Manager trash, where an administrator can restore it.
  A missing secret is not an error. A secret made in Bitwarden is never deleted
  from Hegemony.
- **list** shows the folders (from `/` in keys, with a trailing `/`) and then
  the secrets directly under a path, within `base_path`. Keys with an empty
  segment (`a//b`, `a/`) cannot be reached segment by segment and are not
  listed.
- **test** checks that `bws` runs and is new enough, that the token is accepted
  and that the project exists and is shared with the machine account. It cannot
  check write access without writing.

Two Hegemony processes that create the same new path at the same moment can
both create a secret; the next call then reports the duplicate key. Within one
process, writes run one at a time.

## Multi-tenant (organization) path layout

Hegemony namespaces per-organization secrets as `orgs/<slug>/secrets/<folder>`
and enforces that confinement host-side, before any backend call. This backend
maps such a path like any other: the secret's key is
`<base_path>/orgs/<slug>/secrets/<folder>`. All organizations share the one
project; Bitwarden's own access control is per project, so give an organization
that needs a separate grant its own project and its own backend.

## Install

The wheel is **opt-in**: it is not bundled in the default images, and neither is
`bws`. See the root
[Install From A Release](https://github.com/hegemony-sh/hegemony-secret-plugins/blob/main/README.md#install-from-a-release)
guide for Docker commands, checksum and attestation verification, and
local-wheel development installs. Both the **API** (to list/validate the backend
type and resolve secrets) and the **worker** (to resolve secrets at run time)
need the wheel installed into `/opt/venv` and `bws` installed (see
[Install `bws`](#install-bws)); restart both after installing so each registry
reloads its entry points.

For local development, work from a checkout of this repository, where the
package is a workspace member:

```bash
uv sync --all-packages
```

This package depends only on [`hegemony-secret-sdk`](../../packages/secret_sdk)
and the Python standard library; it never imports Hegemony platform internals.

## Configure

Create a secret backend of type `bitwarden_sm`. The form is schema-driven, so
each field below is rendered automatically, and `access_token` gets a
secret/variable picker and refuses plain text.

| Field | Required | Default | Notes |
|---|---|---|---|
| `access_token` | yes | — | The machine account's access token (`0.<id>.<secret>:<key>`) |
| `project_id` | yes | — | Id (UUID) of the project the secrets live in |
| `server_url` | no | `https://vault.bitwarden.com` | `https://vault.bitwarden.eu` for the EU cloud, or your self-hosted server's address. HTTPS only. |
| `base_path` | no | — | Prefix of every key Hegemony uses, e.g. `hegemony` |
| `timeout` | no | `30` | How long one `bws` command may take, in seconds |
| `bws_path` | no | `bws` | The `bws` executable |

```json
{
  "access_token": "{{ secret('vault://orgs/default/secrets/bitwarden-sm/access_token') }}",
  "project_id": "00000000-0000-0000-0000-000000000000",
  "server_url": "https://vault.bitwarden.eu",
  "base_path": "hegemony"
}
```

The access token comes from a bootstrap secret backend (any backend whose own
config uses `env()`/`file()` exclusively, such as the platform's internal
OpenBao) or from the environment with `{{ env('...') }}`.

`bws` reaches the server through the proxy in `HTTPS_PROXY` when one is set.

## Errors

Failures raise `BitwardenSmError` or one of its subclasses:
`BitwardenSmAuthError` (the token is refused), `BitwardenSmPermissionError`
(the machine account may not do this), `BitwardenSmNotFoundError` (Bitwarden
answered "not found", which it also does when the account may not see the
project or may only read it) and `BitwardenSmRateLimitError` (see below).

Bitwarden's servers limit how many requests a client may send, and every
operation lists the project. A command the limit turns away (`429 Too Many
Requests ... Try again in 1m`) changed nothing, so the plugin waits what the
server asks, at most 60 s, and sends it again, twice at most. If the limit
still holds, the operation fails with `BitwardenSmRateLimitError`. Messages carry `bws`'s own error text with the
token masked, except for a failed create or edit: those carry only the HTTP
status or exit status, since the command line held the secret's value. Malformed
paths, too-large data, duplicate keys and secrets not written by Hegemony raise
`ValueError`. No message ever holds a value.
