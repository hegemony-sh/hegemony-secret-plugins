<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-secret-infisical

Infisical secret backend plugin for Hegemony, packaged as an out-of-tree wheel.
It is discovered at runtime via the `hegemony.secret_backends` entry-point group
(`infisical = "hegemony_secret_infisical:register"`) and contributes one backend
type:

| Backend type | Notes |
|--------------|-------|
| `infisical` | The secrets of one environment of an Infisical project; a Hegemony secret is a folder, its keys are the secrets in that folder |

It works with Infisical Cloud (`https://app.infisical.com`, or
`https://eu.infisical.com` in the EU) and self-hosted Infisical. It talks to
Infisical's REST API directly with [`httpx`](https://www.python-httpx.org/); it
needs no Infisical SDK or CLI. CI tests it against self-hosted Infisical
v0.165, v0.166 and v0.167 on every change, and against Infisical Cloud every
night once a Cloud account is configured for CI (without one, that job skips its
tests and says so).

## How it works

The plugin logs in as a **machine identity** with
[Universal Auth](https://infisical.com/docs/documentation/platform/identities/universal-auth)
(`POST /api/v1/auth/universal-auth/login`, with a client ID and client secret)
and sends the access token it gets as a bearer token. It keeps the token until a
minute before it expires (or half its lifetime, for a short-lived one) and then
logs in again; it also logs in again, once, when Infisical refuses the token.
Each login uses the client secret once: if you set a usage limit on the client
secret, set it high, or leave it unlimited.

The endpoints it uses:

| Endpoint | For |
|---|---|
| `GET /api/v4/secrets` | `read`, `list` (recursively, without values) and the checks before `write` and `delete` |
| `POST`, `PATCH`, `DELETE /api/v4/secrets/batch` | `write` and `delete`, at most 100 secrets per request |
| `GET`, `POST /api/v2/folders`, `DELETE /api/v2/folders/{name}` | folders |

Redirects are never followed (the token would go with them), a `429` is waited
out (up to three times, as `Retry-After` says, ten seconds at most), and error
messages quote Infisical's own message cut short, with the client secret, the
access token and the values being written masked out.

## Set up Infisical

1. In the organization, create a **machine identity** for Hegemony
   (Organization → Access Control → Identities), with the organization role
   *No Access*.
2. Add **Universal Auth** to it and create a **client secret**. Note the client
   ID and the client secret. Restrict the trusted IPs to your Hegemony hosts if
   you can.
3. Add the identity to the project with a role that may read, create, edit and
   delete secrets and folders in the environment and path Hegemony uses (the
   built-in *Developer* role does, limited to the paths you choose with a custom
   role). With read-only access, Hegemony can resolve secrets but not change
   them; mark the backend read-only in Hegemony then.
4. Note the project ID (Project Settings) and the environment slug (`dev`,
   `staging`, `prod` or your own).

Hegemony reads values exactly as stored. It needs the permission to read secret
**values**; with only *describe* access, `read` raises an error.

## Paths, keys and values

A reference path names a **folder** under `base_path`. The secret is the mapping
of the names of the secrets in that folder to their values:

```text
{{ secret('infisical://orgs/acme/secrets/router/password') }}
```

The portion after `scheme://` splits on the last `/`: everything before it,
`orgs/acme/secrets/router`, is the `path` passed to `read(path)`, here the folder
`<base_path>/orgs/acme/secrets/router`, and `password` is the name of a secret in it.
Secrets in folders below it are not part of it.

**Folder names.** Infisical allows only letters, digits, `-` and `_` in a folder
name (at most 255 characters, at most 20 levels deep). A path segment that fits
is used as it is. Any other segment, for example `router.example` or
`legacy store`, is stored as `x--` followed by the segment with each other
character written as `_` and the two-digit hex code of each of its UTF-8 bytes:
`x--router_2eexample`, `x--legacy_20store`. A segment that already reads like
such an encoded name is encoded too, so it cannot be taken for one:
`x--router_2eexample` is stored as `x--x--router_5f2eexample`. The plugin decodes these names again
when it lists folders, so Hegemony shows the original names; in the Infisical
UI you see the encoded ones. Every Infisical folder name maps back to exactly
one path segment, so folders created in Infisical are all reachable. A segment
that is empty, `.`, `..`, holds a control character or is too long once encoded
is refused with `ValueError`.

**Secret names.** Infisical trims secret names and refuses `:`, `/` and names
over 500 characters. A key that breaks these rules, or has surrounding
whitespace, makes `write` raise `ValueError` before anything is written; keys
are never renamed. Length counts as Infisical counts it, in UTF-16 code units
(a character outside the Basic Multilingual Plane, such as most emoji, counts as
two). Hegemony's own keys (identifiers) always fit.

**Values.** Infisical trims surrounding whitespace off values, keeping one
trailing newline. A value that would not survive that (`"  padded  "`,
`"two newlines\n\n"`), or that starts with `hegemony-json:`, is stored as
`hegemony-json:` followed by the value as a JSON string, and read back as the
original value. Everything else, multi-line PEM blocks included, is stored as
it is. Other Infisical clients see such a value in its wrapped form.

Values are read without expanding Infisical
[secret references](https://infisical.com/docs/documentation/platform/secret-reference)
and without imported secrets, so `${OTHER}` reads back as the literal
`${OTHER}`, as Hegemony wrote it. Other Infisical clients expand it by default.

## Reading, writing, deleting and browsing

- `read` returns the folder's secrets, or `None` when the folder does not exist
  or holds no secrets. A missing project or environment is an error, not a
  missing secret.
- `write` makes the folder hold **exactly** the mapping (replace, not merge: the
  host deletes a key by writing the reduced mapping). It creates the secrets
  that are new, updates those whose value changed, deletes those not in the
  mapping, and leaves the rest untouched, so no version is made for an
  unchanged value. Missing folders, `base_path` included, are created one by
  one, each with the description *Created by Hegemony; removed by Hegemony once
  it is empty.*
- `delete` deletes the folder's secrets. It then deletes the folder, and each
  parent up to (not including) `base_path`, as long as the folder carries that
  description and is empty. Folders made in Infisical by people are never
  deleted, even empty: they may carry access rules, imports, syncs or dynamic
  secrets. Folders are deleted without `forceDelete`, so Infisical itself
  refuses one that is not empty. Deleting a missing secret is not an error.
- `list(path)` returns the sub-folders of `path` that hold folders as `name/`
  and the sub-folders that hold secrets as `name` (a folder holding both is
  listed both ways), with encoded names decoded. Empty folders are left out.
  The platform's discovery walk works on it unchanged.
- `test` logs in afresh, checks that the project and environment exist and that
  the identity may list secrets in `base_path`. While `base_path` does not exist
  yet, `test` passes without that last check, so it does not prove the identity
  may list there; the first `write` creates the folder and shows it.

A `write` lists the folder and then sends the creates, updates and deletes it
needs, as separate requests; Infisical offers no way to make them depend on the
folder being unchanged since the listing. Two writes to the **same** path at the
same time can therefore leave keys from both, or make one of them fail. Hegemony writes a given secret from one place at a time, so this
does not arise in normal use; do not point two Hegemony installations at the
same `base_path`.

If a [change policy](https://infisical.com/docs/documentation/platform/pr-workflows)
covers the path, Infisical holds changes for approval instead of applying them;
`write` and `delete` then raise an error. Exempt the identity from the policy or
use a path no policy covers.

## Versioning and reminders

Infisical keeps every version of a secret and point-in-time snapshots of each
folder ([secret versioning](https://infisical.com/docs/documentation/platform/secret-versioning),
[point-in-time recovery](https://infisical.com/docs/documentation/platform/pit-recovery)),
within your plan's limits. Each `write` that changes a value makes a new
version, and a deleted secret can be restored from a folder snapshot. The
plugin reads only the current version and does not set or change secret
reminders, comments, tags or metadata; reminders set in Infisical stay on a
secret while Hegemony updates its value.

## Multi-tenant (organization) path layout

Hegemony namespaces per-organization secrets as `orgs/<slug>/secrets/<folder>`
and enforces that confinement host-side, before any backend call. This backend
maps such a path to the folder `<base_path>/orgs/<slug>/secrets/<folder>`, and
creates the folders on first write. To confine an organization inside
Infisical as well, give separate backends separate identities whose project
role allows only their `orgs/<slug>` folder.

## Install

The wheel is **opt-in** — it is not bundled in the default images. See the root
[Install From A Release](https://github.com/hegemony-sh/hegemony-secret-plugins/blob/main/README.md#install-from-a-release)
guide for Docker commands, checksum and attestation verification, and
local-wheel development installs. Both the **API** and the **worker** need the
wheel installed into `/opt/venv`, *with* dependencies so `httpx` is pulled in;
restart both after installing so each registry reloads its entry points.

For local development, work from a checkout of this repository, where the
package is a workspace member:

```bash
uv sync --all-packages
```

This package depends only on [`hegemony-secret-sdk`](../../packages/secret_sdk)
and `httpx`; it never imports Hegemony platform internals.

## Configure

Create a secret backend of type `infisical`. The form is schema-driven, and the
`client_secret` field gets a secret/variable picker and refuses plain text.

| Field | Required | Default | Notes |
|---|---|---|---|
| `site_url` | no | `https://app.infisical.com` | `https://eu.infisical.com` for the EU cloud, or your server's address |
| `client_id` | yes | — | Universal Auth client ID of the machine identity |
| `client_secret` | yes | — | Universal Auth client secret |
| `project_id` | yes | — | ID of the project |
| `environment` | yes | — | Environment slug, e.g. `prod` |
| `base_path` | no | `/` | Infisical folder all Hegemony secrets live under, e.g. `/hegemony`; names use letters, digits, `-` and `_` |
| `timeout` | no | `30` | Per-request timeout in seconds |
| `ca_cert_file` | no | — | A CA bundle to trust in addition to the system ones, for a server with a private certificate |
| `allow_insecure_http` | no | `false` | Accept an `http://` site URL (dev servers only: the client secret and values cross the network in cleartext) |

```json
{
  "site_url": "https://eu.infisical.com",
  "client_id": "00000000-0000-0000-0000-000000000000",
  "client_secret": "{{ secret('vault://orgs/default/secrets/infisical/client_secret') }}",
  "project_id": "00000000-0000-0000-0000-000000000001",
  "environment": "prod",
  "base_path": "/hegemony"
}
```

The client secret comes from a bootstrap secret backend (any backend whose own
config uses `env()`/`file()` exclusively, such as the platform's internal
OpenBao) or from the environment with `{{ env('...') }}`.

The plugin uses the proxy in `HTTPS_PROXY` when one is set, and honours
`NO_PROXY`.
