<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-secret-bitwarden

Bitwarden secret backend plugin for Hegemony, packaged as an out-of-tree wheel.
It is discovered at runtime via the `hegemony.secret_backends` entry-point group
(`bitwarden = "hegemony_secret_bitwarden:register"`) and contributes one backend
type:

| Backend type | Notes |
|--------------|-------|
| `bitwarden` | The items of one organization in a Bitwarden password vault, addressed as `<collection>/<item>` |

It works with the Bitwarden cloud (bitwarden.com, US or EU), a self-hosted
Bitwarden server and [Vaultwarden](https://github.com/dani-garcia/vaultwarden).
CI tests it against Vaultwarden 1.35, 1.36 and 1.37 on every change, and
against the Bitwarden EU cloud every night.

This is **not** a client for
[Bitwarden Secrets Manager](https://bitwarden.com/products/secrets-manager/)
(machine accounts and access tokens). That is a separate product with a separate
API, and Vaultwarden does not implement it.

## How it works

A Bitwarden server stores only encrypted data; the client holds the keys. The
plugin does not do that work itself: it drives the official
[Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`, GPL-3.0), the supported
way for a program to use a password vault.

1. On first use, each Hegemony process that needs the backend starts its own
   `bw`: it points it at the server, logs in with the user's **personal API
   key** (no second factor, so it works unattended) and unlocks the vault with
   the **master password**.
2. It then runs `bw serve`, the CLI's local API, and sends it every request.
   `bw serve` listens on a **Unix socket** in a directory that only the user
   running Hegemony can enter, never on a network port: whoever can reach an
   unlocked `bw serve` can read the whole vault.
3. The CLI's data directory is that same private directory, created for the
   backend and removed when the process stops. Nothing is shared with other
   `bw` users on the machine.

The API key, master password and session key reach `bw` through its environment,
never its command line, so they do not show in a process list.

## Install the Bitwarden CLI

The plugin needs `bw` **2025.9.0 or newer** (the first release whose `bw serve`
listens on a Unix socket) on the `PATH` of the API and the worker, or at the
path set in `bw_path`. Either:

- the npm package: `npm install -g @bitwarden/cli` (needs Node.js), or
- the standalone binary from the
  [Bitwarden download page](https://bitwarden.com/download/#downloadable-packages)
  or the [CLI releases](https://github.com/bitwarden/clients/releases).

With Vaultwarden older than 1.37, use `bw` 2026.6.0 or older: later releases make
a call at unlock that those servers do not answer, and stop. The plugin then
reports that the CLI needs a newer server.

Each `bw serve` process takes about 140 MB of memory, and the API and the worker
each start one per Bitwarden backend.

## Set up Bitwarden

Use a **dedicated user**, not a person's account. Whoever holds this backend's
configuration can read everything that user can read.

1. Create a user for Hegemony (for example `hegemony@example.com`) and log in to
   the web vault once with it, so its keys exist.
2. Invite that user to your organization and confirm the membership. Give it
   access to only the collections Hegemony should see. Use read-only access
   ("Can view") if Hegemony should never change anything.
3. As that user, open **Settings → Security → Keys → View API key** and note the
   `client_id` (`user.<id>`) and the `client_secret`.

The plugin reads organization collections only. The user's personal vault is
ignored. Bitwarden's free organization plan allows two users and two
collections.

## Paths

A reference path is `<collection>/<item>`:

```text
{{ secret('bitwarden://Network/Core Switch/password') }}
```

The portion after `scheme://` splits on the last `/`: everything before it is
the `path` passed to `read(path)`, here `Network/Core Switch`, and the final
segment is the `key` looked up in the item, here `password`.

- **Collection** and **item** are names. Names are case-sensitive and may
  contain spaces.
- Bitwarden nests collections by putting `/` in their names (`Network/Core`).
  The path `Network/Core/db` therefore means item `db` in collection
  `Network/Core`, or item `Core/db` in collection `Network`. The plugin accepts
  whichever exists.
- If a path matches more than one item, by either route or because two items
  share a name, the call fails. It never picks one. Use the item's id in place
  of its name (`Network/<item id>`), and likewise a collection's id in place of
  its name.
- An item is found only through a collection it is in.
- Items in the trash do not exist as far as the plugin is concerned.

Per the `SecretBackend` contract, `read` returns `None`, rather than raising,
when no collection and item match; a malformed `path` (not two non-empty parts)
raises `ValueError`.

## Fields

`read` returns a mapping of field name to value:

| Item type | Keys |
|---|---|
| Login | `username`, `password` |
| SSH key | `private_key`, `public_key`, `fingerprint` |
| any | `notes`, and every custom field under its own name |

- A custom field wins over a built-in key of the same name. When two custom
  fields share a name, the first one is used.
- Boolean custom fields read as `true` or `false`. Linked custom fields hold no
  value and are skipped.
- The one-time-password (TOTP) seed of a Login item is never returned.
- Card and Identity items expose only their notes and custom fields.

## Writing and deleting

- `write` to a path with no item creates a **Secure Note** in the collection,
  with one hidden custom field per key. When the path fits more than one
  collection, the one with the longest name gets the item.
- `write` to an existing Secure Note replaces its custom fields with the written
  ones (replace, not merge: the host deletes a key by writing the reduced
  mapping). Its name and collections are left alone. Its built-in notes are
  read as the `notes` key, so they follow that key: they keep their place while
  the key stays, change with it, and are cleared when it is removed. The plugin then reads
  the item back: for a user who may only view it, some `bw` releases report
  success but save nothing, and the plugin raises an error instead.
- Bitwarden keeps the previous values of changed hidden fields in the item's
  **password history**, as its own apps do. A rotated value therefore stays
  readable there, for anyone who can open the item, until it drops off the
  history.
- Bitwarden stores at most **3695 bytes** (UTF-8) in one key's value: its
  server refuses longer text once encrypted. The one exception is an update
  that keeps an item's existing built-in notes in place (see above): they hold
  up to 7439 bytes. A `notes` key stored as a custom field, as on every new
  item, has the 3695-byte limit. A `write` over the limit is refused before
  any change reaches the vault (it may still sync first). Vaultwarden does not check, but the plugin applies the
  same limits there, so a secret fits wherever it moves.
- `write` to an item of any other type is refused. Hegemony does not manage
  those items, and their secrets live in built-in fields the plugin does not
  write. Change them in Bitwarden.
- `delete` moves the item to the organization's **trash**, from where it can be
  restored until the server purges it. Deleting a missing item is not an error.

To keep Hegemony from changing the vault at all, give the user read-only access
to its collections, and mark the backend read-only in its Hegemony settings.

## Browsing

`list` treats both collection names and item names as `/`-separated paths, as
the Bitwarden apps show them. In a collection `hegemony` holding the items
`acme/secrets/db` and `acme/secrets/snmp`, `list("hegemony")` returns `acme/`,
`list("hegemony/acme")` returns `secrets/`, and
`list("hegemony/acme/secrets")` returns `db` and `snmp`. The platform's
discovery walk works on it unchanged.

## Multi-tenant (organization) path layout

Hegemony namespaces per-organization secrets as `orgs/<slug>/secrets/<folder>`
and enforces that confinement host-side, before any backend call. This backend
maps such a path like any other: it needs a collection whose name is a prefix of
it. A collection named `orgs/<slug>/secrets` per Hegemony organization gives
each one its own collection, with `<folder>` as the item name. A single
collection named `orgs` also works: every organization's items then share it
and stay distinct by name (`<slug>/secrets/<folder>`). The plugin does not
create collections.

## Install

The wheel is **opt-in** — it is not bundled in the default images, and neither
is the Bitwarden CLI. See the root
[Install From A Release](https://github.com/hegemony-sh/hegemony-secret-plugins/blob/main/README.md#install-from-a-release)
guide for Docker commands, checksum and attestation verification, and
local-wheel development installs. Both the **API** (to list/validate the backend
type and resolve secrets) and the **worker** (to resolve secrets at run time)
need the wheel installed into `/opt/venv` and `bw` installed (see
[Install the Bitwarden CLI](#install-the-bitwarden-cli)); restart both after
installing so each registry reloads its entry points.

For local development, work from a checkout of this repository, where the
package is a workspace member:

```bash
uv sync --all-packages
```

This package depends only on [`hegemony-secret-sdk`](../../packages/secret_sdk)
and the Python standard library; it never imports Hegemony platform internals.

## Configure

Create a secret backend of type `bitwarden`. The form is schema-driven, so each
field below is rendered automatically, and the credential fields
(`client_secret`, `master_password`) get a secret/variable picker and refuse
plain text.

| Field | Required | Default | Notes |
|---|---|---|---|
| `server_url` | yes | `https://vault.bitwarden.com` | `https://vault.bitwarden.eu` for the EU cloud, or your server's address. HTTPS only: the CLI refuses `http://`. |
| `client_id` | yes | — | Personal API key id, `user.<id>` |
| `client_secret` | yes | — | Personal API key secret |
| `master_password` | yes | — | Master password of the user; unlocks the vault locally, never sent |
| `organization` | yes | — | Name or id of the organization |
| `cache_ttl_seconds` | no | `30` | How long reads reuse a synced vault; `0` syncs on every read |
| `timeout` | no | `30` | Per-request timeout in seconds |
| `bw_path` | no | `bw` | The Bitwarden CLI executable |
| `ca_cert_file` | no | — | A CA certificate bundle the CLI trusts, for a server with a private certificate |

```json
{
  "server_url": "https://vault.example.com",
  "client_id": "user.00000000-0000-0000-0000-000000000000",
  "client_secret": "{{ secret('vault://orgs/default/secrets/bitwarden/client_secret') }}",
  "master_password": "{{ secret('vault://orgs/default/secrets/bitwarden/master_password') }}",
  "organization": "Acme"
}
```

The credentials come from a bootstrap secret backend (any backend whose own
config uses `env()`/`file()` exclusively, such as the platform's internal
OpenBao) or from the environment with `{{ env('...') }}`.

`bw` reaches the server through the proxy in `HTTPS_PROXY` when one is set; it
does not read `NO_PROXY`.

## Operational notes

- **Caching.** Bitwarden has no "read one item by name": the plugin syncs the
  whole vault and searches it. Reads reuse that copy for `cache_ttl_seconds`,
  so a value changed elsewhere can take that long to be seen. A read that finds
  nothing in a cached copy syncs again before answering, and writes and deletes
  always start from a fresh sync.
- **Waiting for changes.** Right after a change, `bw` can still list the vault
  as it was. Each write and delete syncs again until `bw` lists the change, for
  up to 15 seconds, so the next read sees it. A create or delete that is still
  not listed then only logs a warning; an update that is not listed raises the
  error above.
- **Processes.** Each API and worker process starts its own `bw` on first use
  and keeps it until the backend is reconfigured or the process exits. Testing
  the backend from its settings page logs in afresh every time. The
  platform health page does not: a vault synced within `cache_ttl_seconds`
  counts as healthy without asking the server, so an outage can show that much
  later; an older one is synced by the running `bw`. If `bw serve` dies, the
  next request starts it again.
- **Logins.** Vaultwarden limits login attempts per address
  (`LOGIN_RATELIMIT_MAX_BURST`, ten by default); many workers starting at once
  behind one address can reach it.
- **Rotation.** After changing the user's master password or API key, update
  the backend's configuration; the old values stop working.
- **Not supported.** Accounts without a master password (single sign-on only),
  the user's personal vault, attachments, and one-time-password codes.
