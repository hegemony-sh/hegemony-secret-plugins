<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-secret-doppler

Doppler secret backend plugin for Hegemony, packaged as an out-of-tree wheel. It
is discovered at runtime via the `hegemony.secret_backends` entry-point group
(`doppler = "hegemony_secret_doppler:register"`) and contributes one backend
type:

| Backend type | Notes |
|--------------|-------|
| `doppler` | The secrets of one Doppler config, one Doppler secret per Hegemony path, with a service token |

[Doppler](https://www.doppler.com) is a hosted secrets manager: a workplace holds
projects, a project holds environments, and each environment has configs (a root
config and its branches). A config is a flat list of secrets, each a name and a
value. Doppler has no self-hosted server. The plugin works on every Doppler plan,
the free Developer plan included: it needs only a service token, which every
plan has.

Unit tests run the plugin against a fake of Doppler's API on every change, the
shared contract suite included; the same suite runs against api.doppler.com every
night.

## How it works

The plugin talks to Doppler's REST API (`https://api.doppler.com`) with
[httpx](https://www.python-httpx.org). It needs no Doppler CLI and no Doppler SDK.

| Operation | Requests |
|---|---|
| `read(path)` | `GET /v3/configs/config/secrets?secrets=<name>` |
| `write(path, data)` | the read, then `POST /v3/configs/config/secrets` with one change request |
| `delete(path)` | the read, then `POST /v3/configs/config/secrets` with one change request that deletes it |
| `list(path)` | `GET /v3/configs/config/secrets/names` |
| `test()` | `GET /v3/configs/config/secrets/names` |

- The **token** is sent as a bearer token on every request and nowhere else.
  Errors mask it, and every value a request sent or replaced, each field on
  its own as well as the whole mapping.
- **Redirects are never followed**, because the token would travel with them.
- A **429** (rate limit) is retried up to three times, after the wait Doppler
  asks for. When Doppler asks for more than 10 seconds, the call fails at once
  with a rate-limit error instead of retrying early.
- **Nothing is cached**: each call sees the config as it is.
- Requests ask Doppler to leave out its own `DOPPLER_*` secrets and dynamic
  secrets: the plugin never issues a dynamic secret lease.

## Set up Doppler

1. Create a **project** for Hegemony (or use one you have), and pick the
   **config** Hegemony keeps its secrets in, e.g. `prd`.
2. In that config, open **Access** and create a **service token** with
   **Read/Write** access. A read-only token reads and lists, and every write
   fails with "may not change secrets".
3. Store the token in a bootstrap secret backend (see [Configure](#configure)).
   Doppler shows it once.

A service token belongs to one config, so `project` and `config` stay empty.
A service account token or a personal token can reach many projects: set
`project` and `config` with it.

## Paths, names and values

**One Doppler secret per Hegemony secret path.** The secret's **name** is the
path under a prefix, encoded for Doppler's naming rules, and its **value** is the
Hegemony mapping as compact JSON with sorted keys:

| Hegemony | Doppler |
|---|---|
| path `orgs/acme/secrets/router-admin` | name `HEGEMONY__ORGS__ACME__SECRETS__ROUTER_HADMIN` |
| `{"username": "admin", "password": "hunter2"}` | value `{"password":"hunter2","username":"admin"}` |

### Names

Doppler's default ("Classic") naming allows only upper-case letters, digits and
`_`, and no leading digit. A name is the prefix (`name_prefix`, `HEGEMONY` by
default), `__`, then the path encoded like this:

| In the path | In the name |
|---|---|
| `a`-`z` | `A`-`Z` |
| `0`-`9` | `0`-`9` |
| `/` | `__` |
| `-` | `_H` |
| `.` | `_D` |
| `_` | `_U` |
| space | `_S` |
| `A`-`Z` | `_C` and the letter (`Core` is `_CCORE`) |
| any other character | `_X` and two hex digits per UTF-8 byte (`ž` is `_XC5_XBE`) |

Every path has exactly one name, and every name at most one path. Most paths
Hegemony makes use only lower-case letters, digits, `/` and `-`, so their names
stay readable. The names are valid in Doppler's "Permissive" naming too.

Rules:

- A path segment may hold any character but `/`. An empty, `.` or `..` segment
  and a control character are refused.
- `list` shows only names that start with the prefix and `__` and decode to a
  path. Other secrets of the config are never listed, read, changed or deleted.
- Two backends on the same config keep apart if their prefixes differ.

### Values

- Values are kept exactly as given, leading and trailing whitespace and newlines
  included, inside the JSON.
- Doppler reads `${NAME}` in a value as a reference to another secret. The
  plugin writes every `$` as the JSON escape `\u0024`, so a value such as
  `${x}` stays literal, and Doppler never refuses a value for a reference.
  Reading turns it back into `$`.
- Doppler has limits on how long a value may be and how many secrets a config
  holds; it refuses a write over them, and the plugin passes its message on.

## Reading, writing, deleting and browsing

- **read** returns the mapping a secret holds when its value is a JSON object of
  text, the form Hegemony writes. Any other value reads as one field, `value`,
  with Doppler's references resolved: this is how Hegemony uses a secret a
  person made in Doppler, under the prefix. It returns `None` when the config
  has no secret with that name. A value Doppler hides from the token (restricted
  visibility) is an error.
- **write** creates the secret, or replaces its value. A replacement names the
  value it expects to replace (`originalValue`), so Doppler refuses it when
  someone changed the secret since the plugin read it. Doppler's API has no
  conditional create, so a new secret is created only after a read finds the
  name free; a secret someone makes with that name in the moment between is
  overwritten. A value the token may not
  read is an error. It refuses to overwrite a
  secret whose value is not a JSON object of text: a person made it, and
  something else may expect that plain value. Writing the same mapping again
  sends nothing.
- **delete** deletes the secret. Like a write, the change names the value it
  expects, so a value someone saved since the read is never deleted. A missing
  secret is not an error. A secret
  whose value is not a JSON object of text is never deleted from Hegemony.
- **list** shows the folders (with a trailing `/`) and then the secrets directly
  under a path.
- **test** checks that Doppler accepts the token and that the token may read the
  config. It cannot check write access without writing.

Within one backend instance, writes and deletes run one at a time; across
instances and processes, the conditional changes above keep replacements and
deletes safe.

## Multi-tenant (organization) path layout

Hegemony namespaces per-organization secrets as `orgs/<slug>/secrets/<folder>`
and enforces that confinement host-side, before any backend call. This backend
maps such a path like any other: `orgs/acme/secrets/db` is the secret
`HEGEMONY__ORGS__ACME__SECRETS__DB`. All organizations share the one config; a
service token cannot be limited to part of a config, so use a separate config
(and backend) for an organization whose secrets must be kept apart.

## Configure

```yaml
secret_backends:
  - tag: doppler
    backend_type: doppler
    config:
      token: "${secret:bootstrap/doppler-token}"
```

| Field | Required | Default | Meaning |
|---|---|---|---|
| `token` | yes | | Service token (`dp.st.…`), or a service account or personal token with `project` and `config` |
| `project` | with a non-service token | | Project name |
| `config` | with a non-service token | | Config name, e.g. `prd` |
| `name_prefix` | no | `HEGEMONY` | Start of every secret name: upper-case letters and digits, single `_` between words, not starting with `DOPPLER` |
| `timeout` | no | `30` | Seconds one request may take |

`token` holds raw auth material: the Hegemony UI offers only the secret and
variable picker for it and refuses a plain value.

## Limits

- Doppler is a hosted service only. The plugin always talks to
  `https://api.doppler.com`.
- A secret a person made in Doppler outside the prefix cannot be reached. Copy
  it, or reference it from a value under the prefix (`${DATABASE_URL}`), which
  reads resolved.

## Licence

AGPL-3.0-or-later. The plugin contains no Doppler code.
