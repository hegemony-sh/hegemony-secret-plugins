<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-secret-conjur

CyberArk Conjur secret backend plugin for Hegemony, packaged as an out-of-tree
wheel. It is discovered at runtime via the `hegemony.secret_backends`
entry-point group (`conjur = "hegemony_secret_conjur:register"`) and contributes
one backend type:

| Backend type | Notes |
|--------------|-------|
| `conjur` | Variables in [Conjur Open Source](https://www.conjur.org/), one per key of a Hegemony secret, under one policy branch |

It talks to Conjur's [REST API](https://docs.conjur.org/Latest/en/Content/Developer/lp_REST_API.htm)
directly with [`httpx`](https://www.python-httpx.org/); no Conjur SDK or CLI is
needed. CI tests it against the `cyberark/conjur` images 1.22, 1.24 and 1.27 on
every change, and against `latest` every night.

CyberArk's commercial products (Conjur Enterprise, now Secrets Manager
Self-Hosted, and Conjur Cloud / Secrets Manager SaaS) share much of this API,
but this plugin is tested only against the open-source server.

## How it maps secrets onto variables

Conjur keeps exactly one value per **variable**, and a variable must be declared
in **policy** before it can hold a value. A Hegemony secret is a path holding a
few keys, so the plugin stores the secret at `<path>` with keys `k1`..`kn` as the
variables

```text
<policy_branch>/<path>/k1
...
<policy_branch>/<path>/kn
```

For example, with `policy_branch: hegemony`, the secret
`orgs/acme/secrets/core-switch` with `username` and `password` is the two
variables `hegemony/orgs/acme/secrets/core-switch/username` and
`hegemony/orgs/acme/secrets/core-switch/password`.

One variable per key is how Conjur is normally used (one variable per
credential, grouped by policy and id), so variables that were declared and
filled outside Hegemony can be **claimed** without being moved: any variables
whose ids share everything but the last segment form one secret. Variables
declared in sub-policies of the branch count too: `hegemony/legacy/db/password`
is the key `password` of the secret `legacy/db`, whether `legacy` is a policy or
just part of the id.

| Operation | What it does in Conjur |
|---|---|
| `read(path)` | Lists the variables directly under `<branch>/<path>/` that hold a value and fetches each one. `None` if there are none. |
| `write(path, data)` | Declares the variables of new keys (one policy load, `POST`), sets each value that differs from the stored one, then deletes the variables of keys that are not in `data` (one policy load, `PATCH` with `!delete`). |
| `delete(path)` | Deletes every variable of the secret with a policy `!delete`. Deleting a missing secret is not an error; a path whose variables are all empty counts as missing, and they are left alone. |
| `list(path)` | Folders and secrets under `path`, from the ids of the variables the host can see. |
| `test()` | Logs in afresh and lists one variable. |

Details and limits:

- **Replace, not merge.** `write` leaves the secret holding exactly the written
  keys, which is how the host deletes a key. A key that is removed loses its
  variable, so its value history goes with it.
- **No empty values.** Conjur cannot store an empty value, so `write` refuses
  one. A variable that is declared but empty is ignored by `read` and `list`.
- **History.** Conjur keeps the last 20 versions of each variable. Unchanged
  values are not written again, so only real changes use up versions, as long
  as the login may read the values (`execute`). A login that may only `update`
  cannot see the current value, so it writes every value and each write uses
  up a version.
- **No "delete a value".** Conjur has no call that empties a variable; removing a
  key or a secret removes the variables, with their history, through policy.
- **Not atomic.** A write is up to two policy loads and one request per changed
  value. If it fails half-way, some values are already new; a key that was being
  removed is still there (the error says which); a variable that was just
  declared stays empty, and so invisible. Writing again finishes the job.
- **Keys** are the last segment of a variable id: they cannot contain `/`.
- **Paths** are relative to the branch. Empty, `.` and `..` segments and
  control characters are refused, so a path cannot name a variable outside the
  branch. Surrounding `/` are ignored.
- **Values** are text: a variable holding bytes that are not UTF-8 raises an
  error on `read`.
- **Listing.** Conjur has no "variables whose id starts with" query: every
  `read`, `write`, `delete` and `list` lists the variables the host can see
  (1000 per request) and filters them. Give the host access to the branch it
  uses, not to every variable in the account, and keep the branch for Hegemony.

## Read-only and fixed-variable use

Adding and removing keys needs the right to load policy into the branch. A host
without it can still:

- read every variable it has `read` and `execute` on, and
- change the values of variables that already exist and that it has `update` on.

Adding a key, removing a key and deleting a secret then fail with
`ConjurPermissionError`, whose message says that the host cannot load policy into
the branch and which privilege it lacks. Declare and delete variables in policy
yourself in that case, and mark the backend read-only in Hegemony if it should
never write.

## Set up Conjur

Create a host for Hegemony and a policy branch it owns. Owning the branch gives
it every privilege on the variables in it, including those it declares itself.
As an administrator, load into `root`:

```yaml
- !host hegemony-app

- !policy
  id: hegemony
  owner: !host hegemony-app
```

```bash
conjur policy load -b root -f hegemony.yml
```

The output contains the host's API key. Its login is `host/hegemony-app`.

To have Hegemony claim existing variables elsewhere, grant the host `read` and
`execute` on them (and `update` to change them), and set `policy_branch` to a
branch that contains them, or to `root`.

The plugin uses Conjur's default authenticator, `authn` (API key). It is on
unless `CONJUR_AUTHENTICATORS` leaves it out. Other authenticators (JWT,
Kubernetes, cloud IAM) are not supported.

## Authentication

The plugin logs in with `POST /authn/{account}/{login}/authenticate`, sending the
API key, and gets an access token valid for 8 minutes. It sends that token with
every request (`Authorization: Token token="..."`), gets a new one after 5
minutes, and once more if Conjur answers 401. A second 401 raises
`ConjurAuthError`. A rotated API key therefore takes effect when the backend is
reconfigured with it.

## Install

The wheel is **opt-in**; it is not bundled in the default images. See the root
[Install From A Release](https://github.com/hegemony-sh/hegemony-secret-plugins/blob/main/README.md#install-from-a-release)
guide for Docker commands, checksum and attestation verification, and
local-wheel development installs. Both the **API** (to list/validate the backend
type and resolve secrets) and the **worker** (to resolve secrets at run time)
need it installed into `/opt/venv`; restart both after installing so each
registry reloads its entry points.

For local development, work from a checkout of this repository, where the
package is a workspace member:

```bash
uv sync --all-packages
```

This package depends only on [`hegemony-secret-sdk`](../../packages/secret_sdk)
and `httpx`; it never imports Hegemony platform internals.

## Configure

Create a secret backend of type `conjur`. The form is schema-driven, and the
`api_key` field gets a secret/variable picker and refuses plain text.

| Field | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | — | The Conjur server, e.g. `https://conjur.example.com` |
| `account` | yes | — | The Conjur organization account |
| `login` | yes | — | `host/<host id>` for a host |
| `api_key` | yes | — | The host's API key |
| `policy_branch` | no | `hegemony` | The policy the variables live under; `root` for none |
| `timeout` | no | `30` | Per-request timeout in seconds |
| `ca_cert_file` | no | — | A CA certificate bundle trusted next to the public ones, for a server with a private certificate |
| `allow_insecure_http` | no | `false` | Accept an `http://` url (dev servers only) |

```json
{
  "url": "https://conjur.example.com",
  "account": "acme",
  "login": "host/hegemony-app",
  "api_key": "{{ secret('vault://orgs/default/secrets/conjur/api_key') }}",
  "policy_branch": "hegemony"
}
```

The API key comes from a bootstrap secret backend (any backend whose own config
uses `env()`/`file()` exclusively, such as the platform's internal OpenBao) or
from the environment with `{{ env('...') }}`.

## Transport security

The url must be `https://` unless `allow_insecure_http` is `true`; over plain
HTTP the API key, the access token and every value cross the network in the
clear. The `cyberark/conjur` image itself serves plain HTTP on port 80 and is
meant to sit behind a TLS-terminating proxy.

Redirects are never followed, because every request carries the API key or the
access token: point `url` at the server itself. Proxies set in `HTTPS_PROXY`
(and `NO_PROXY`) are honoured.

Errors name the request, the variable or policy and Conjur's own error message;
they never contain the API key, the token or a value.

## Paths in Hegemony

```text
{{ secret('conjur://orgs/acme/secrets/core-switch/password') }}
```

The portion after `scheme://` splits on the last `/`: everything before it is
the `path` passed to `read(path)`, here `orgs/acme/secrets/core-switch`, and the
final segment is the `key`, here `password`. With `policy_branch: hegemony` the
value comes from the variable `hegemony/orgs/acme/secrets/core-switch/password`.
Hegemony's `orgs/<slug>/secrets/<folder>` layout needs nothing special: each
organization's variables simply sit under `hegemony/orgs/<slug>/`.
