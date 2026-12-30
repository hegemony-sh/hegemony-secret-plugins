<!--
SPDX-FileCopyrightText: 2025-2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Security Policy

This repository holds the Hegemony secret-backend SDK and plugins
(`hegemony-secret-sdk`, `hegemony-secret-vault`, `hegemony-secret-1password`,
`hegemony-secret-bitwarden`, `hegemony-secret-bitwarden-sm`, `hegemony-secret-conjur`,
`hegemony-secret-doppler`, `hegemony-secret-infisical`). They handle the
credentials Hegemony uses to reach HashiCorp Vault, OpenBao, 1Password, Bitwarden
(Password Manager and Secrets Manager), CyberArk Conjur, Doppler and Infisical, so
a vulnerability here can expose secrets.

Security reports are handled privately. Please do not open a public GitHub issue
for vulnerabilities, suspected vulnerabilities, leaked secrets, or exploit
details.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/hegemony-sh/hegemony-secret-plugins/security/advisories/new)
to report a vulnerability in this repository. The HTTPS form keeps the report
private to the reporter and authorized advisory collaborators until publication.
You can also open **Security → Advisories → Report a vulnerability** in this
repository. A GitHub account is required.

If you cannot use GitHub, email [security@hegemony.sh](mailto:security@hegemony.sh)
for initial contact and to arrange a confidential way to share sensitive details.
Do not send sensitive exploit details in unencrypted email or public issues.

Please include as much detail as you can safely share:

- Affected package (`hegemony-secret-sdk`, `hegemony-secret-vault`,
  `hegemony-secret-1password`, `hegemony-secret-bitwarden`,
  `hegemony-secret-bitwarden-sm`, `hegemony-secret-conjur`,
  `hegemony-secret-doppler` or `hegemony-secret-infisical`) and version.
- Backend type and the relevant configuration, with every credential removed.
- Impact and attack scenario.
- Reproduction steps or proof-of-concept details.
- Whether the issue is already public or under active exploitation.
- A safe way to contact you for follow-up.

Do not include real tokens, role or secret IDs, service account tokens, API
keys, master passwords, client secrets, private keys or customer data. Use placeholders.

## What is in scope

- The packages in this repository, for example a credential that reaches a
  log line or an error message, a bypass of TLS verification or of the
  `https://` requirement, a request that is redirected with the token attached,
  or a secret path that escapes its intended namespace.
- The way `hegemony-secret-bitwarden` runs the Bitwarden CLI, for example its
  credentials or session key reaching a log line, an error message or another
  local user, or its local API being reachable by anyone but the plugin.
- The way `hegemony-secret-bitwarden-sm` runs the Secrets Manager CLI (`bws`),
  for example its access token reaching a command line, a log line, an error
  message or a file outside its private directory. Secret *values* do reach
  `bws`'s command line, because `bws` takes them nowhere else; the plugin's
  README explains what that exposes.
- The names `hegemony-secret-doppler` gives secrets, for example a path that
  reaches a secret outside its name prefix, or one that changes or deletes a
  secret a person made.
- The policy `hegemony-secret-conjur` loads into Conjur, for example a secret
  path or key that declares or deletes a record outside the configured policy
  branch.
- The release pipeline of these packages: the published wheels and sdists on
  the GitHub Releases and on PyPI, their `SHA256SUMS` and their provenance and
  PyPI attestations.

Vulnerabilities in the Hegemony platform itself belong to the platform's
[security policy](https://github.com/hegemony-sh/hegemony/blob/HEAD/SECURITY.md).
Vulnerabilities in HashiCorp Vault, OpenBao, 1Password, Bitwarden, Vaultwarden,
CyberArk Conjur, Doppler, Infisical or in the client software these packages use (`hvac`,
`onepasswordconnectsdk`, `onepassword-sdk`, the Bitwarden CLI, the Bitwarden
Secrets Manager CLI, `httpx`)
should be reported to their own projects; tell us as well if the way these
packages use them makes the problem worse.

## Supported versions

Each release has one version number and bumps only the packages that changed
(and every plugin when the SDK changes), so packages can skip versions; each
package's CHANGELOG.md lists its own releases. Releases are immutable: a fix is published as a new release, never by replacing the assets of
an existing one. Security fixes go into a new release from `main`; to get a
fix, upgrade to it. When a supported Hegemony long-term-support line cannot move
to that release, the fix is also released as a patch of the older version, from
a [maintenance branch](CONTRIBUTING.md#maintenance-branches). The packages are on a 0.x line, so a minor version can change
behaviour; the release notes of each version say what changed.

## Response targets

Maintainers aim to follow this timeline, the same as the platform's:

| Stage | Target |
| --- | --- |
| Acknowledge receipt | 48 hours |
| Initial triage and severity assessment | 7 days |
| Coordinated fix and disclosure target | 90 days |

These targets may vary based on severity, complexity, affected dependencies,
maintainer availability, and responsible-disclosure coordination.

## Disclosure process

1. Maintainers acknowledge the report and establish a private coordination
   channel.
2. Maintainers validate the report, assess severity, and identify affected
   versions.
3. A fix, mitigation, or advisory is prepared privately.
4. Disclosure timing is coordinated with the reporter when possible.
5. Public details are published after a fix or mitigation is available, or after
   the coordinated disclosure window expires.

Security fixes are announced as GitHub security advisories on this repository's
[Security tab](https://github.com/hegemony-sh/hegemony-secret-plugins/security/advisories),
and each fix ships as a release whose notes link the advisory. To be notified,
watch this repository: choose **Watch → Custom**, then select **Releases**.

## Safe harbor

Security research conducted in good faith is welcome. Please avoid privacy
violations, service disruption, data destruction, persistence, social
engineering, spam, and testing against systems you do not own or do not have
permission to test.

## Secrets

If you believe a secret was committed or exposed, report it privately. Do not
rotate, use, or test credentials unless they belong to you and you are
authorized to do so.
