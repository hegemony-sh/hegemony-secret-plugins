## [0.9.2](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.9.1...v0.9.2) (2026-12-25)

### Bug Fixes

* **bitwarden:** add a health check that keeps the CLI running ([36f3d1b](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/36f3d1bc8a4734efc1da88724080ef0118dbc9a1))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-secret-sdk` | 0.7.1 |  |
| `hegemony-secret-vault` | 0.7.1 |  |
| `hegemony-secret-1password` | 0.7.1 |  |
| `hegemony-secret-bitwarden` | 0.9.2 | yes |
| `hegemony-secret-bitwarden-sm` | 0.8.0 |  |
| `hegemony-secret-conjur` | 0.7.1 |  |
| `hegemony-secret-doppler` | 0.9.1 |  |
| `hegemony-secret-infisical` | 0.9.1 |  |

## [0.9.1](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.9.0...v0.9.1) (2026-12-23)

### Bug Fixes

* **doppler,infisical:** read a Retry-After given as a date ([09f1e51](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/09f1e5116d6c4befcac251a90dcb70a994344945))
* **doppler,infisical:** survive an unreadable Retry-After date ([fea3e0e](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/fea3e0e6edfa5aa6dede57c1c6045414706166a2))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-secret-sdk` | 0.7.1 |  |
| `hegemony-secret-vault` | 0.7.1 |  |
| `hegemony-secret-1password` | 0.7.1 |  |
| `hegemony-secret-bitwarden` | 0.7.1 |  |
| `hegemony-secret-bitwarden-sm` | 0.8.0 |  |
| `hegemony-secret-conjur` | 0.7.1 |  |
| `hegemony-secret-doppler` | 0.9.1 | yes |
| `hegemony-secret-infisical` | 0.9.1 | yes |

## [0.9.0](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.8.0...v0.9.0) (2026-12-10)

### Features

* **doppler:** add a Doppler secret backend ([e8fb3d3](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/e8fb3d3e05d19930e6d6657822019d5490cfcacf))

### Bug Fixes

* **doppler:** confirm a failed delete, refuse values the token cannot read ([b161c40](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/b161c40b770440d83019953793a9bfd6a6a12ddd))
* **doppler:** create a new secret in the plain form Doppler accepts ([48d98f6](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/48d98f6b406c14b2efdb7ddcf80220e6f63f038c))
* **doppler:** delete only the value read, accept body-less successes ([58ffce5](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/58ffce584ef348e0e699b7bc845e5f478bfefafb))
* **doppler:** mask each field in errors, never retry before Retry-After ([9559725](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/9559725eeb9d3967803eb0f1c6e9602e28e2e827))


### Package versions at this tag

| Package | Version | Published by this release |
| --- | --- | --- |
| `hegemony-secret-sdk` | 0.7.1 |  |
| `hegemony-secret-vault` | 0.7.1 |  |
| `hegemony-secret-1password` | 0.7.1 |  |
| `hegemony-secret-bitwarden` | 0.7.1 |  |
| `hegemony-secret-bitwarden-sm` | 0.8.0 |  |
| `hegemony-secret-conjur` | 0.7.1 |  |
| `hegemony-secret-doppler` | 0.9.0 | yes |
| `hegemony-secret-infisical` | 0.7.1 |  |

## [0.8.0](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.7.1...v0.8.0) (2026-12-09)

### Features

* **bitwarden-sm:** add a Bitwarden Secrets Manager backend ([394d2f1](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/394d2f1d32f27ba636c29b36f80bbeddffded495))
* **bitwarden-sm:** align with 0.7.1 and run the cloud test as its own task ([62515bf](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/62515bff3a02a2376b94b03358083ed79004b6fd))

### Bug Fixes

* **bitwarden-sm:** count only an HTTP 429 as a rate limit ([ae5a61a](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/ae5a61a36659c98d1339deae885c85f790a3fde9))
* **bitwarden-sm:** keep the canonical project id and write valid TOML ([dfebded](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/dfebdedb031501b95c23e479ab31fa1b6a8c87d0))
* **bitwarden-sm:** leave keys no path can name out of listings ([44fdece](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/44fdece931b101cdbb76305f09f32861390af874))
* **bitwarden-sm:** wait out Bitwarden's rate limit instead of failing ([17f11e1](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/17f11e14be47952342f160f89b206040d05b7506))

## [0.7.1](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.7.0...v0.7.1) (2026-12-08)

### Bug Fixes

* **ci:** count both sides of a move when choosing integration jobs ([391dbbb](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/391dbbbc632e99ca0c273764fb9b01670e6d85d5))

## [0.7.0](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.6.0...v0.7.0) (2026-12-08)

### Features

* **infisical:** add an Infisical secret backend ([7c2410a](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/7c2410a182b2c04b60da3e5e9292c0be6f2aa481))

### Bug Fixes

* **infisical:** mask escaped secrets and keep slash folder names literal ([dd0d60b](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/dd0d60ba83f063d4ea53a99123a61086448782fb))
* **infisical:** mask the token a request used and check http on direct config ([a3c6454](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/a3c64543d12ce1cd38b4b5a0dc1da98fb3ac9c3b))
* **infisical:** treat a too-deeply nested body as not JSON ([6ab597f](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/6ab597fa0a38ee247e73830d565d12478a2ccce5))

## [0.6.0](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.5.1...v0.6.0) (2026-12-08)

### Features

* **conjur:** add a CyberArk Conjur Open Source backend ([cf1c51a](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/cf1c51a28cec0f94637359aa35a23bd4aee4d4e5))

### Bug Fixes

* **conjur:** check the url scheme on a config built directly ([ede7fd4](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/ede7fd4c7f822803e775737e508dacab5cc91579))
* **conjur:** write without read access; survive deeply nested JSON ([9bca4f8](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/9bca4f8fe12989630596129761bf7988cca699eb))

## [0.5.1](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.5.0...v0.5.1) (2026-12-08)

### Bug Fixes

* **bitwarden:** check the notes limit where the value goes ([12c6581](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/12c6581024460810940bb2ab3455ebd72123d395))
* **bitwarden:** refuse values longer than Bitwarden stores ([7a38e09](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/7a38e0996e75fa52810a50ec1a939411f18b41db))
* **bitwarden:** unlock bw serve through its API when it stays locked ([f24b38f](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/f24b38f00a924abf46bdd37a59f4db485fb8e785))
* **bitwarden:** wait for a dying bw serve before deciding it lives ([5afb840](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/5afb84042d0402fd823bbf7dc724c5bc7ee3f92a))
* **bitwarden:** wait for a new item's fields, not only the item ([18a5cef](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/18a5cefa0dca38491669b5069ae46a5b9856c456))

## [0.5.0](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.4.2...v0.5.0) (2026-12-08)

### Features

* **bitwarden:** add a Bitwarden Password Manager backend ([a3f2f2b](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/a3f2f2b86a5e6237aa1bbb41f6fb33a71b043436)), closes [#48](https://github.com/hegemony-sh/hegemony-secret-plugins/issues/48)

### Bug Fixes

* **bitwarden:** keep secrets out of URL errors, honour notes removal ([80d44bb](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/80d44bbbd0129049101e53d303bbf77087c7b3eb))
* **bitwarden:** never resend a create, refuse same-named collections ([1b0c101](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/1b0c101cba3d24a12a00d02e7e7b4e038e8f15b3))
* **bitwarden:** say why bw serve did not become ready ([ef78eb4](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/ef78eb47760deea3002fdc8fdfe52886ecce265f))
* **bitwarden:** wait until bw lists each change before returning ([3d5da39](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/3d5da3905a86f8aaab6d8fe3d8667fb3ed89470b))

## [0.4.2](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.4.1...v0.4.2) (2026-12-08)

### Bug Fixes

* **1password:** skip a Connect update that changes nothing ([b45a3ce](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/b45a3ce75f3e8dbb2ef77181a26f17881b3ed51c))
* **1password:** wait for an update's values, not its version ([465cebc](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/465cebc05fc90a571493652ef6b4e93f4e27b45a))

## [0.4.1](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.4.0...v0.4.1) (2026-12-08)

### Bug Fixes

* **1password:** keep waiting when a settle check fails ([98c0f03](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/98c0f03a182b339576b34e734348df3bbfc5f21f))
* **1password:** wait for Connect to show each write before returning ([066d952](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/066d952ac6df491db0910012bcd5bcc29593b5cf))

## [0.4.0](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.8...v0.4.0) (2026-12-07)

### Features

* **1password:** browse folders inside item titles ([899dbaa](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/899dbaa7f6e1608e4a5644be541783b3e66978b1))

### Bug Fixes

* **1password:** list no phantom folder for a title with an empty segment ([83d499f](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/83d499f790ae80cb7d570653341a49d5db7df6b8))

## [0.3.8](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.7...v0.3.8) (2026-12-03)

### Bug Fixes

* **vault:** keep secret paths under path_prefix and the KV mount ([878633d](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/878633de526f91968be90fa49507085ceccdfae2))

## [0.3.7](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.6...v0.3.7) (2026-11-29)

### Bug Fixes

* match release files against SHA256SUMS exactly ([9e86a67](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/9e86a676bf05d5a3c12bf06ca7c177416b766457))

## [0.3.6](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.5...v0.3.6) (2026-11-06)

### Bug Fixes

* **1password:** make concurrent deletion idempotent and clarify SDK docs ([ff89244](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/ff89244c20186fdc2bab423188b1744c341e1551))

## [0.3.5](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.4...v0.3.5) (2026-11-06)

### Bug Fixes

* **onepassword:** handle arbitrarily long lookup counts ([df20b18](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/df20b187dbab7f1372a4cb7ed75acb615c60e21b))

## [0.3.4](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.3...v0.3.4) (2026-10-23)

### Bug Fixes

* **release:** stop release comments from failing a published release ([232ddf1](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/232ddf1343e9819a47b7a9f268de321ca83d17e7))

## [0.3.3](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.2...v0.3.3) (2026-10-23)

### Bug Fixes

* **packaging:** ship the AGPL-3.0 text in every wheel ([0ade4e5](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/0ade4e58c7970229a351f052cc6d3ddf7e0f11ef))

## [0.3.2](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.1...v0.3.2) (2026-10-23)

### Bug Fixes

* **deps:** upgrade virtualenv to 21.14.13 for CVE-2026-113713 ([33f7641](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/33f764111b98d42d5efc0c662343a55a69fec008))

## [0.3.1](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.3.0...v0.3.1) (2026-09-28)

### Bug Fixes

* **vault:** check unwrapped data keys and name a missing Transit mount ([39a10fe](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/39a10fec8d62e3833ac65eb0e4a37f7f782fb6ff))

## [0.3.0](https://github.com/hegemony-sh/hegemony-secret-plugins/compare/v0.2.0...v0.3.0) (2026-09-28)

### Features

* **sdk:** optional data-key wrapping; Transit in the vault plugin ([5bfc481](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/5bfc481642bab83cf80067615bdfcab2b039a33a))

### Bug Fixes

* **vault:** tell a missing Transit mount from a missing key ([ce8d55e](https://github.com/hegemony-sh/hegemony-secret-plugins/commit/ce8d55edc106c22ab594356012d98348381804bc))

# Changelog

Generated by semantic-release on every release; do not edit by hand.
