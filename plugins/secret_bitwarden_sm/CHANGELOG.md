# Changelog

## 0.8.0 (2026-12-09)

### Features

- align with 0.7.1 and run the cloud test as its own task (62515bf)
- add a Bitwarden Secrets Manager backend (394d2f1)

### Bug fixes

- count only an HTTP 429 as a rate limit (ae5a61a)
- wait out Bitwarden's rate limit instead of failing (17f11e1)
- leave keys no path can name out of listings (44fdece)
- keep the canonical project id and write valid TOML (dfebded)
