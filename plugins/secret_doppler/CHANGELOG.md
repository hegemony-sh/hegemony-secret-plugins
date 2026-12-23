# Changelog

## 0.9.1 (2026-12-23)

### Bug fixes

- survive an unreadable Retry-After date (fea3e0e)
- read a Retry-After given as a date (09f1e51)


## 0.9.0 (2026-12-10)

### Features

- add a Doppler secret backend (e8fb3d3)

### Bug fixes

- create a new secret in the plain form Doppler accepts (48d98f6)
- confirm a failed delete, refuse values the token cannot read (b161c40)
- mask each field in errors, never retry before Retry-After (9559725)
- delete only the value read, accept body-less successes (58ffce5)
