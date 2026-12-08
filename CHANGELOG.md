# Changelog

This file lists the important changes to this project.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!--
How to use this file:

Write notes under [Unreleased] as you make changes. When you are ready to
release, run `box release publish patch`, `minor`, or `major`. The command puts
the notes under the new version and date. It commits and publishes the release.
It leaves an empty [Unreleased] section for future notes. Run
`box release bump patch` if you want to make the commit yourself.

The dated section becomes the GitHub Release description. Write each note for
the people who use your project.

The usual headings are: Added, Changed, Deprecated, Removed, Fixed, Security.

Keep this comment above [Unreleased]. Release commands use the notes below
[Unreleased] to describe the release.
-->

## [Unreleased]

## [0.2.0] - 2026-12-08

### Added

- `canEnrol( methodId )` on `TwoFactorService`. It says whether set-up is possible right now:
  the method is switched on and the encryption key is usable. Check it before offering set-up
  or before requiring anyone to enrol.

### Changed

- The set-up guide (`docs/enrolment-screens.md`) now says to keep an unfinished set-up in the
  server-side session, never to use `disableMethod()` as "cancel", and that turning 2FA on does
  not end other logged-in sessions. The test harness's set-up page follows it.

### Fixed

- `regenerateRecoveryCodes()` made new codes even when `methods.recovery` was off. It now
  throws `loginTwoFactor.MethodDisabled`.

## [0.1.0] - 2026-12-06

### Added

- Authenticator app codes (TOTP, RFC 6238): 6 digits, 30-second steps, one step either
  side allowed for clock drift, and each code works once.
- Recovery codes: ten single-use codes, stored as SHA-256 hashes, always offered last.
- `TwoFactorProvider@loginTwoFactor`, the provider for the `login` module's two-factor
  step (`login` 3.3.0 or later).
- `TwoFactorService@loginTwoFactor` for a host's account screens: `getStatus`,
  `beginEnrolment`, `confirmEnrolment`, `disableMethod`, `regenerateRecoveryCodes` and
  `resetUser`.
- A per-user lockout across all methods: 5 wrong codes lock the user for 15 minutes by
  default.
- Storage behind `ITwoFactorStorage`, with a SQL storage (the default, Microsoft SQL
  Server script included) and a memory storage for tests, plus a compliance test hosts
  can copy for their own storage.
- Authenticator secrets encrypted with AES-256-GCM, and encryption key rotation:
  `previousEncryptionKeys`, `reencryptAll()` and `countSecretsByKey()`.
- The `onTwoFactorEnrolled` interception point, announced when a user turns two-factor on.
