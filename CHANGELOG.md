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

## [0.5.0] - 2026-12-11

### Upgrading from 0.4

A storage of your own keeps working. Before calling `cancelReplacement()`, add the new
storage method `clearPendingReplacement()` (see `docs/storage.md`).

### Added

- The provider has the three methods of `cblogin` 4.3's `ITwoFactorEnrolmentSteps`, so
  `cblogin` can draw the set-up page for required set-up at login itself
  (`twoFactor.enrolment.enabled`). Your own set-up page becomes optional.
  `getEnrolmentMethods()` lists what the user may set up, the authenticator app first and
  recommended. `startEnrolment()` returns the QR code or sends a code; an emailed code goes
  only to the account's own address from the policy's `emailOf()`. `confirmEnrolment()`
  returns the recovery codes for the user's first method and a reason when a code is
  refused. See "The set-up steps" in `docs/enrolment-screens.md`.
- `TwoFactorService.cancelReplacement()` abandons a change started with
  `beginReplacement()`. The current method keeps working.
- `TwoFactorService.getSetUpMethodIds()`, `getAccountAddress()` and `isLocked()`.
- Storage method `clearPendingReplacement()`, with specs in the storage compliance test.

## [0.4.0] - 2026-12-11

### Upgrading from 0.3

1. Run `install/schema/sqlserver.sql` again, **then** deploy this version. The script adds
   five `pending...` columns to `twoFactorMethod`.
2. A storage of your own keeps working for everything else. Before offering replacement,
   add the four new storage methods (see `docs/storage.md`).

### Added

- `TwoFactorService.beginReplacement()` and `confirmReplacement()` change a confirmed
  method to a new phone number, email address or authenticator app without turning 2FA
  off. The old one keeps working at login until a code proves the new one. Recovery codes,
  the lockout and the send limit are left alone. Ask for a code from the current method
  first (see `docs/enrolment-screens.md`).
- `getStatus()` reports `replacing` and `pendingDestination` for each method.
- Storage methods `savePendingReplacement()`, `saveReplacementCode()`,
  `consumeReplacementCode()` and `confirmReplacementSecret()`, with specs in the storage
  compliance test.
- Required set-up at login, for `cblogin` 4.2.0's `ITwoFactorEnrolment`. The provider
  has `requiresEnrolment()`, and the new `enrolmentPolicy` setting names your component
  that says who must set up 2FA. Such a user first gets an `email-proof` code emailed to
  the account's own address, so a password alone cannot reach set-up. See "Required
  set-up at login" in `docs/enrolment-screens.md`. Off until you set `enrolmentPolicy`.
- `TwoFactorService.requiresEnrolment()` and `getProofMethod()`.

### Fixed

- The docs, the storage interface and the schema script said sent codes arrived in 1.0.0.
  They arrived in 0.3.0.

## [0.3.0] - 2026-12-09

### Upgrading from 0.x

1. Run `install/schema/sqlserver.sql` again, **then** deploy this version. The script adds
   five columns. 0.x keeps working on the new tables, but this version fails on the old
   ones, and `cblogin` then refuses every login by a user with 2FA.
2. A storage of your own keeps working for authenticator apps and recovery codes. Before
   switching on email or SMS, add the new storage methods (see `docs/storage.md`).

### Added

- Codes sent by email and by text message (SMS), as the methods `email` and `sms`. Both are
  off until `methods.email` or `methods.sms` is switched on. A code is 6 random digits, works
  once, expires after `codeMinutes` (10), and a new code cancels the old one. Wrong codes
  count toward the same lockout as authenticator codes.
- A send limit: at most `sendLimit.maxSends` (5) codes per user in `sendLimit.perMinutes`
  (60), by email and text together. A locked-out user is sent nothing.
- `MailSender@loginTwoFactor` (cbmailservices) and `TwilioSender@loginTwoFactor` (Twilio's
  message API, no library). Name another sender in the `senders` setting; the contract is
  `interfaces/ITwoFactorSender.cfc`.
- `smsCountryCodes`, to refuse phone numbers from other countries at set-up.
- `beginEnrolment()` takes a `destination` for `email` and `sms`, and sends a code to it.
  `TwoFactorService.sendCode()` and `getActiveMethods()`. `getStatus()` reports `sms` and
  `email`, with the destination masked.
- `TwoFactorProvider.sendCode()` now sends codes, so `cblogin` can show a Resend button.
- Storage methods `saveCode()`, `consumeCode()` and `registerSend()`, with specs in the
  storage compliance test.
- `docs/sent-codes.md`.

### Changed

- The docs, the test harness and the copied provider compliance test now use `cblogin` 4.0.0,
  the public package that replaced `login@homestar9`. The provider declares no `implements`,
  so it still works with `login@homestar9` 3.3.0 or later; that module's settings key is `login`.
- `deleteUser()` in a storage now keeps the user's send count, so the send limit cannot be
  reset by turning a method off and on. A reset user may keep an empty row in `twoFactorUser`.
- `ITwoFactorStorage` gained methods. See "Upgrading from 0.x" above.

### Fixed

- `MemoryTwoFactorStorage` counted methods without a secret in `countSecretsByKey()` and
  `getSecretsByKey()`. `SqlTwoFactorStorage` stored an empty secret as "" rather than NULL.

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
