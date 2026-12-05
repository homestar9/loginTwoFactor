# L2FA-1: build plan for phase 1 of loginTwoFactor

## Context

`login` 3.3.0 added an optional second login step but ships no provider. L2FA-1 builds the
provider as a new public ColdBox module: authenticator app codes (TOTP), recovery codes, an
enrolment service, per-user lockout, memory and SQL storage, and encryption key rotation.
Email and SMS are phase 3 and are not built here.

The approved design is `plans/preliminary-plan.md`. This file is the build order, the points
where that plan was silent, and the places I propose to depart from it. The draft was
reviewed by two independent agents (Opus and Fable); what changed because of them is marked
**(review)**.

Facts checked first:

- `login` 3.3.0 is already tagged and merged. The plan and the ticket still list it as a
  prerequisite, and LOGIN-4 is still "In Progress" in Jira.
- `login` is a private ForgeBox package (`login@homestar9`). This machine is logged in.
- `login`'s package ignores `/test-harness/`, so an installed copy does not contain the
  compliance test.
- `rememberMe` has no `release.json`, no gitflow, and a ColdBox 7 harness on the old `build/`
  kit. `login` has `release.json` (commandbox-release), ColdBox 8 and TestBox 7.

## Departures from the approved plan (approving this plan approves these)

| # | Approved plan | This plan | Why |
| --- | --- | --- | --- |
| A | Default storage is memory | Default is `SqlTwoFactorStorage` (your answer) | After a restart memory storage returns no methods, and `login` then lets the user in on the password alone. With SQL a missing table throws and the login is refused. **(review)** |
| B | Provider has no `implements`, and must pass `login`'s compliance test | Both kept. The harness adds a 3-line `CompliantProvider.cfc` that extends the provider and declares `implements` | The test's first spec demands the interface. The subclass also makes every engine check our signatures against the real interface. |
| C | `skipVia` setting | Left out of 0.1.0 | "password" is the only way in today, so the only value it could hold turns 2FA off for everyone. It returns with LOGIN-5/6. **(review)** |
| D | Phase 3 settings listed (`smsSender`, `twilio`, `sendLimit`, `codeMinutes`, `methods.email/sms`) | Left out of 0.1.0. `sendCode()` returns false | No dead settings. |
| E | "Compare in constant time" for recovery codes | The hash is matched by one conditional `UPDATE` | The value compared is a SHA-256 of an 80-bit random code, so timing tells an attacker nothing useful, and one statement makes single use race-free. TOTP codes still use `MessageDigest.isEqual`. **(review)** |

## Points the approved plan left open, and what I will do

1. **The compliance test is copied**, as its header instructs: verbatim from `login` 3.3.0,
   only the helper methods overridden, with a header naming the source version.
2. **Tooling.** Module shape from `rememberMe` (zero dependencies, explicit WireBox maps in
   `onLoad()`, the storage interface as documentation, plain values across it, all crypto in
   the service). Harness and release tooling from `login` (ColdBox 8, TestBox 7,
   `box release init`, the `request.MODULE_NAME` + `/moduleroot` pattern).
3. **`methods.totp = false`** stops new enrolment only. A confirmed method keeps being asked
   for until it is disabled or the user is reset. Hiding it would silently remove 2FA from
   anyone whose only method it was.
4. **Recovery codes.** 10 codes of 16 characters (80 bits) from a 32-character alphabet
   without look-alikes, shown as `xxxx-xxxx-xxxx-xxxx`. Created when a user's first real
   method is confirmed and returned once from `confirmEnrolment()`. Not enrollable alone.
   Offered at login only while another method is confirmed and a code is unused. Deleted when
   the last real method is disabled. **(review: was 50 bits, too easy to brute-force from a leaked table)**
5. **Key label.** Derived, so hosts keep no list: the first 8 hex characters of SHA-256 of
   the decoded key bytes (not the settings string, so stray whitespace cannot change it).
   A key that is not 32 bytes, or two keys with the same label, is logged as an error at
   load and the cipher refuses to work. **(review)**
6. **Re-enrolling while TOTP is active** (new phone): `beginEnrolment()` refuses. The host
   calls `disableMethod()` first.
7. **Lockout.** Each attempt is counted before the code is checked, in one statement that
   also refuses when the user is locked. Checking first lets a burst of parallel requests
   all slip past the lock. A correct code or `resetUser()` clears the count. The count is
   not cleared when a lock expires, so after a first lock each further wrong code locks
   again. **(review)** Honest limit: an attacker who already has the password still gets
   about 96 guesses a day against a 6-digit code, roughly a 10% chance over a year of
   continuous trying, during which the real user is locked out and would notice.
8. **`onTwoFactorEnrolled`** fires every time a user goes from no confirmed method to one,
   including after a reset, so old remember-me cookies are always cleaned up. A listener
   that throws is logged and does not undo the enrolment. **(review)**
9. **Account name in the `otpauth://` address:** `beginEnrolment( user, methodId,
   accountName = "" )`; empty falls back to `user.getUsername()`.
10. **SQL dialect.** Tested on SQL Server only, with DDL for SQL Server, as in `rememberMe`.
    The docs say so.
11. **"A real authenticator app logs in"** needs a person with a phone. I automate the same
    path through `login`'s real handlers and add a bare harness page showing the secret and
    `otpauth://` address so you can do it by hand.
12. **Outward-facing steps are not done without a separate go-ahead:** creating or pushing
    to a GitHub remote, finishing the feature branch, publishing 0.1.0 to ForgeBox, and
    changing Jira.

## Design

### Files

```
ModuleConfig.cfc                       settings, explicit WireBox maps, cfmapping, onTwoFactorEnrolled
interfaces/ITwoFactorStorage.cfc       documentation contract (never enforced with implements=)
models/TwoFactorProvider.cfc           getMethods / sendCode / verifyCode. Thin. No implements.
models/TwoFactorService.cfc            enrolment, verification, lockout, key rotation. No login knowledge.
models/Totp.cfc                        RFC 6238 / RFC 4226 maths, Base32, otpauth address. Pure.
models/RecoveryCodes.cfc               generate, normalise, hash
models/SecretCipher.cfc                AES-256-GCM, key labels, current + previous keys
models/storage/MemoryTwoFactorStorage.cfc
models/storage/SqlTwoFactorStorage.cfc
install/schema/sqlserver.sql           idempotent DDL
test-harness/                          ColdBox 8 app with login installed
docs/  README.md  CHANGELOG.md  LICENSE.md  AGENTS.md  CLAUDE.md  box.json  release.json  server-*.json
```

### Settings for 0.1.0

```cfc
storage                : "SqlTwoFactorStorage@loginTwoFactor",
encryptionKey          : "",   // base64 AES-256 key; required to enrol an authenticator
previousEncryptionKeys : [],
issuer                 : "",
methods                : { totp : true, recovery : true },
lockout                : { maxFailures : 5, minutes : 15 },
tablePrefix            : "twoFactor",  // twoFactorUser, twoFactorMethod, twoFactorRecoveryCode
datasource             : ""
```

Nested defaults are deep-merged in `onLoad()` as `login/ModuleConfig.cfc`
(`backfillDefaults`) does, so a host can set `lockout.minutes` alone. `this.cfmapping =
"loginTwoFactor"` is set (`rememberMe` has none; the harness subclass needs it).

### Crypto (Java interop, so it behaves the same on every engine)

- **TOTP:** `javax.crypto.Mac` HmacSHA1, 20 random bytes from `SecureRandom`, 6 digits,
  30 seconds, one step either side. All three candidates are compared with
  `MessageDigest.isEqual` with no early exit. Bytes are read with `java.nio.ByteBuffer`,
  not CFML byte arithmetic. Anything holding a Java object is typed `any` (BoxLang rule in
  `login/AGENTS.md`).
- **Secret at rest:** AES-256-GCM with a random 12-byte IV. Stored as
  `1.` + base64( IV + ciphertext + tag ), with the key label in its own column. The `1.`
  lets a later cipher sit beside old rows. **(review)** The additional data is the constant
  `loginTwoFactor:v1`, not the user id: binding the id would make a secret permanently
  unreadable if a host ever changed how an id is written, and it only guards against
  someone who can already write to the table. **(review; the two reviewers disagreed, this is my call)**
- **Fail closed:** an unknown key label, or no key while the user has a confirmed secret,
  makes `verifyCode()` throw. `login` refuses the login and does not count it against the
  visitor. `getMethods()` never returns `[]` for that user.
- **User ids** become the storage key in one function (`toString` of `getId()`, whole
  numbers without a decimal part), with specs for integer and UUID ids. A mismatch here
  would read as "no 2FA". **(review)**

### Storage interface

Plain values only. Times are epoch seconds in `BIGINT`, as `login` does for its pending
login, which avoids per-driver date handling. **(review)**

```
struct  getUser( userId )                    {} or { failedCount, lockedUntil, methods : { id : { secret, keyLabel, lastStep, confirmedAt } }, recoveryCodesRemaining }
void    savePendingMethod( userId, methodId, secret, keyLabel, now )   creates the user row if missing; never touches a confirmed method
boolean confirmMethod( userId, methodId, step, now )
void    deleteMethod( userId, methodId )
boolean registerAttempt( userId, maxFailures, now, lockUntil )         counts one attempt; false when locked
void    clearFailures( userId )
boolean advanceStep( userId, methodId, step )                          true only when step is newer (TOTP single use)
void    replaceRecoveryCodes( userId, hashes, now )
boolean consumeRecoveryCode( userId, hash, now )
void    deleteUser( userId )
struct  countSecretsByKey()                                            { label : count }
array   getSecretsByKey( keyLabel, max )
boolean updateSecret( userId, methodId, oldSecret, newSecret, newKeyLabel )
```

The five `boolean` operations are each one conditional `UPDATE`; the interface docs say a
load-modify-save implementation is not acceptable for them. The service opens no
`transaction` blocks of its own.

**SQL:** three tables.
- `twoFactorUser`: `userId VARCHAR(100)` PK, `failedCount INT NOT NULL DEFAULT 0`, `lockedUntil BIGINT NOT NULL DEFAULT 0`.
- `twoFactorMethod`: PK `userId` + `methodId`, `secret VARCHAR(512) NULL`, `keyLabel VARCHAR(16) NULL`, `lastStep BIGINT NOT NULL DEFAULT 0`, `confirmedAt BIGINT NOT NULL DEFAULT 0`, `createdAt BIGINT`. Nullable `secret` leaves room for phase 3 methods without building them.
- `twoFactorRecoveryCode`: PK `userId` + `codeHash`, `usedAt BIGINT NOT NULL DEFAULT 0`.

Written like `rememberMe/models/SQLTokenStorage.cfc`: named binds, table names checked by a
backslash-free regex, `datasource` read per call.

**Considered and not chosen:** one row per user holding JSON with a version number (four
storage methods, no change in phase 3). Rejected because Adobe turns number-like strings
into numbers when writing JSON, which could corrupt stored hashes, and hosts could not query
the data.

### Service

`getStatus`, `beginEnrolment`, `confirmEnrolment`, `disableMethod`,
`regenerateRecoveryCodes`, `resetUser`, `reencryptAll`, `countSecretsByKey`, plus
`getMethods` and `verifyCode`, which the provider delegates to.

- `confirmEnrolment` writes the recovery codes first (they do nothing without a confirmed
  method), confirms last and records the step it used, then announces. **(review)**
- A secret read under an older key is saved again under the current key after a correct
  code. If that save fails it is logged; the login still succeeds. **(review)**
- `reencryptAll()` works through each configured previous key, stops when a batch moves
  nothing, and returns `{ moved, failed }`. **(review: the draft could loop forever on an unreadable row)**
- `countSecretsByKey()` marks each label as current, previous or unknown.
- The clock is one overridable method so specs can fix the time.

## Build order

Each step ends with its specs passing on Adobe 2023, Lucee 6 and BoxLang 1
(`box run-script test:engines`), not only the last one.

0. **Repo.** `git init`; first commit on `master` holding the plans; `develop`;
   `feature/L2FA-1`. One local commit per step ("L2FA-1: ..."). Nothing is pushed.
1. **Skeleton and harness.** `box.json` (MIT, public, "2FA" in description and keywords, no
   dependencies), `ModuleConfig.cfc`, `release.json` via `box release init`, three
   `server-*.json`, `.cfconfig.json`, `.env.example`, `.gitignore`. Harness: ColdBox 8,
   TestBox 7, `login@homestar9 ^3.3.0`, User and UserService copied from `login`'s harness,
   an in-memory audit service (so `login`'s own tables are never written), `Datasource.cfm`
   from `rememberMe`. Smoke specs: the module loads, `/login/` renders, and a stub
   `CompliantProvider` passes `isInstanceOf` on all three engines. **(review: proved early)**
2. **Row-count spike, kept as a spec.** A conditional `UPDATE` through `queryExecute` must
   report 1 and 0 affected rows, inside a transaction, on all three engines. `rememberMe`
   notes this count is not always present. If any engine fails, the fallback is to write a
   random marker in the `UPDATE` and read it back. **Needs login's `.env` copied into this
   repo by you** (your answer; I cannot read it). Steps 0, 1, 3 and 4 do not need it.
3. **`Totp.cfc`.** Published values from RFC 4226 and RFC 6238, Base32 round trip, `otpauth://`.
4. **`RecoveryCodes.cfc` and `SecretCipher.cfc`.** Old-key read, unknown label, tampered
   value, bad key length.
5. **Memory storage and `TwoFactorService.cfc` together**, so the service decides what the
   storage interface needs before it is fixed. **(review)** Enrolment, replay refusal,
   lockout (including a threaded burst spec), recovery codes, key rotation, the
   interception point.
6. **Storage contract.** `ITwoFactorStorage.cfc`, one shared `ITwoFactorStorageComplianceTest`
   that hosts can copy, run against memory; then `SqlTwoFactorStorage.cfc` and the DDL
   passing the same spec.
7. **`TwoFactorProvider.cfc`.** Labels, recovery last, never throws for a user without 2FA.
   The copied compliance test runs twice (memory, SQL). Its `getSubject()` deletes the
   user and enrols again with the clock fixed, then moves the clock forward one step, and
   `getValidCode()` computes the code for that time. Without this the lockout spec would
   pass for the wrong reason (the code was already used), so I also add our own spec that
   a fresh code is refused while locked. **(review)**
8. **End to end.** Integration spec through `login`'s handlers: password, code page, code,
   logged in; wrong code; lockout; recovery code. Harness enrolment page for the manual check.
9. **Docs.** README (adoption guide), `docs/` (configuration, enrolment screens, storage,
   key rotation), CHANGELOG, AGENTS.md.
10. **Stop and report** results per engine. Then wait for your go-ahead on the manual app
    check, the remote, and the 0.1.0 release.

## Verification

- `box run-script test:engines` passes on the three engines after every step.
- RFC 4226 Appendix D and RFC 6238 Appendix B values pass.
- `login`'s compliance test passes against memory and SQL storage.
- Key rotation spec: enrol under key A, make B current with A in `previousEncryptionKeys`,
  log in, the stored label is B and `countSecretsByKey()` shows none under A.
- Burst spec: many parallel wrong codes never get more than `maxFailures` checked.
- `box release check` and `box release package`: the zip holds no harness, plans or server files.
- Manual, by you: scan the harness page with a real authenticator app and log in.
