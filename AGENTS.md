# AGENTS.md

Guidance for AI agents working in this repository.

## What this is

`loginTwoFactor` is a ColdBox module that supplies the two-factor methods for the `cblogin`
module: authenticator app codes (TOTP), codes sent by email and SMS, and recovery codes.
`cblogin` owns the code page and the flow; this module owns the codes. The design and the
reason for each decision are in `plans/preliminary-plan.md`, a local file that is kept out
of git. Read it before changing behaviour when it is present.

## Map

```
models/TwoFactorProvider.cfc   the three methods login calls. Thin.
models/TwoFactorService.cfc    every rule: enrolment, verification, lockout, send limit, key rotation
models/Totp.cfc                RFC 6238 maths and Base32. Pure.
models/RecoveryCodes.cfc       generate, normalise, hash
models/SentCodes.cfc           sent codes, destinations (normalise, mask). Pure.
models/SecretCipher.cfc        AES-256-GCM and key labels
models/senders/                MailSender (cbmailservices), TwilioSender (cfhttp)
models/storage/                memory and SQL storages
interfaces/                    storage and sender contracts (documentation, never `implements`)
install/schema/sqlserver.sql   table definitions, and the guarded ALTERs that upgrade 0.x
test-harness/                  ColdBox 8 app with cblogin installed under modules/
```

## Rules that keep 2FA from failing open

`cblogin` refuses a login when the provider throws, and logs the user in on the password
alone when `getMethods()` returns `[]`. Every rule below follows from that.

1. **An enrolled user always gets their methods back.** `getActiveMethodIds()` reads only
   the storage. A missing encryption key, or a method switched off in settings, must never
   shorten the list. The `methods` settings gate new enrolment only.
2. **Throw only when a code cannot be checked at all** (storage down, secret undecryptable).
   Return `[]` or `false` for every ordinary case, such as a user with no 2FA.
3. **Count the attempt before checking the code.** `verifyCode()` calls
   `storage.registerAttempt()` first, and that one statement both counts and refuses a
   locked user. Checking the lock first lets a burst of parallel guesses through.
4. **Decrypt before counting.** A key problem is the host's fault, so it must throw without
   moving the user toward a lockout.
5. **The boolean storage methods are atomic**: one conditional `UPDATE` whose
   affected-row count is the answer. Keep load-check-save out of them. `change()` in
   `SqlTwoFactorStorage` throws when the driver reports no count; keep that.
   `consumeCode()` checks `confirmedAt` in its own `WHERE`, so a pending method's code
   never logs in. The replacement swaps (`consumeReplacementCode()`,
   `confirmReplacementSecret()`) check the proof and move the pending value in the same
   `UPDATE`, so the value swapped in is always the one that was proved. A replacement code
   has its own column and never logs in.
6. **`idOf()` is the only place a user becomes a storage key.** A second way of writing an
   id makes a lookup miss, which reads as "no 2FA".
7. **The provider declares no `implements`**, so the module loads without `cblogin`. The
   harness's `CompliantProvider.cfc` adds it for `cblogin`'s compliance test.
8. **Count the send before sending, store the code before sending.** `issueCode()` calls
   `registerSend()` first. `deleteUser()` keeps the send count, so turning a method off and
   on, or a reset, never reopens the send limit. A correct code never resets it either.

## Stored data is frozen from 0.1.0

Changing any of these makes existing users' secrets unreadable:

- the stored secret format: `1.` + base64( 12-byte IV + ciphertext + tag )
- the additional data bound into encryption: the constant `loginTwoFactor:v1`
- the key label: first 8 hex characters of SHA-256 of the decoded key bytes
- the recovery code hash: SHA-256 of the normalised code

A new scheme goes beside the old one under a new prefix (`2.`), with the old still readable.

## Cross-engine traps already hit

Supported: Adobe 2023, Lucee 6, BoxLang 1. A change is finished when
`box run-script test:engines` passes on all three.

- **Handle bytes as hex strings** (`binaryEncode` / `binaryDecode`), as `Totp.cfc` does.
  Signed-byte arithmetic and Java array handling differ per engine.
- **Take random bytes from a method that returns them** (`KeyGenerator...getEncoded()`).
  `SecureRandom.nextBytes()` fills an array in place, which depends on how the engine
  passes arrays to Java.
- **Lucee has a built-in `urlEncode()`** that silently wins over a component method of the
  same name. Check a new helper name against the engine's built-ins.
- **Adobe deep-copies objects passed as `thread` attributes.** A thread that must share an
  object reads it from the `variables` scope.
- **`isInstanceOf()` compares paths.** The module is loaded as `moduleroot.loginTwoFactor...`
  and also reachable as `loginTwoFactor...`; the same file under the other path is not an
  instance.
- **Query result metadata**: pass `result : "local.name"` and declare `var name = {}` first.
  The same goes for `cfhttp`. Read its status with `val( statusCode )`: engines return
  `201` or `"201 Created"`.
- **Bind each named query parameter once.** Where a value is needed twice, bind it under a
  second name (`sameUserId`, `cutoff2`).
- **Give a local a name no argument has.** Adobe refuses `var destination` in a function
  with a `destination` argument; Lucee and BoxLang let it through.
- **Write the bullet as `chr( 8226 )`**, and keep source files ASCII.
- **Type anything holding a Java object as `any`.** BoxLang enforces declared types.
- **All engines share port 55731.** `test:engines` starts and stops each in turn. Leave
  spec files alone while it runs: it collects whatever is on disk mid-run.

## Tests

- `tests/resources/ITwoFactorProviderComplianceTest.cfc` is a copy of `cblogin`'s test. From
  `function run()` down it must stay identical to `cblogin`'s file; only the helpers above
  are ours. `getSubject()` re-enrols and then moves the clock one step, so the "valid"
  code the lockout spec expects to be refused has not been used. Without that the spec
  passes because of single use, not the lockout. `ProviderComplianceSent*Spec` runs it
  with an SMS-only user; its `getValidCode()` plants a code with `storage.saveCode()`, so
  the send count stays untouched and only the lock can refuse the code.
- Sent codes in specs go to the harness's `CapturingSender` (`enableSentMethods()`,
  `enrolSent()` in `BaseSpec`); emails go to cbmailservices' InMemory mailer
  (`lastEmailedCode()`). `deleteUser()` keeps a row, so specs on the application's storage
  clean up with `purgeFromAppStorage()`.
- `tests/resources/ITwoFactorEnrolmentStepsComplianceTest.cfc` is a copy of `cblogin`'s
  test for the set-up steps, with the same rule: from `function run()` down it stays
  identical. It runs the shipped provider, not `CompliantProvider`, until the harness's
  `cblogin` has `ITwoFactorEnrolmentSteps` to declare.
- `ITwoFactorStorageComplianceTest.cfc` is the contract hosts copy. A new storage rule
  goes there, and both shipped storages must pass it.
- `TwoFactorServiceSpec` runs twice: on memory, and through `SqlTwoFactorServiceSpec` on
  the database. A bundle that writes to the database overrides `usesDatabase()`.
- Specs fix time with `buildService( storage, clock )` and `clock.now`. `LoginFlowSpec`
  uses the real clock and logs in with the code for the NEXT step, because the current
  step was used to enrol.
- After changing the lockout, single-use or send-limit logic, break it on purpose and
  confirm a spec goes red.

## Conventions

- No runtime dependencies. `box.json` `dependencies` stays empty.
- Every function, public and private, has a javadoc block with one `@param` line per argument.
- Formatting is run by the maintainer; leave `cfformat` alone.
- Docs are plain English for developers new to the codebase, with short sentences and
  commas or full stops where an em dash would go. `README.md` is the adoption guide;
  detail lives in `docs/`. Update them with any change in behaviour.
- Gitflow: work on `feature/L2FA-<n>` from `develop`; `master` is the release branch.
  Commit subjects read `L2FA-<n>: <what changed>`.
- Releases use commandbox-release (`release.json`); notes go under `[Unreleased]` in
  `CHANGELOG.md`.
