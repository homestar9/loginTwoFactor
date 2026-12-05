# loginTwoFactor: preliminary implementation plan

Written 2026-12-05. Jira space: L2FA. Status: approved 2026-12-05. Tickets: L2FA-1 (phase 1), L2FA-2 (phase 2), L2FA-3 (phase 3).

This plan is the second stage of LOGIN-4 ("Add 2FA Options"). Stage 1 is finished and sits on
the `feature/LOGIN-4` branch of the `login` repo. It is not merged or released yet.

## What this module is

`loginTwoFactor` is a ColdBox module that supplies the actual two-factor (2FA) methods for the
`login` module:

- authenticator app codes (called TOTP, "time-based one-time password")
- recovery codes
- codes sent by email
- codes sent by text message (SMS)

It is a "provider". `login` asks it three questions: which methods does this user have, please
send a code, and is this code correct. Everything about creating, storing, sending and checking
codes lives here.

## Background: what stage 1 already built

You need this to understand why the module is shaped the way it is.

`login` now has an optional second login step. When a host sets `twoFactor.provider`, a correct
password no longer logs the user in. `login` holds the login open, shows a code page at
`/login/two-factor/`, and only starts the session when the provider accepts a code.

`login` talks to the provider through one small contract,
`login/interfaces/ITwoFactorProvider.cfc`:

```cfc
array   function getMethods( required any user, required struct context );
boolean function sendCode( required any user, required string methodId );
boolean function verifyCode( required any user, required string methodId, required string code );
```

`login` deliberately ships no provider, no storage and no new dependency. It also keeps no
attempt counters. That leaves these jobs to the provider, and they are the heart of this module:

| Job | Why `login` cannot do it |
| --- | --- |
| Lock a user out after several wrong codes | `login` only throttles by IP address. An attacker who knows the password can start again from another address, and a 6-digit code can be guessed. |
| Limit how many codes one user can be sent | Without a limit, anyone with a password can make the app send text messages without end. |
| Make codes single use, expiring, and replaced by a newer code | `login` never sees or stores a code. |
| Compare codes in constant time | The comparison happens in the provider. |
| Mask personal details in labels ("Text to •••• 42") | Someone with only the password can see the code page. |

`login` ships a test, `ITwoFactorProviderComplianceTest`, that checks the lockout and the send
limit. This module must pass it.

Two more facts from stage 1 that affect this plan:

- **A provider that throws refuses every login.** `login` fails closed on purpose, because
  skipping a broken provider would silently turn 2FA off. So this module must never throw for a
  routine case such as "this user has no 2FA".
- **Remember-me skips the code.** The remember-me cookie is only saved after a code is accepted.
  But a cookie saved *before* a user turned 2FA on still works, so those cookies must be deleted
  when the user enrols.

## Decisions and why

### 1. A separate module, not providers inside `login`

A real provider needs a place to keep each user's secret, failure count and send count. It also
pulls in code for authenticator maths, email and SMS. `login` ships no storage on purpose. Its
default audit backend was removed for the same reason: hosts that already carried the same
library got a confusing duplicate install.

The only provider that could ship without storage is email-only, and email is the weakest
method (whoever controls the mailbox can reset the password and read the code). It would be a
poor default to hand people.

### 2. One module for all methods, not one module per method

Lockout, send limits, code expiry, recovery codes and storage are shared by every method. Three
separate modules would each need them, or would need a fourth shared module. One module with
each method switched on in settings is simpler to install and to keep correct.

### 3. CaffeineCMS makes it plug-and-play, not `login`

The goal is that a developer can turn 2FA on with almost no work. The place to deliver that is
CaffeineCMS, because it already does the same thing for the rest of `login`: it supplies the
User model (`cms.models.user.User` implements `ILoginUser`), the audit service and the theme
provider. It will also supply the 2FA storage binding, the database migration and the account
"Security" screen. A host such as angrysam-web then installs the module and sets one setting.

A host that does not use CaffeineCMS still gets a working provider. It writes its own enrolment
screens against this module's service.

### 4. Build the module first, not inside angrysam-web

The original LOGIN-4 plan said the first host should build a provider and we would extract a
module when a second host needed it. That advice assumed we did not know of a second host. We
do: CaffeineCMS is the main consumer, and every CMS host is a second host. Extraction would be
certain rework, so we start with the module.

### 5. Open source, even though `login` is private

`login` does not check the provider's type. It resolves the WireBox name and calls the three
methods. So this module does **not** need `implements="login.interfaces.ITwoFactorProvider"`,
and it does not need `login` as a declared dependency. That means:

- It can be public on ForgeBox (MIT, like `rememberMe`) while `login` stays private.
- Its core service can be used without `login` at all, for example by an API.
- Our own test harness installs `login` as a dev dependency and runs the compliance test.

### 6. No runtime dependencies. Write the authenticator maths ourselves

The ForgeBox `totp` module exists, but its last commit was September 2024, it has not been
checked on Adobe 2023, Lucee 6 or BoxLang, and it draws QR codes through `CFzxing`, which is
stale. The maths we need is small: about 60 lines for HMAC-SHA1 and Base32, defined by a public
standard (RFC 6238) that publishes test values we can check against on all three engines.

`rememberMe` has zero dependencies and is the model to copy. Two soft exceptions:

- Email codes use `cbmailservices`. `login` already requires it, so it is present wherever this
  module is useful. It is looked up only when the email method is enabled.
- SMS goes through a sender interface (decision 9), so no SMS library is required.

### 7. The module does not draw QR codes or ship screens

Enrolment screens are account management. They belong inside the host's own pages and styling.
The module returns the `otpauth://` address and the plain secret. The host draws the QR code
(CaffeineCMS will do it in the browser with a small script) and shows the secret as text for
people who cannot scan.

### 8. Storage sits behind one interface, like `rememberMe`

`rememberMe` defines `ITokenStorage` and ships memory, SQL and qb versions. This module does
the same with `ITwoFactorStorage`:

- `MemoryTwoFactorStorage`: for tests and local trials.
- `SqlTwoFactorStorage`: plain `queryExecute`, no dependency. The reference implementation.
- CaffeineCMS can use the SQL one or write a Quick one. That choice is made in the CMS.

User ids are stored as **strings**. `login` supports string ids, and BoxLang enforces declared
types, so a `numeric` id would break hosts that use UUIDs.

### 9. One sender interface for delivered codes

`ITwoFactorSender` has one method: `send( user, methodId, destination, code )`.

- `MailSender` ships with the module (uses `cbmailservices`).
- `TwilioSender` ships with the module, because SMS is wanted for 1.0 and should work without
  the host writing code. It calls Twilio's message API directly with `cfhttp`, so it adds no
  library. The host supplies the account id, token and "from" number in settings.
- A host on another SMS company writes its own sender and names it in `smsSender`.

The module creates and checks the codes itself for every method. It does not use Twilio
Verify, which creates its own codes, because that would put lockout and expiry for SMS in a
different place from every other method.

### 10. How secrets are kept

| Data | Stored as | Why |
| --- | --- | --- |
| Authenticator secret | Encrypted with a key from settings | The server needs the real value to work out the code, so it cannot be hashed. |
| Recovery codes | Hashed | Only ever compared. |
| Emailed or texted code | Hashed, with an expiry | Only ever compared. |
| Phone number, email | Plain | Needed to send. Masked whenever shown. |

The encryption key comes from the host's environment. If it is missing while the authenticator
method is enabled, the module refuses to enrol anyone and logs a clear error. It never falls
back to storing the secret unencrypted.

### 11. The encryption key can be changed without anyone enrolling again

Keys do need changing: when one leaks, when a developer who knew it leaves, or on a schedule.
If a key change made every stored authenticator secret unreadable, every user would have to
set up their app again, so in practice nobody would ever change the key.

How it works:

- Each stored secret is saved with a short label that says which key encrypted it.
- Settings hold the current key and a list of older keys:
  `encryptionKey` and `previousEncryptionKeys`.
- New secrets are always encrypted with the current key. An old secret is read with whichever
  listed key matches its label.
- When a user logs in with a secret that was encrypted by an older key, the module saves it
  again under the current key. `reencryptAll()` does the same for every user at once.
- Once nothing is left under an old key (`countSecretsByKey()` shows this), the
  host removes that key from the list.

The label has to be in the stored data from the very first release, which is why this is part
of phase 1 and not added later.

## Proposed shape

```
ModuleConfig.cfc                 settings, WireBox bindings, interception points
interfaces/ITwoFactorStorage.cfc host or shipped storage
interfaces/ITwoFactorSender.cfc  delivers an emailed or texted code
models/TwoFactorProvider.cfc     the three methods `login` calls. Thin. Never throws for routine cases.
models/TwoFactorService.cfc      enrolment, verification, lockout, send limit. No `login` knowledge.
models/Totp.cfc                  RFC 6238 maths and Base32. Pure functions.
models/RecoveryCodes.cfc         create, hash and check recovery codes
models/storage/                  MemoryTwoFactorStorage, SqlTwoFactorStorage
models/senders/MailSender.cfc    email delivery
views/emails/code.cfm            the emailed code
test-harness/                    ColdBox app with `login` installed, as in `rememberMe`
```

### Settings (preliminary)

```cfc
settings = {
    storage       : "MemoryTwoFactorStorage@loginTwoFactor",
    encryptionKey : "",                       // required for the authenticator method
    previousEncryptionKeys : [],              // older keys, kept only until re-encryption is done
    issuer        : "",                       // name shown in the authenticator app
    methods       : { totp : true, recovery : true, email : false, sms : false },
    smsSender     : "TwilioSender@loginTwoFactor", // or the WireBox name of your own ITwoFactorSender
    twilio        : { accountSid : "", authToken : "", from : "" },
    lockout       : { maxFailures : 5, minutes : 15 },
    sendLimit     : { maxSends : 5, perMinutes : 60 },
    codeMinutes   : 10,                       // life of an emailed or texted code
    skipVia       : []                        // ways in that skip the second step, e.g. [ "sso" ]
};
```

The host then sets `login.twoFactor.provider = "TwoFactorProvider@loginTwoFactor"`.

### What the service offers a host's account screens

```
getStatus( user )                      which methods are on, how many recovery codes remain
beginEnrolment( user, methodId )       authenticator: returns the secret and otpauth address.
                                       email or SMS: sends a code to confirm the address or number.
confirmEnrolment( user, methodId, code )  turns the method on only after one correct code
disableMethod( user, methodId )
regenerateRecoveryCodes( user )        returns the new codes once. Old ones stop working.
resetUser( user )                      an administrator removes all 2FA for a locked-out user
reencryptAll()                         move every stored secret to the current key
countSecretsByKey()                    shows when an older key is no longer needed
```

A method is never active until it is confirmed with a real code. Otherwise a typing mistake in
a phone number, or a failed QR scan, would lock the user out of their own account.

When the first method is confirmed, the module announces `onTwoFactorEnrolled`. The host
listens and deletes the user's remember-me tokens (see Background). CaffeineCMS will do this.

### Rules the code must follow

- **Authenticator codes:** 6 digits, 30-second steps, accept one step either side for clock
  drift. Remember the last step accepted and refuse it again, so a code cannot be reused inside
  its 30 seconds.
- **Lockout is per user, across all methods.** Otherwise an attacker gets five guesses per
  method. While locked, even a correct code is refused. A correct code resets the count.
- **Sent codes:** made with a secure random source, single use, expire after `codeMinutes`, and
  a new code cancels the old one.
- **Compare in constant time** (`MessageDigest.isEqual`).
- **Recovery codes** are single use and are always the last method offered.
- **`getMethods()` returns `[]`, not an error, for a user with no 2FA.** A storage failure is
  the only case allowed to throw, and `login` then refuses the login, which is correct.
- **Labels are masked** before they leave the module.

One known trade-off: someone who knows a user's password can lock that user's second step for
15 minutes by entering wrong codes. That is accepted. The alternative is letting them guess.

## Phases

Three phases. Each ends with the suite passing on Adobe 2023, Lucee 6 and BoxLang 1.

Before any of them: merge `feature/LOGIN-4` and release `login` 3.3.0, so a host can install a
`login` that has the second step.

| Phase | Work | Done when |
| --- | --- | --- |
| 1. The core module | Repo, harness with `login`, release tooling. Authenticator codes, recovery codes, enrolment, lockout, encryption key rotation. Memory and SQL storage, with a storage compliance test hosts can copy. | RFC 6238 test values pass. `login`'s compliance test passes against memory and the database. A secret saved under an old key still works and is moved to the new key. A real authenticator app logs in through the harness. Release 0.1.0. |
| 2. First real use | CaffeineCMS: migration, storage binding, the "Security" screen with QR code, administrator reset, remember-me cleanup, the `requireTwoFactorFor` setting. Then angrysam-web: install, set the key, switch it on for a few accounts first. Tracked in those projects, not in L2FA. | A CMS user turns 2FA on and logs in with it on angrysam-web. |
| 3. Sent codes | Email (`MailSender`, the email view) and SMS (`TwilioSender`, phone number confirmation), the send limit, docs for writing another sender. CaffeineCMS adds both to its "Security" screen. | An emailed code and a real text message each log a user in. Release 1.0.0. |

Authenticator and recovery codes come first because they need no outside service and are the
strongest of the methods. Email and SMS add delivery, cost and abuse concerns, and they share
the same send and expiry code, so they are built together after the core is proven on a real
site.

## Out of scope

- Passkeys (LOGIN-5) and single sign-on (LOGIN-6). `skipVia` is the only allowance made now.
- "Trust this device" without Remember Me.
- Forcing users to enrol. See "Requiring 2FA" below: it is a host rule, built in CaffeineCMS.
- Any shipped screen for enrolment.

## Requiring 2FA

Decision: this module does not force anyone. It only answers "has this user turned 2FA on?"
through `getStatus( user )`. Whether someone *must* turn it on is a rule the host owns.

Why it is not built here or in `login`:

- Forcing enrolment at the login step would mean showing set-up screens to someone who has
  only proved a password and is not logged in yet. Those screens are the host's, and `login`
  has no place for them.
- The rule depends on things only the host knows, such as roles.

How CaffeineCMS will offer it, as a setting that is off by default:

```cfc
// which user types must use 2FA. Empty means nobody is forced.
requireTwoFactorFor : []        // for example [ "administrator" ]
```

A user of a listed type who has not enrolled logs in normally, and is then sent to the
"Security" screen and kept there until they finish. Nobody else is ever forced.

The recommended use is narrow: accounts that can damage the site, such as administrators. The
module's docs will advise against forcing it on ordinary members.

## Decided

- **Name:** `loginTwoFactor`. It matches the words `login` already uses, such as
  `twoFactor.provider` and `ITwoFactorProvider`, and the camelCase of `rememberMe`. "2FA" goes
  in the `box.json` description and keywords so people can still find it by that term.
- **Licence:** MIT, public on ForgeBox from the first release.
- **SMS:** included in 1.0, with a shipped Twilio sender.
- **Requiring 2FA:** a CaffeineCMS setting, off by default. Not in this module.
- **Encryption key rotation:** included in 1.0, built in phase 1 (decision 11).
