# Storage

The module keeps each user's 2FA data behind one small contract,
[`interfaces/ITwoFactorStorage.cfc`](../interfaces/ITwoFactorStorage.cfc). You choose a
storage with the `storage` setting.

| Storage | Use it for |
| --- | --- |
| `SqlTwoFactorStorage@loginTwoFactor` | Production. The default. Plain `queryExecute()`, no dependencies. |
| `MemoryTwoFactorStorage@loginTwoFactor` | Tests and local trials only. Everything is lost on restart. |

## The SQL storage

Run [`install/schema/sqlserver.sql`](../install/schema/sqlserver.sql) to create the tables.

| Table | One row per | Holds |
| --- | --- | --- |
| `twoFactorUser` | user | The count of wrong codes, the time a lock ends, and the count of codes sent in the current window. |
| `twoFactorMethod` | method a user has | For an authenticator: the encrypted secret, the label of the key that encrypted it and the last code step used. For email or SMS: the address or number, and the hash and expiry of the last code sent. For both: when it was confirmed, and a replacement waiting to be confirmed (the `pending...` columns). |
| `twoFactorRecoveryCode` | recovery code | The SHA-256 hash of the code and when it was used. |

## Upgrading

**Run `install/schema/sqlserver.sql` again, then deploy the new version.** The script adds
only the columns that are missing, so it is safe to run on any earlier version's tables.
An older version keeps working on the upgraded tables, but a newer version fails on old
ones, and `cblogin` then refuses every login by a user with 2FA.

- Version 0.3.0 added five columns for codes sent by email and text message.
- The next version adds five `pending...` columns to `twoFactorMethod`, for replacing a
  confirmed method (`beginReplacement()`).

A user whose data is removed (`resetUser()`, or turning off their last method) now keeps
their row in `twoFactorUser`, so the send limit cannot be reset by turning a method off and
on.

Things to know:

- **User ids are stored as text**, up to 100 characters, so numeric ids and UUIDs both work.
- **Times are whole seconds since 1970-01-01 UTC.** 0 means "not set".
- **To use other table names**, set `tablePrefix` and change the three names in the script.
- **To use another datasource**, set `datasource`.
- **Tested on Microsoft SQL Server only.** Other databases are untested. MySQL and
  MariaDB will not work correctly as shipped: the lockout and send-limit statements rely on
  standard SQL behaviour that they do not follow. For another database, write your own storage and
  run the compliance test against it.

## Writing your own storage

Write a component with the twenty-one methods in `ITwoFactorStorage.cfc`, map it in WireBox,
and name it in the `storage` setting. The interface file documents each method.
`MemoryTwoFactorStorage.cfc` is the shortest complete example and
`SqlTwoFactorStorage.cfc` is the one to copy for a database.

You do not need `implements`. The module only calls the methods.

### The one rule that matters

Nine methods answer the question "did I make this change?" and return a boolean:
`confirmMethod`, `registerAttempt`, `advanceStep`, `consumeRecoveryCode`, `updateSecret`,
`consumeCode`, `registerSend`, `consumeReplacementCode` and `confirmReplacementSecret`.

Each must check its condition and make its change **in one step**. In SQL that is a single
`UPDATE ... WHERE <condition>`, and the number of rows it changed is the answer.

Do not load the record, check it in code and save it back. Two requests arriving at the
same moment would both pass the check. That would let a code be used twice, or let a burst
of guesses get past the lockout.

With an ORM or query builder, use its "update where" call (in qb,
`.where( ... ).update( ... )`) and read the number of rows it changed from what it
returns. Do not use the entity's load, change and save cycle for these nine methods.

### Prove it with the compliance test

Copy
[`ITwoFactorStorageComplianceTest.cfc`](https://github.com/homestar9/loginTwoFactor/blob/master/test-harness/tests/resources/ITwoFactorStorageComplianceTest.cfc)
from the module's GitHub repository into your own test suite (the installed package leaves
the test harness out). Change `extends` to your base spec and override `getStorage()` to
return your storage. It checks every promise the module relies on.

### Upgrading a storage written for 0.2 or earlier

It keeps working for authenticator apps and recovery codes. Before you switch on
`methods.email` or `methods.sms`, add:

- `saveCode()`, `consumeCode()` and `registerSend()`;
- the `destination` argument of `savePendingMethod()`, which also clears any code sent for
  an earlier attempt;
- `destination` in what `getUser()` returns for each method;
- the new `deleteUser()` rule: keep the send count.

Then run the compliance test again.

### Upgrading a storage written for 0.3

It keeps working for everything except replacing a confirmed method. Before you offer
`beginReplacement()`, add:

- `savePendingReplacement()`, `saveReplacementCode()`, `consumeReplacementCode()` and
  `confirmReplacementSecret()`;
- `pendingSecret`, `pendingKeyLabel` and `pendingDestination` in what `getUser()` returns
  for each method.

Keep the replacement code apart from the login code: a code sent to a new number must never
log in on the old one. Then run the compliance test again.

### Upgrading a storage written for 0.4

It keeps working for everything except cancelling a replacement. Before you call
`cancelReplacement()`, add `clearPendingReplacement( userId, methodId )`. It empties the
five pending fields of one method (secret, key label, destination, code and the code's
expiry) and leaves everything else alone, so the confirmed method keeps working at login.
It does nothing when nothing is pending or the method is missing. It is not one of the
nine "did I make this change?" methods: it returns nothing, and a plain `UPDATE` is
enough. Then run the compliance test again.
