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
| `twoFactorUser` | user | The count of wrong codes and the time a lock ends. |
| `twoFactorMethod` | method a user has | The encrypted secret, the label of the key that encrypted it, the last code step used, and when it was confirmed. |
| `twoFactorRecoveryCode` | recovery code | The SHA-256 hash of the code and when it was used. |

Things to know:

- **User ids are stored as text**, up to 100 characters, so numeric ids and UUIDs both work.
- **Times are whole seconds since 1970-01-01 UTC.** 0 means "not set".
- **To use other table names**, set `tablePrefix` and change the three names in the script.
- **To use another datasource**, set `datasource`.
- **Tested on Microsoft SQL Server only.** Other databases are untested. MySQL and
  MariaDB will not work correctly as shipped: the lockout statement relies on standard SQL
  behaviour that they do not follow. For another database, write your own storage and
  run the compliance test against it.

## Writing your own storage

Write a component with the thirteen methods in `ITwoFactorStorage.cfc`, map it in WireBox,
and name it in the `storage` setting. The interface file documents each method.
`MemoryTwoFactorStorage.cfc` is the shortest complete example and
`SqlTwoFactorStorage.cfc` is the one to copy for a database.

You do not need `implements`. The module only calls the methods.

### The one rule that matters

Five methods answer the question "did I make this change?" and return a boolean:
`confirmMethod`, `registerAttempt`, `advanceStep`, `consumeRecoveryCode` and
`updateSecret`.

Each must check its condition and make its change **in one step**. In SQL that is a single
`UPDATE ... WHERE <condition>`, and the number of rows it changed is the answer.

Do not load the record, check it in code and save it back. Two requests arriving at the
same moment would both pass the check. That would let a code be used twice, or let a burst
of guesses get past the lockout.

With an ORM or query builder, use its "update where" call (in qb,
`.where( ... ).update( ... )`) and read the number of rows it changed from what it
returns. Do not use the entity's load, change and save cycle for these five methods.

### Prove it with the compliance test

Copy
[`ITwoFactorStorageComplianceTest.cfc`](https://github.com/homestar9/loginTwoFactor/blob/master/test-harness/tests/resources/ITwoFactorStorageComplianceTest.cfc)
from the module's GitHub repository into your own test suite (the installed package leaves
the test harness out). Change `extends` to your base spec and override `getStorage()` to
return your storage. It checks every promise the module relies on.

### This contract will grow

Version 1.0 will add codes sent by email and text message, and the storage contract will
gain methods for them. A storage written for 0.x will need those methods added.
