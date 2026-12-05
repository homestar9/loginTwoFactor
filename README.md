# loginTwoFactor

loginTwoFactor adds two-factor authentication (2FA) to a ColdBox application that uses the
`login` module. After a correct password, a user who has turned 2FA on must also enter a
code before they are logged in.

This version supports:

- **Authenticator app codes.** The 6-digit codes from apps such as Google Authenticator,
  Microsoft Authenticator, 1Password or Authy.
- **Recovery codes.** Ten one-time codes for a user who has lost their phone.

Codes sent by email or text message are planned for a later version.

The module has no dependencies. It does not draw QR codes and it ships no screens: your
application shows the set-up screen in its own style, and the module does the rest.

## What the module does for you

- Creates and checks authenticator codes. Each code works once.
- Creates recovery codes and stores only their hashes.
- Locks a user for 15 minutes after 5 wrong codes, across all of their methods.
- Encrypts each authenticator secret before it is stored.
- Lets you change the encryption key later without anyone setting up their app again.

## What your application provides

- The `login` module, version 3.3.0 or later, already working.
- A screen where a logged-in user turns 2FA on. See
  [Building the set-up screen](docs/enrolment-screens.md).
- Three database tables (Microsoft SQL Server script included), or your own storage.
- An encryption key, kept in an environment variable.

## Before you begin

You need a ColdBox application on Adobe ColdFusion 2023, Lucee 6 or BoxLang 1.

## Install

```bash
box install loginTwoFactor
```

## Set it up

### 1. Create the tables

Run [`install/schema/sqlserver.sql`](install/schema/sqlserver.sql) against your
application's database. It creates three tables and is safe to run more than once.

The shipped SQL storage is tested on Microsoft SQL Server only. For another database, see
[Storage](docs/storage.md).

### 2. Create an encryption key

Run this once, in any CFML engine, and copy the result:

```cfc
writeOutput( generateSecretKey( "AES", 256 ) );
```

Put the result in an environment variable, for example in your `.env` file:

```
TWO_FACTOR_KEY=paste-the-key-here
```

Keep this key safe and out of source control. Anyone who has both the key and a copy of
your database can produce valid codes for every user. If you lose the key, every user has
to set up their authenticator app again.

### 3. Configure the module

In `config/Coldbox.cfc`:

```cfc
moduleSettings = {
    loginTwoFactor : {
        encryptionKey : getSystemSetting( "TWO_FACTOR_KEY", "" ),
        issuer        : "My Site" // the name users see in their authenticator app
    },
    login : {
        // ...your existing login settings...
        twoFactor : { provider : "TwoFactorProvider@loginTwoFactor" }
    }
};
```

That is all `login` needs. Users who have not turned 2FA on log in exactly as before.

### 4. Build the set-up screen

Nobody has 2FA until they turn it on. Add a "Security" screen to your application's
account area that calls the module's service. The guide
[Building the set-up screen](docs/enrolment-screens.md) walks through it with code you can
copy.

### 5. Delete remember-me cookies when a user turns 2FA on

If you use `login`'s remember-me feature, a cookie saved before a user turned 2FA on would
still log them in without a code. The module announces `onTwoFactorEnrolled` when a user
turns 2FA on. Listen for it and delete that user's remember-me tokens. With the
`rememberMe` module that is:

```cfc
// interceptors/TwoFactorCleanup.cfc
component {

    property name="rememberMe" inject="RememberMeService@rememberMe";

    function onTwoFactorEnrolled( event, data ) {
        // data holds: user, userId, methodId
        rememberMe.deleteByUserId( data.user.getId() );
    }

}
```

## How a user is locked out, and how to help them

After 5 wrong codes in a row the user is locked for 15 minutes. While locked, even a
correct code is refused. A correct code after the lock ends clears the count. Until then,
each further wrong code locks the user again.

This means someone who knows a user's password can lock that user's second step by typing
wrong codes. That is accepted: the alternative is letting them keep guessing.

A user who has lost their phone uses a recovery code. A user who has lost their recovery
codes as well needs an administrator to call `resetUser( user )`, which removes all of
their 2FA data so they can log in with their password and set it up again.

## If login stops working for everyone with 2FA

`login` refuses a login when the provider fails, because skipping a broken provider would
silently turn 2FA off. The usual causes are a missing table or a missing encryption key.
Check the application log: the module logs a clear error in both cases.

To let people in during an emergency, set `login.twoFactor.provider` to `""` and
reinitialise the application. This turns the second step off for everyone, so treat it as
a last resort.

## More

- [Configuration](docs/configuration.md): every setting.
- [Building the set-up screen](docs/enrolment-screens.md): the service your screens call.
- [Storage](docs/storage.md): the tables, and how to write your own storage.
- [Changing the encryption key](docs/key-rotation.md).
- [Contributing](docs/contributing.md): running the tests.

## Licence

MIT. See [LICENSE.md](LICENSE.md).
