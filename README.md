# loginTwoFactor

loginTwoFactor adds two-factor authentication (2FA) to a ColdBox application that uses the
`cblogin` module. After a correct password, a user who has turned 2FA on must also enter a
code before they are logged in.

It supports:

- **Authenticator app codes.** The 6-digit codes from apps such as Google Authenticator,
  Microsoft Authenticator, 1Password or Authy.
- **Codes sent by text message**, through Twilio or an SMS company of your choice.
- **Codes sent by email**, through cbmailservices.
- **Recovery codes.** Ten one-time codes for a user who has lost their phone.

Email and text messages are off until you switch them on. See
[Codes sent by email and text message](docs/sent-codes.md).

The module has no dependencies. It does not draw QR codes and it ships no screens: your
application shows the set-up screen in its own style, and the module does the rest.

## What the module does for you

- Creates and checks authenticator codes. Each code works once.
- Creates, sends and checks emailed and texted codes. Each works once, for 10 minutes, and
  a new code cancels the old one.
- Sends at most 5 codes an hour to one user, so a stolen password cannot run up your SMS bill.
- Creates recovery codes and stores only their hashes.
- Locks a user for 15 minutes after 5 wrong codes, across all of their methods.
- Encrypts each authenticator secret before it is stored.
- Lets a user change their number, address or authenticator app without turning 2FA off.
- Lets you change the encryption key later without anyone setting up their app again.

## What your application provides

- The `cblogin` module, version 4.0.0 or later, already working.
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

**Upgrading from 0.x:** run the script again **before** you deploy 1.0. It adds the new
columns. See [Storage](docs/storage.md#upgrading-from-0x).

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
    cblogin : {
        // ...your existing login settings...
        twoFactor : { provider : "TwoFactorProvider@loginTwoFactor" }
    }
};
```

That is all `cblogin` needs. Users who have not turned 2FA on log in exactly as before.

### 4. Build the set-up screen

Nobody has 2FA until they turn it on. Add a "Security" screen to your application's
account area that calls the module's service. The guide
[Building the set-up screen](docs/enrolment-screens.md) walks through it with code you can
copy.

To make some users set up 2FA during the login, before they are logged in, see
[Required set-up at login](docs/enrolment-screens.md#required-set-up-at-login). It needs
`cblogin` 4.2.0 and the `enrolmentPolicy` setting. From `cblogin` 4.3 (`twoFactor.enrolment.enabled`),
`cblogin` draws that set-up page itself, so you write none.

### 5. Delete remember-me cookies when a user turns 2FA on

If you use `cblogin`'s remember-me feature, a cookie saved before a user turned 2FA on would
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

`cblogin` refuses a login when the provider fails, because skipping a broken provider would
silently turn 2FA off. The usual causes are a missing table or column (run the install
script) or a missing encryption key.
Check the application log: the module logs a clear error in both cases.

To let people in during an emergency, set `twoFactor.provider` in `moduleSettings.cblogin` to `""` and
reinitialise the application. This turns the second step off for everyone, so treat it as
a last resort.

## More

- [Configuration](docs/configuration.md): every setting.
- [Building the set-up screen](docs/enrolment-screens.md): the service your screens call.
- [Codes sent by email and text message](docs/sent-codes.md): Twilio, email, writing your own sender.
- [Storage](docs/storage.md): the tables, and how to write your own storage.
- [Changing the encryption key](docs/key-rotation.md).
- [Contributing](docs/contributing.md): running the tests.

## Licence

MIT. See [LICENSE.md](LICENSE.md).
