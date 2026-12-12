# Configuration

All settings go under `moduleSettings.loginTwoFactor` in `config/Coldbox.cfc`. You only
need to list the ones you want to change. Nested settings are merged with the defaults, so
you can set `lockout.minutes` without repeating `lockout.maxFailures`.

```cfc
moduleSettings = {
    loginTwoFactor : {
        storage                : "SqlTwoFactorStorage@loginTwoFactor",
        encryptionKey          : getSystemSetting( "TWO_FACTOR_KEY", "" ),
        previousEncryptionKeys : [],
        issuer                 : "My Site",
        methods                : { totp : true, recovery : true, email : false, sms : false },
        senders                : { email : "MailSender@loginTwoFactor", sms : "TwilioSender@loginTwoFactor" },
        email                  : { from : "" },
        twilio                 : { accountSid : "", authToken : "", from : "" },
        smsCountryCodes        : [],
        codeMinutes            : 10,
        sendLimit              : { maxSends : 5, perMinutes : 60 },
        lockout                : { maxFailures : 5, minutes : 15 },
        tablePrefix            : "twoFactor",
        datasource             : ""
    }
};
```

| Setting | Default | What it does |
| --- | --- | --- |
| `storage` | `SqlTwoFactorStorage@loginTwoFactor` | The WireBox name of the storage. See [Storage](storage.md). |
| `encryptionKey` | `""` | The key that encrypts authenticator secrets: 32 random bytes as base64, from `generateSecretKey( "AES", 256 )`. While it is empty nobody can set up an authenticator app. |
| `previousEncryptionKeys` | `[]` | Older keys, kept while secrets are moved to the current key. See [Changing the encryption key](key-rotation.md). |
| `issuer` | `""` | The site name shown beside the account in the authenticator app. |
| `methods.totp` | `true` | Whether users may set up an authenticator app. |
| `methods.recovery` | `true` | Whether users are given recovery codes when they turn 2FA on. |
| `methods.email` | `false` | Whether users may set up codes sent by email. See [Codes sent by email and text message](sent-codes.md). |
| `methods.sms` | `false` | Whether users may set up codes sent by text message. |
| `enrolmentPolicy` | `""` | The WireBox name of your component that says who must set up 2FA at login. Empty: nobody is required. See [Required set-up at login](enrolment-screens.md#required-set-up-at-login). |
| `senders.email` | `MailSender@loginTwoFactor` | The WireBox name of the component that emails codes. |
| `senders.sms` | `TwilioSender@loginTwoFactor` | The WireBox name of the component that texts codes. Name your own to use another SMS company. |
| `email.from` | `""` | The "from" address of emailed codes. Empty uses cbmailservices' default sender. |
| `twilio.accountSid` | `""` | Your Twilio Account SID. |
| `twilio.authToken` | `""` | Your Twilio Auth Token. Keep it in the environment. |
| `twilio.from` | `""` | The phone number texts come from (`+14155550100`), or a Messaging Service id (`MG...`). |
| `smsCountryCodes` | `[]` | Country calling codes a phone number may have, such as `[ "1", "44" ]`. Empty allows every country. |
| `codeMinutes` | `10` | How long an emailed or texted code works. |
| `sendLimit.maxSends` | `5` | Most codes sent to one user, by email and text together, in one window. |
| `sendLimit.perMinutes` | `60` | The length of that window. |
| `lockout.maxFailures` | `5` | Wrong codes allowed before the user is locked. |
| `lockout.minutes` | `15` | How long a lock lasts. |
| `tablePrefix` | `twoFactor` | Start of the three table names used by the SQL storage. Letters, digits, underscores and dots only. |
| `datasource` | `""` | The datasource the SQL storage uses. Empty means the application's default. |

## Switching a method off

`methods.totp = false` (or `email`, or `sms`) stops **new** set-ups. A user who already confirmed an authenticator
app is still asked for a code, because quietly removing someone's second step would leave
their account protected by a password alone. To remove it for one user, call
`disableMethod( user, "totp" )` or `resetUser( user )`.

`methods.recovery = false` means users who turn 2FA on get no recovery codes, and
`regenerateRecoveryCodes()` refuses to make new ones. Codes a user already holds keep
working. A user who loses their phone needs an administrator to reset them.

## Memory storage

`MemoryTwoFactorStorage@loginTwoFactor` keeps everything in memory. Use it for tests and
local trials only. When the application restarts, every enrolment is gone and those users
log in with a password alone. The module writes a warning to the log whenever it starts
with memory storage.

## Telling `cblogin` to use the module

```cfc
moduleSettings = {
    cblogin : {
        twoFactor : { provider : "TwoFactorProvider@loginTwoFactor" }
    }
};
```

## What the module logs

Look for lines that start with `loginTwoFactor:` in your application log.

- An encryption key that is missing, the wrong length, or listed twice.
- A stored secret that no configured key can decrypt.
- A secret that could not be moved to the current key (the login still succeeds).
- An emailed or texted code that could not be sent, with the address or number masked.
  The code itself is never logged.
- A sender that is missing or not configured.
- An `onTwoFactorEnrolled` listener that threw an error.
