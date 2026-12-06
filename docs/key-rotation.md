# Changing the encryption key

Authenticator secrets are encrypted before they are stored. You should change the
encryption key when it may have leaked, when someone who knew it leaves, or on a schedule.

Changing the key does not make anyone set up their authenticator app again. Each stored
secret carries a short label that says which key encrypted it, and the module can read old
secrets with an old key while it moves them to the new one.

## Steps

### 1. Create a new key

```cfc
writeOutput( generateSecretKey( "AES", 256 ) );
```

### 2. Make it the current key and keep the old one

```cfc
loginTwoFactor : {
    encryptionKey          : getSystemSetting( "TWO_FACTOR_KEY", "" ),     // the new key
    previousEncryptionKeys : [ getSystemSetting( "TWO_FACTOR_KEY_OLD", "" ) ] // the old key
}
```

Reinitialise the application. From now on:

- New secrets are encrypted with the new key.
- Old secrets still work, read with the old key.
- When a user logs in with a secret under the old key, it is saved again under the new key.

### 3. Move the rest

Users who do not log in keep their secret under the old key. Move them all at once:

```cfc
var result = getInstance( "TwoFactorService@loginTwoFactor" ).reencryptAll();
// result.moved   how many secrets were moved
// result.failed  how many could not be read (they are left as they were, and logged)
```

Run it from a scheduled task, a CommandBox task or an administrator screen. It is safe to
run more than once.

### 4. Check, then remove the old key

```cfc
var counts = getInstance( "TwoFactorService@loginTwoFactor" ).countSecretsByKey();
// [ { keyLabel : "3f9a1c2e", count : 412, status : "current" } ]
```

| `status` | Meaning |
| --- | --- |
| `current` | Encrypted with `encryptionKey`. |
| `previous` | Encrypted with a key in `previousEncryptionKeys`. Not moved yet. |
| `unknown` | No configured key matches. Those users cannot log in until the key is put back. |

When only `current` is listed, remove the old key from `previousEncryptionKeys` and
reinitialise.

## If a key is removed too early

A user whose secret needs a key that is no longer configured cannot use their
authenticator. The login is refused, not skipped, and the module logs which key label is
missing. Their recovery codes still work, because recovery codes do not use the key.

Put the old key back in `previousEncryptionKeys` and the user can log in again. If the key
is lost for good, reset those users with `resetUser( user )` so they can set up again.

## About key labels

A label is the first 8 characters of the SHA-256 of the key. It identifies the key without
revealing anything useful about it. You never need to write labels down: the module works
them out from the keys in your settings.
