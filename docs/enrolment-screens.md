# Building the set-up screen

The module ships no screens. Your application's account area shows a "Security" screen in
its own style and calls one service:

```cfc
property name="twoFactor" inject="TwoFactorService@loginTwoFactor";
```

Every method takes your application's own user object. The module only calls `getId()` on
it, and `getUsername()` when you do not pass an account name.

The module's GitHub repository has a bare working example in its test harness:
[`Enrol.cfc`](https://github.com/homestar9/loginTwoFactor/blob/master/test-harness/handlers/Enrol.cfc)
and its
[view](https://github.com/homestar9/loginTwoFactor/blob/master/test-harness/views/enrol/index.cfm).

## Turning 2FA on

It takes two steps, because a method is only switched on after the user has proved their
app works. Otherwise a failed scan would lock them out of their own account.

### Step 1: show the secret

```cfc
function begin( event, rc, prc ) {
    var started = twoFactor.beginEnrolment( auth.getUser(), "totp" );
    // started.secret      the secret as text, for people who cannot scan
    // started.otpAuthUri  an otpauth:// address to show as a QR code
    prc.started = started;
    event.setView( "security/setup" );
}
```

Show `otpAuthUri` as a QR code and `secret` as text beside it, for people who cannot
scan. The module does not draw the QR code. Draw it in the browser with a script you host
yourself, so the secret goes to no other server. Do not send it to an outside QR service.

With [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (one file, MIT
licence) saved in your application as `/includes/js/qrcode.js`:

```cfm
<div id="qr"></div>
<script src="/includes/js/qrcode.js"></script>
<script>
    var qr = qrcode( 0, "M" ); // 0 picks the smallest size that fits
    qr.addData( "#encodeForJavaScript( prc.started.otpAuthUri )#" );
    qr.make();
    document.getElementById( "qr" ).innerHTML = qr.createSvgTag( { cellSize : 5, margin : 20 } );
</script>
<p>Cannot scan? Enter this key in the app: #encodeForHtml( prc.started.secret )#</p>
```

The secret is the user's second factor. Show it on this one screen, never log it, and
never put it in a URL.

Calling `beginEnrolment()` again before the user finishes creates a new secret and discards
the old one.

Call `canEnrol( "totp" )` first to decide whether to offer the "Set up" button at all. It is
false when the method is switched off or the encryption key is missing or invalid, and it
never throws.

#### Keeping the secret between requests

If the set-up page redirects (for example after a wrong code), keep `started` in the
server-side session and clear it once the code is confirmed. Do not put the secret in a
hidden form field or a URL. Make "Set up" always call `beginEnrolment()`, never re-show a
secret from an earlier visit. A fresh secret each time means someone who briefly had the
user's session cannot plant a secret of their own for the user to scan later.

### Step 2: confirm with a code

```cfc
function confirm( event, rc, prc ) {
    var result = twoFactor.confirmEnrolment( auth.getUser(), "totp", rc.code );

    if ( !result.confirmed ) {
        // wrong code: show the same screen again and let them retry
        return;
    }

    // result.recoveryCodes holds ten codes. SHOW THEM NOW.
    prc.recoveryCodes = result.recoveryCodes;
    event.setView( "security/recoveryCodes" );
}
```

The recovery codes cannot be fetched again. Only their hashes are stored. Tell the user to
save them somewhere safe, and offer a way to print or copy them.

## Turning on email or text message codes

The same two steps, with a code the module sends instead of one from an app. Switch the
method on first; see [Codes sent by email and text message](sent-codes.md).

### Step 1: ask for the address or number, and send a code

```cfc
function begin( event, rc, prc ) {
    try {
        var started = twoFactor.beginEnrolment(
            user        = auth.getUser(),
            methodId    = "sms",          // or "email"
            destination = rc.phone        // "+1 415 555 0142"; spaces and brackets are fine
        );
    } catch ( any e ) {
        if ( e.type != "loginTwoFactor.InvalidDestination" ) {
            rethrow;
        }
        // not a usable number: show the form again with e.message
        return;
    }
    // started.destination  the number, masked: "•••• 42"
    // started.sent         false when the code could not be sent (for example the send limit)
    session.securitySetup = started;
    relocate( "security.confirm" );
}
```

Use named arguments: the third positional argument is the authenticator's account name.

A phone number must include its country code (`+1...`, `+44...`). Ask for it in that form,
or add the country code from a country picker before calling `beginEnrolment()`.

Calling `beginEnrolment()` again sends a new code and cancels the old one. Use it for a
"Send again" button and for "Use a different number". The send limit applies here as at
login.

### Step 2: confirm with the code

```cfc
var result = twoFactor.confirmEnrolment( auth.getUser(), "sms", rc.code );
```

`result` is the same as for an authenticator. Each wrong code counts toward the lockout,
so five wrong codes lock the user for 15 minutes. That also locks their login, if they
already have 2FA.

Recovery codes are handed over when the user's first method is confirmed, whichever method
that is.

## Showing the current state

```cfc
var status = twoFactor.getStatus( auth.getUser() );
```

| Key | Meaning |
| --- | --- |
| `enabled` | True when the user must enter a code at login. |
| `methods.totp.confirmed` | True when an authenticator app is set up. |
| `methods.totp.pending` | True when set-up was started but not finished. |
| `methods.sms`, `methods.email` | The same two keys, for text messages and email. |
| `methods.sms.destination` | The number codes go to, masked ("•••• 42"). "" when there is none. The same for `email`. |
| `methods.sms.replacing` | True while a change of number waits for its code (see below). The same for `totp` and `email`. |
| `methods.sms.pendingDestination` | The new number, masked, while `replacing` is true. "" otherwise. The same for `email`. |
| `recoveryCodesRemaining` | Unused recovery codes. Suggest new ones when this is low. |
| `locked` | True while the user is locked out after wrong codes. |
| `lockedUntil` | When the lock ends, in seconds since 1970. 0 when not locked. |

## Other actions

| Call | What it does |
| --- | --- |
| `regenerateRecoveryCodes( user )` | Returns ten new recovery codes. The old ones stop working. |
| `disableMethod( user, "totp" )` | Turns the authenticator app off. When it is the user's only method, this removes all of the user's 2FA data, recovery codes included. The same for `"sms"` and `"email"`. |
| `disableMethod( user, "recovery" )` | Deletes the user's recovery codes and leaves the authenticator on. |
| `resetUser( user )` | Removes all 2FA data and any lock. For an administrator helping a locked-out user. |

Ask for the user's password again before turning 2FA off or issuing new recovery codes.
Someone who finds an unlocked computer should not be able to remove the second step.

Do not offer `disableMethod()` as a "cancel set-up" button. It also deletes a method that is
already confirmed, so it would turn 2FA off without the password check above. There is
nothing to cancel: an unfinished set-up is never asked for at login, and the next
`beginEnrolment()` replaces it.

## Changing a number, address or authenticator

A user who gets a new phone number, email address or phone for their authenticator app
changes the method in place. The old number, address or app keeps working at login until
the new one is proved with a code. Recovery codes, the lockout and the send limit are left
alone, and the user is never without 2FA.

First ask for a code from the method the user has now, and check it with `verifyCode()`.
Without that, anyone who finds an unlocked computer could move the second step to their
own phone. `verifyCode()` also accepts a recovery code, so a user who lost their phone can
still do this.

```cfc
// 1. Prove the current method (or a recovery code).
if ( !twoFactor.verifyCode( auth.getUser(), rc.currentMethodId, rc.currentCode ) ) {
    // wrong code: show the form again
}

// 2. Start the change. Same arguments and results as beginEnrolment().
var started = twoFactor.beginReplacement(
    user        = auth.getUser(),
    methodId    = "sms",          // "email" with an address, or "totp" with no destination
    destination = rc.phone
);
// sms and email: { methodId, destination (masked), sent }
// totp:          { methodId, secret, otpAuthUri }: show the new QR code

// 3. Confirm with a code sent to the new number, or from the new app.
if ( twoFactor.confirmReplacement( auth.getUser(), "sms", rc.code ) ) {
    // done: codes now go to the new number
}
```

`confirmReplacement()` returns false for a wrong or expired code. For email and SMS each
wrong code counts toward the lockout, as at set-up. Calling `beginReplacement()` again
sends a new code, to the same or a new destination, and cancels the old one.

For a "Cancel" button, call `cancelReplacement()`:

```cfc
twoFactor.cancelReplacement( auth.getUser(), "sms" );
```

It forgets the new number, address or secret and the code sent for it. The method the user
has now is left exactly as it was and keeps working at login. It does nothing when no change
is waiting. An unfinished change is never used at login either way, so cancelling only tidies
up: `getStatus()` then reports `replacing` as false. It needs the storage method
`clearPendingReplacement()` (see [Storage](storage.md)).

When your application lets a user change their account email address, and they use email
codes, call `beginReplacement()` with the new address too. The module does not follow the
account's address on its own.

## Ending other sessions

Turning 2FA on does not end the user's other logged-in sessions. Only remember-me tokens
need deleting (see the `onTwoFactorEnrolled` event below). End other sessions yourself if
your application can.

## Errors to handle

These calls throw when the host has made a mistake or the module is not configured. Catch
the ones that can happen in normal use and show a friendly message.

| Type | Thrown by | Meaning |
| --- | --- | --- |
| `loginTwoFactor.AlreadyEnrolled` | `beginEnrolment` | The method is already on. Use `beginReplacement()` to change it. |
| `loginTwoFactor.MethodDisabled` | `beginEnrolment`, `beginReplacement`, `regenerateRecoveryCodes` | The method (or recovery codes) is switched off in settings. |
| `loginTwoFactor.EncryptionKeyProblem` | `beginEnrolment`, `confirmEnrolment`, `beginReplacement`, `confirmReplacement`, `reencryptAll` | The encryption key is missing or invalid. Also logged. |
| `loginTwoFactor.SenderNotReady` | `beginEnrolment`, `beginReplacement` | `"sms"` or `"email"`: the sender is missing or not configured (for example no Twilio credentials). Also logged. |
| `loginTwoFactor.InvalidDestination` | `beginEnrolment`, `beginReplacement` | `"sms"` or `"email"`: the number or address cannot be used. `message` says why and can be shown to the user. |
| `loginTwoFactor.NotEnrolled` | `regenerateRecoveryCodes`, `beginReplacement` | The user has not turned 2FA on, or (for `beginReplacement`) not this method. |
| `loginTwoFactor.UnknownMethod` | several | The method id is not one the module offers. |
| `loginTwoFactor.InvalidUser` | several | The user has no id, or one longer than 100 characters. |

## Requiring 2FA

The module never forces anyone to turn 2FA on. If some of your users must use it (for
example administrators), check `getStatus( user ).enabled` after login and send those who
have not enrolled to your Security screen. Only do this while `canEnrol()` is true for at
least one method you offer.
Otherwise a missing key leaves them on a screen they cannot finish. We advise against forcing it on ordinary
members.

That check runs after the user is logged in. To set up 2FA during the login instead,
before the session starts, use required set-up at login.

## Required set-up at login

`cblogin` can hold a login until a user who must use 2FA has set up a method. `cblogin`
owns the login state and ends the login. This module answers `cblogin`'s question, "must
this user set up first?", and supplies a code emailed to the account. The code stops a
stolen password alone from reaching the set-up page, where the thief could add their own
authenticator app.

From `cblogin` 4.3, `cblogin` draws the set-up page itself: turn on
`twoFactor.enrolment.enabled` and leave `twoFactor.enrolment.event` empty. It asks this
module's provider for plain data at each step (see "The set-up steps" below), so you write
no set-up page at all. With `cblogin` 4.2, or to draw the page in your own style, set
`twoFactor.enrolment.event` to your own handler instead and build it with the set-up calls
above.

### 1. Write a policy

A component with two methods (see `interfaces/ITwoFactorEnrolmentPolicy.cfc`):

```cfc
component singleton {

    property name="permissions" inject="PermissionService";

    // True or false only. THROW when you cannot tell, such as when the database is
    // down. Answering false then would log the user in on the password alone.
    boolean function mustEnrol( required any user ) {
        return permissions.userHas( arguments.user, "mustUseTwoFactor" );
    }

    // The address stored on the account. Never one from a form.
    string function emailOf( required any user ) {
        return arguments.user.getEmail();
    }

}
```

### 2. Name it in the settings

```cfc
moduleSettings = {
    loginTwoFactor : { enrolmentPolicy : "TwoFactorPolicy" },
    // cblogin 4.3: cblogin draws the set-up page.
    cblogin        : { twoFactor : { provider : "TwoFactorProvider@loginTwoFactor", enrolment : { enabled : true } } }
    // cblogin 4.2, or your own page: enrolment : { event : "security.setUp" }
};
```

While required set-up is on in `cblogin`, an empty `enrolmentPolicy` refuses every login
(`loginTwoFactor.NoEnrolmentPolicy`), so set both together.

### What happens at login

- A user with a confirmed method logs in as before. They are never sent to set-up.
- A user the policy names, with no confirmed method, sees one method on the code page:
  "Email to e•••@example.com", with the id `email-proof`. The code goes to `emailOf()`.
  After a right code, `cblogin` shows the set-up page: its own (4.3), or yours. Your own
  page uses the set-up calls above, then posts to `cblogin`'s `/login/two-factor/finish/`.
- The proof shares the user's send limit and lockout. It stays on the code page while the
  user is at the send limit or locked, so it cannot be skipped by using those up.
- A right proof code sets nothing up. It is never an email method, and never a way in for a
  user who already has a method.
- When emailed codes are the only set-up you offer (`canEnrol()` is false for `totp` and
  `sms`), there is no proof code: setting up emailed codes to the account's address is
  the same proof. Offer set-up to the account's own address then, not a typed one.
- When the policy throws, or answers anything but true or false, the login is refused.

The proof is sent by the `senders.email` sender with the method id `email-proof`.

### The set-up steps

`cblogin` 4.3's own set-up page calls three provider methods (its optional interface
`ITwoFactorEnrolmentSteps`). Each returns plain data, never HTML. You do not call them
yourself; this is what they return, for reading `cblogin`'s page or writing your own.

`getEnrolmentMethods( user, context )` lists what the user may set up, best first:

```cfc
[
    { id : "totp",  label : "Authenticator app", description : "...", destination : "",      recommended : true  },
    { id : "sms",   label : "Text message",      description : "...", destination : "phone", recommended : false },
    { id : "email", label : "Email",             description : "...", destination : "email", recommended : false }
]
```

- A method is listed only while `canEnrol()` is true for it.
- `destination` "phone" means the page asks for a number first. "email" means nothing is
  asked: the code goes to the account's own address, from the policy's `emailOf()`.
- When emailed codes are the only set-up on offer, the user skipped the emailed proof, and
  only "email" is listed: setting it up is the proof.
- With no `enrolmentPolicy` the list is empty, because nobody was asked for the proof.

`startEnrolment( user, methodId, destination = "" )` starts one method and returns the step
to show. It calls `beginEnrolment()`, so the same errors apply.

```cfc
// "totp": show otpAuthUri as a QR code and secret as text.
{ kind : "scan", methodId : "totp", title, prompt, secret, otpAuthUri,
  numeric : true, canResend : false, sent : false, destination : "" }

// "sms" and "email": a code was sent.
{ kind : "code", methodId, title, prompt, destination : "•••• 42", sent,
  canResend : true, numeric : true, secret : "", otpAuthUri : "" }
```

- `destination` is masked. `sent` is false when the code could not be sent, for example at
  the send limit. Calling `startEnrolment()` again is the Resend button.
- "email" ignores the `destination` argument and sends only to `emailOf()`. "sms" sends to
  the typed number.
- A number or account address that cannot be used throws `loginTwoFactor.InvalidDestination`.
  Its message can be shown to the user.

`confirmEnrolment( user, methodId, code )` checks the code and returns
`{ confirmed, message, recoveryCodes }`:

- `message` is "" on success. Otherwise it is a short reason to show: a wrong or expired
  code, too many wrong codes (the lockout), or nothing waiting to be confirmed.
- `recoveryCodes` holds new recovery codes only when this is the user's first confirmed
  method, as with `TwoFactorService.confirmEnrolment()`. It is empty otherwise.

## The `onTwoFactorEnrolled` event

Announced each time a user goes from having no 2FA to having it, including after a reset.
The data is `{ user, userId, methodId }`. Use it to delete the user's remember-me tokens
(see the README) or to send a "2FA was turned on" email. If your listener throws, the
error is logged and the user stays enrolled.
