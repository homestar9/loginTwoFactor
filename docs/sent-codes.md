# Codes sent by email and text message

Besides an authenticator app, a user can get their code by email or by text message (SMS).
The module creates the code, stores it, sends it and checks it. A "sender" only delivers
it.

Both methods are off until you switch them on:

```cfc
moduleSettings = {
    loginTwoFactor : {
        methods : { email : true, sms : true },
        email   : { from : "security@example.com" },
        twilio  : {
            accountSid : getSystemSetting( "TWILIO_ACCOUNT_SID", "" ),
            authToken  : getSystemSetting( "TWILIO_AUTH_TOKEN", "" ),
            from       : getSystemSetting( "TWILIO_FROM", "" )
        }
    }
};
```

## How it works

- A code is 6 random digits. It works once, for `codeMinutes` (10 by default).
- Sending a new code cancels the one before it.
- Each wrong code counts toward the same lockout as authenticator codes: 5 wrong codes lock
  the user for 15 minutes, whichever methods they tried.
- At most `sendLimit.maxSends` codes (5) are sent to one user in `sendLimit.perMinutes`
  (60), counting email and text messages together, at set-up and at login. Turning a method
  off and on again, or an administrator reset, does not reset this count.
- A user who is locked out is not sent a code.
- The email address or phone number is shown masked wherever someone with only the
  password could see it: "Email to d•••@example.com", "Text message to •••• 42".

At login, `cblogin` sends the first code as soon as the password is right, if the user's
first method is a sent one. The code page has a Resend button. When the limit is reached
the page says the code could not be sent.

Methods are offered in this order: authenticator app, text message, email, recovery code.
A user with an authenticator app is not sent anything unless they choose another method.

## Setting up email

Email goes through cbmailservices, which `cblogin` already requires. Configure cbmailservices
as you do for `cblogin`'s password-reset emails. Set `email.from`, or leave it empty to use
cbmailservices' default sender.

The subject is "Your {issuer} sign-in code". To change the body, copy
[`views/emails/code.cfm`](../views/emails/code.cfm) to
`views/modules/loginTwoFactor/emails/code.cfm` in your application. The view receives
`args.code`, `args.minutes` and `args.issuer`.

## Setting up Twilio

1. In the Twilio console, copy the **Account SID** and **Auth Token**.
2. Buy or choose a phone number that can send SMS, or create a **Messaging Service**.
3. Put the three values in your environment and in the `twilio` settings. `from` is the
   phone number in international form (`+14155550100`) or the Messaging Service id
   (`MG...`).

The module calls Twilio's message API directly, so no library is installed. It does not use
Twilio Verify, which keeps its own codes: lockout, expiry and the send limit stay in one
place for every method.

Phone numbers are stored in international (E.164) form: a plus sign, the country code and
the number. Users may type spaces, brackets, dots and hyphens; they are removed.

### Stopping SMS pumping

Criminals sign up for accounts and use them to send texts to premium-rate numbers they
earn money from. The per-user send limit slows this, but on a site where anyone can create
an account, each new account gets 5 texts an hour.

- Set `smsCountryCodes` to the countries your users are in, for example `[ "1", "44" ]`.
  Numbers from other countries are refused at set-up.
- Turn on Twilio's own fraud protection (SMS Pumping Protection, Geo Permissions).
- On a site with open sign-up, think twice before switching on `methods.sms`.

## Writing a sender for another SMS company

A sender is a component with one method. Map it in WireBox and name it in the `senders`
setting:

```cfc
// models/VonageSender.cfc
component singleton {

    /**
     * Delivers one code. Return true when the message was accepted for delivery.
     */
    boolean function send( required any user, required string methodId, required string destination, required string code ) {
        // destination is "+14155550142" for "sms", an email address for "email".
        // Call your provider here. Never log the code.
        return true;
    }

    /**
     * Optional. Return false while the sender is not configured, for example when its
     * credentials are missing. The module then refuses set-up and sends nothing.
     */
    boolean function isReady() {
        return true;
    }

}
```

```cfc
loginTwoFactor : {
    senders : { sms : "VonageSender" }
}
```

The full contract is in [`interfaces/ITwoFactorSender.cfc`](../interfaces/ITwoFactorSender.cfc).
A sender that returns false or throws makes the module log the failure (with the destination
masked) and tell the user the code could not be sent. The send still counts toward the limit.

## Things to know

**Email is the weakest method.** Whoever controls the mailbox can usually reset the password
too, so a code sent to the same mailbox adds little. Offer it as a fallback beside an
authenticator app or text messages, not as a user's only method.

**Someone who knows a user's password can use up their sends.** Each password submit sends a
code, so they can reach the send limit and block emailed or texted codes for up to an hour.
The user can still log in with an authenticator app or a recovery code.

**A broken sender locks out a user who has only that method.** If the mail server or Twilio
stops working, a user whose only method is email or SMS cannot get a code. The method is
still asked for, because quietly dropping it would leave the account protected by a password
alone. The user can log in with a recovery code, or an administrator can call
`resetUser( user )`. The module logs every failed send.

**The stored code does not protect against a database leak.** Only the SHA-256 hash of a code
is stored. With a million possible codes, someone who can read the database can quickly work
out the code from its hash. They would also need the user's password, and the code stops
working within minutes or once it is used. An authenticator secret, by contrast, is encrypted.

**Destinations are stored as plain text**, because they are needed to send. They are masked
whenever they are shown.

**A changed account email does not change the 2FA email.** The address used for codes is the
one confirmed at set-up. To change it, call `beginReplacement()` with the new address (see
[Changing a number, address or authenticator](enrolment-screens.md#changing-a-number-address-or-authenticator)).
