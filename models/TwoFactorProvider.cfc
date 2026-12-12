/**
 * TwoFactorProvider
 *
 * The component the `cblogin` module talks to. Set it in the host's `cblogin` settings:
 *
 *     moduleSettings.cblogin.twoFactor.provider = "TwoFactorProvider@loginTwoFactor"
 *
 * It has the three methods of `cblogin.interfaces.ITwoFactorProvider`, and the one of
 * `cblogin.interfaces.ITwoFactorEnrolment`, with the same signatures, but does not declare `implements`: `cblogin` only calls the methods, and
 * leaving the declaration out lets this module load in an application without `cblogin`.
 *
 * It is deliberately thin. The rules (lockout, single use, send limit, key rotation) live
 * in TwoFactorService.
 *
 * `cblogin` refuses the login when a provider throws, so nothing here throws for an ordinary
 * case such as a user without two-factor. It throws only when a code cannot be checked at
 * all (the storage is down, or a stored secret cannot be decrypted), and refusing the
 * login is then the right outcome.
 */
component singleton accessors="true" {

    property name="service" inject="TwoFactorService@loginTwoFactor";

    /**
     * getMethods
     *
     * Returns the methods this user can use right now, best first, recovery codes last.
     * An empty array means the user has not set up two-factor and logs in as before.
     *
     * A user with no method whom the `enrolmentPolicy` requires to set up gets one method
     * instead: "email-proof", a code emailed to the account's own address. See
     * TwoFactorService.getProofMethod().
     *
     * A person who only knows the password can see these labels, so an email address or
     * phone number appears only masked ("Text message to **** 42", with bullets).
     *
     * @user    The user who passed the first step (the host's user object).
     * @context How the user got this far, for example `{ via : "password" }`. Not used yet.
     */
    array function getMethods( required any user, required struct context ) {
        var methods = [];

        for ( var active in variables.service.getActiveMethods( arguments.user ) ) {
            var methodId = active.id;
            if ( methodId == "totp" ) {
                methods.append( {
                    "id"        : "totp",
                    "label"     : "Authenticator app",
                    "prompt"    : "Enter the 6-digit code from your authenticator app.",
                    "delivered" : false,
                    "numeric"   : true
                } );
            } else if ( methodId == "sms" ) {
                methods.append( {
                    "id"        : "sms",
                    "label"     : "Text message to #active.destination#",
                    "prompt"    : "Enter the 6-digit code we texted to #active.destination#.",
                    "delivered" : true,
                    "numeric"   : true
                } );
            } else if ( methodId == "email" ) {
                methods.append( {
                    "id"        : "email",
                    "label"     : "Email to #active.destination#",
                    "prompt"    : "Enter the 6-digit code we emailed to #active.destination#.",
                    "delivered" : true,
                    "numeric"   : true
                } );
            } else if ( methodId == "recovery" ) {
                methods.append( {
                    "id"        : "recovery",
                    "label"     : "Recovery code",
                    "prompt"    : "Enter one of your recovery codes. Each code works once.",
                    "delivered" : false,
                    "numeric"   : false
                } );
            }
        }

        // A user who must set up 2FA at login first proves they can read the account's mailbox.
        if ( methods.isEmpty() ) {
            var proof = variables.service.getProofMethod( arguments.user );
            if ( !proof.isEmpty() ) {
                var address = len( proof.destination ) ? proof.destination : "your account's email address";
                methods.append( {
                    "id"        : proof.id,
                    "label"     : "Email to #address#",
                    "prompt"    : "To confirm it's you, enter the 6-digit code we emailed to #address#.",
                    "delivered" : true,
                    "numeric"   : true
                } );
            }
        }

        return methods;
    }

    /**
     * requiresEnrolment
     *
     * For cblogin's required set-up at login (`cblogin.interfaces.ITwoFactorEnrolment`).
     * True when this user must set up a method before the login ends. Throws when the
     * answer cannot be trusted. See TwoFactorService.requiresEnrolment().
     *
     * @user    The user who passed the first step (the host's user object).
     * @context How the user got this far. The answer is the same for every way in.
     */
    boolean function requiresEnrolment( required any user, required struct context ) {
        return variables.service.requiresEnrolment( arguments.user );
    }

    /**
     * sendCode
     *
     * Sends a new code for a delivered method ("sms" or "email"). Returns false when the
     * user has reached the send limit, is locked out, or the message could not be sent.
     * See TwoFactorService.sendCode().
     *
     * @user     The user to send the code to.
     * @methodId The method to send with.
     */
    boolean function sendCode( required any user, required string methodId ) {
        return variables.service.sendCode( arguments.user, arguments.methodId );
    }

    /**
     * verifyCode
     *
     * Returns true only when the code is correct for this user and method, has not been
     * used before, and the user is not locked out. See TwoFactorService.verifyCode().
     *
     * @user     The user being verified.
     * @methodId The `id` of one of the methods getMethods() returned.
     * @code     The submitted code.
     */
    boolean function verifyCode( required any user, required string methodId, required string code ) {
        return variables.service.verifyCode( arguments.user, arguments.methodId, arguments.code );
    }

}
