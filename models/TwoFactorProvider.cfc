/**
 * TwoFactorProvider
 *
 * The component the `cblogin` module talks to. Set it in the host's `cblogin` settings:
 *
 *     moduleSettings.cblogin.twoFactor.provider = "TwoFactorProvider@loginTwoFactor"
 *
 * It has the three methods of `cblogin.interfaces.ITwoFactorProvider`, the one of
 * `cblogin.interfaces.ITwoFactorEnrolment` and the three of
 * `cblogin.interfaces.ITwoFactorEnrolmentSteps`, with the same signatures, but does not
 * declare `implements`: `cblogin` only calls the methods, and leaving the declaration out
 * lets this module load in an application without `cblogin`.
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
     * getEnrolmentMethods
     *
     * For cblogin's set-up page (`cblogin.interfaces.ITwoFactorEnrolmentSteps`). The methods
     * this user may set up now, best first, as `{ id, label, description, destination,
     * recommended }`. The authenticator app comes first and is the one recommended.
     * `destination` is "phone" for "sms" (the page asks for a number first), "email" for
     * "email" (nothing is asked: the code always goes to the account's own address) and ""
     * for "totp".
     *
     * When the user skipped the emailed proof, because emailed codes are the only set-up on
     * offer, only "email" is listed. See TwoFactorService.getSetUpMethodIds().
     *
     * @user    The user setting up two-factor (the host's user object).
     * @context How the user got this far. The answer is the same for every way in.
     */
    array function getEnrolmentMethods( required any user, required struct context ) {
        var methods = [];

        for ( var methodId in variables.service.getSetUpMethodIds() ) {
            if ( methodId == "totp" ) {
                methods.append( {
                    "id"          : "totp",
                    "label"       : "Authenticator app",
                    "description" : "Get codes from an app on your phone, such as Google Authenticator or Microsoft Authenticator. Works without signal.",
                    "destination" : "",
                    "recommended" : true
                } );
            } else if ( methodId == "sms" ) {
                methods.append( {
                    "id"          : "sms",
                    "label"       : "Text message",
                    "description" : "We text a code to your phone each time you log in.",
                    "destination" : "phone",
                    "recommended" : false
                } );
            } else if ( methodId == "email" ) {
                methods.append( {
                    "id"          : "email",
                    "label"       : "Email",
                    "description" : "We email a code to your account's email address each time you log in.",
                    "destination" : "email",
                    "recommended" : false
                } );
            }
        }

        return methods;
    }

    /**
     * startEnrolment
     *
     * For cblogin's set-up page. Starts setting up one method and returns what the page shows:
     *
     *  - "totp": `{ kind : "scan", methodId, title, prompt, secret, otpAuthUri, numeric,
     *    canResend : false, sent : false, destination : "" }`. Show `otpAuthUri` as a QR code
     *    and `secret` as text, then ask for a code.
     *  - "sms" and "email": `{ kind : "code", methodId, title, prompt, destination, sent,
     *    canResend : true, numeric, secret : "", otpAuthUri : "" }`, with a code sent and
     *    `destination` masked. `sent` is false when the code could not be sent (for example
     *    at the send limit). Calling this again sends a new code.
     *
     * "email" goes only to the account's own address (TwoFactorService.getAccountAddress())
     * and ignores `destination`. "sms" takes the typed phone number in `destination`.
     *
     * Throws what TwoFactorService.beginEnrolment() throws. `loginTwoFactor.InvalidDestination`
     * carries a message the user can be shown.
     *
     * @user        The user setting up two-factor.
     * @methodId    The `id` of one of the methods getEnrolmentMethods() returned.
     * @destination "sms" only: the phone number as typed. Ignored for the others.
     */
    struct function startEnrolment( required any user, required string methodId, string destination = "" ) {
        if ( arguments.methodId == "totp" ) {
            var scan = variables.service.beginEnrolment( user = arguments.user, methodId = "totp" );
            return {
                "kind"        : "scan",
                "methodId"    : "totp",
                "title"       : "Set up an authenticator app",
                "prompt"      : "Scan the QR code with your authenticator app, or type the key into it by hand. Then enter the 6-digit code the app shows.",
                "secret"      : scan.secret,
                "otpAuthUri"  : scan.otpAuthUri,
                "numeric"     : true,
                "canResend"   : false,
                "sent"        : false,
                "destination" : ""
            };
        }

        // An emailed code goes only to the account's own address, never to a typed one.
        var sendTo  = arguments.methodId == "email" ? variables.service.getAccountAddress( arguments.user ) : arguments.destination;
        var started = variables.service.beginEnrolment( user = arguments.user, methodId = arguments.methodId, destination = sendTo );
        var isEmail = arguments.methodId == "email";
        var how     = isEmail ? "emailed" : "texted";

        return {
            "kind"        : "code",
            "methodId"    : started.methodId,
            "title"       : isEmail ? "Set up email codes" : "Set up text message codes",
            "prompt"      : "Enter the 6-digit code we #how# to #started.destination#.",
            "destination" : started.destination,
            "sent"        : started.sent,
            "canResend"   : true,
            "numeric"     : true,
            "secret"      : "",
            "otpAuthUri"  : ""
        };
    }

    /**
     * confirmEnrolment
     *
     * For cblogin's set-up page. Finishes setting up a method with the code the user typed,
     * and returns `{ confirmed, message, recoveryCodes }`. `message` is "" on success and
     * otherwise a short reason the user can be shown (a wrong or expired code, a lockout,
     * nothing to confirm). `recoveryCodes` holds new recovery codes only when this is the
     * user's first confirmed method: show them now, they cannot be fetched again. See
     * TwoFactorService.confirmEnrolment().
     *
     * @user     The user setting up two-factor.
     * @methodId The method being set up.
     * @code     The code the user typed.
     */
    struct function confirmEnrolment( required any user, required string methodId, required string code ) {
        var result = variables.service.confirmEnrolment( arguments.user, arguments.methodId, arguments.code );
        var answer = {
            "confirmed"     : result.confirmed,
            "message"       : "",
            "recoveryCodes" : result.recoveryCodes
        };

        if ( result.confirmed ) {
            return answer;
        }

        var method = variables.service.getStatus( arguments.user ).methods[ arguments.methodId ];
        if ( variables.service.isLocked( arguments.user ) ) {
            answer.message = "Too many wrong codes. Wait a few minutes, then try again.";
        } else if ( method.confirmed ) {
            answer.message = "This method is already set up.";
        } else if ( !method.pending ) {
            answer.message = "There is nothing to confirm. Start setting up again.";
        } else {
            answer.message = "That code is wrong or has expired. Check it and try again.";
        }
        return answer;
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
