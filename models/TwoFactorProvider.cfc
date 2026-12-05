/**
 * TwoFactorProvider
 *
 * The component the `login` module talks to. Set it in the host's login settings:
 *
 *     login.twoFactor.provider = "TwoFactorProvider@loginTwoFactor"
 *
 * It has the three methods of `login.interfaces.ITwoFactorProvider`, with the same
 * signatures, but does not declare `implements`: `login` only calls the methods, and
 * leaving the declaration out lets this module load in an application without `login`.
 *
 * It is deliberately thin. The rules (lockout, single use, key rotation) live in
 * TwoFactorService.
 *
 * `login` refuses the login when a provider throws, so nothing here throws for an ordinary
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
     * The labels contain nothing personal, so there is nothing to mask: a person who only
     * knows the password learns which kinds of method the user has, and no more.
     *
     * @user    The user who passed the first step (the host's user object).
     * @context How the user got this far, for example `{ via : "password" }`. Not used yet.
     */
    array function getMethods( required any user, required struct context ) {
        var methods = [];

        for ( var methodId in variables.service.getActiveMethodIds( arguments.user ) ) {
            if ( methodId == "totp" ) {
                methods.append( {
                    "id"        : "totp",
                    "label"     : "Authenticator app",
                    "prompt"    : "Enter the 6-digit code from your authenticator app.",
                    "delivered" : false,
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

        return methods;
    }

    /**
     * sendCode
     *
     * Always false: no method in this version sends a code. `login` only calls this for a
     * method marked `delivered`, and none is.
     *
     * @user     The user to send the code to.
     * @methodId The method to send with.
     */
    boolean function sendCode( required any user, required string methodId ) {
        return false;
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
