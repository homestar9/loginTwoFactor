/**
 * TwoFactorProvider (stub, replaced in build step 7)
 */
component {

    array function getMethods( required any user, required struct context ) {
        return [];
    }

    boolean function sendCode( required any user, required string methodId ) {
        return false;
    }

    boolean function verifyCode( required any user, required string methodId, required string code ) {
        return false;
    }

}
