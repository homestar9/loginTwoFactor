/**
 * A bare set-up page for trying the module by hand with a real authenticator app.
 *
 * This is what a host's "Security" screen does, reduced to the essentials. It always acts
 * on the harness user twofactor@domain.com (password: twoFactorPassword). The harness keeps
 * everything in memory, so a server restart clears it.
 */
component {

    property name="twoFactor"   inject="TwoFactorService@loginTwoFactor";
    property name="userService" inject="UserService";

    /**
     * index
     * Shows the user's status and whatever the last action produced.
     *
     * @event The request context.
     * @rc    The request collection.
     * @prc   The private request collection.
     */
    function index( event, rc, prc ) {
        prc.user    = harnessUser();
        prc.status  = twoFactor.getStatus( prc.user );
        prc.flash   = flash.get( "enrol", {} );
        // The unfinished set-up lives in the session, never in a form field or URL.
        prc.started = {};
        if ( prc.status.methods.totp.pending && session.keyExists( "enrolStarted" ) ) {
            prc.started = session.enrolStarted;
        }
        event.setView( "enrol/index" );
    }

    /**
     * begin
     * Starts set-up and keeps the secret in the session for the set-up page.
     *
     * @event The request context.
     * @rc    The request collection.
     * @prc   The private request collection.
     */
    function begin( event, rc, prc ) {
        var started          = twoFactor.beginEnrolment( harnessUser(), "totp" );
        session.enrolStarted = { "secret" : started.secret, "otpAuthUri" : started.otpAuthUri };
        relocate( "enrol" );
    }

    /**
     * confirm
     * Checks the code from the app and, when it is right, shows the recovery codes.
     *
     * @event The request context.
     * @rc    The request collection.
     * @prc   The private request collection.
     */
    function confirm( event, rc, prc ) {
        var result = twoFactor.confirmEnrolment( harnessUser(), "totp", event.getValue( "code", "" ) );
        if ( result.confirmed ) {
            structDelete( session, "enrolStarted" );
            flash.put( "enrol", { "recoveryCodes" : result.recoveryCodes } );
        } else {
            flash.put( "enrol", { "error" : "That code was not accepted. Check the app and try again." } );
        }
        relocate( "enrol" );
    }

    /**
     * reset
     * Removes all two-factor data for the harness user.
     *
     * @event The request context.
     * @rc    The request collection.
     * @prc   The private request collection.
     */
    function reset( event, rc, prc ) {
        twoFactor.resetUser( harnessUser() );
        structDelete( session, "enrolStarted" );
        relocate( "enrol" );
    }

    /**
     * harnessUser
     * The one user this page works on.
     */
    private any function harnessUser() {
        return userService.retrieveUserByUsername( "twofactor@domain.com" );
    }

}
