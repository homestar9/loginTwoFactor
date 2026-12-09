/**
 * A bare set-up page for trying the module by hand: with a real authenticator app, or with
 * emailed and texted codes, which the harness never really sends. They are shown in the
 * "Harness outbox" on the page instead.
 *
 * This is what a host's "Security" screen does, reduced to the essentials. It always acts
 * on the harness user twofactor@domain.com (password: twoFactorPassword). The harness keeps
 * everything in memory, so a server restart clears it.
 */
component {

    property name="twoFactor"   inject="TwoFactorService@loginTwoFactor";
    property name="userService" inject="UserService";
    property name="mailService" inject="MailService@cbmailservices";
    property name="textSender"  inject="CapturingSender";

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
        if ( session.keyExists( "enrolStarted" ) && prc.status.methods[ session.enrolStarted.methodId ].pending ) {
            prc.started = session.enrolStarted;
        }
        prc.outbox = outbox();
        event.setView( "enrol/index" );
    }

    /**
     * begin
     * Starts set-up and keeps what the set-up page needs in the session.
     *
     * @event The request context.
     * @rc    The request collection.
     * @prc   The private request collection.
     */
    function begin( event, rc, prc ) {
        var methodId = event.getValue( "methodId", "totp" );
        var started  = {};

        try {
            if ( methodId == "totp" ) {
                started              = twoFactor.beginEnrolment( harnessUser(), "totp" );
                session.enrolStarted = { "methodId" : "totp", "secret" : started.secret, "otpAuthUri" : started.otpAuthUri };
            } else {
                started = twoFactor.beginEnrolment(
                    user        = harnessUser(),
                    methodId    = methodId,
                    destination = event.getValue( "destination", "" )
                );
                session.enrolStarted = { "methodId" : methodId, "destination" : started.destination, "sent" : started.sent };
            }
        } catch ( any e ) {
            if ( e.type != "loginTwoFactor.InvalidDestination" ) {
                rethrow;
            }
            flash.put( "enrol", { "error" : e.message } );
        }

        relocate( "enrol" );
    }

    /**
     * confirm
     * Checks the code and, when it is right, shows the recovery codes.
     *
     * @event The request context.
     * @rc    The request collection.
     * @prc   The private request collection.
     */
    function confirm( event, rc, prc ) {
        var methodId = session.keyExists( "enrolStarted" ) ? session.enrolStarted.methodId : "totp";
        var result   = twoFactor.confirmEnrolment( harnessUser(), methodId, event.getValue( "code", "" ) );
        if ( result.confirmed ) {
            structDelete( session, "enrolStarted" );
            flash.put( "enrol", { "recoveryCodes" : result.recoveryCodes } );
        } else {
            flash.put( "enrol", { "error" : "That code was not accepted. Check it and try again." } );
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

    /**
     * outbox
     * Every code "sent" since the server started, newest first: texts from CapturingSender
     * and emails from cbmailservices' memory mailer.
     */
    private array function outbox() {
        var items = [];
        for ( var text in textSender.sends ) {
            items.prepend( { "via" : "text to #text.destination#", "code" : text.code } );
        }
        mailService.getDefaultMailer().transit.hasMessage( function( mail ) {
            var match = reMatch( "[0-9]{6}", reReplace( mail.body, "<[^>]*>", " ", "all" ) );
            items.prepend( { "via" : "email to #mail.to#", "code" : match.len() ? match[ 1 ] : "" } );
            return false;
        } );
        return items;
    }

}
