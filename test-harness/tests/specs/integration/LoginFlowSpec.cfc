/**
 * The whole second login step, through the `cblogin` module's real handlers: password form,
 * code page, code, logged in. `cblogin` is configured with this module's provider
 * (CompliantProvider in the harness) and the application's own TwoFactorService.
 *
 * The clock is real here. An authenticator code works once, and enrolment uses the code
 * for the current 30-second step, so the specs log in with the code for the NEXT step,
 * which the one-step allowance for clock drift accepts.
 *
 * Emailed codes go through the shipped MailSender into cbmailservices' memory mailer, and
 * are read back with lastEmailedCode().
 */
component extends="tests.resources.BaseSpec" appMapping="root" {

    function beforeAll() {
        super.beforeAll();
        setup();
    }

    /**
     * submitPassword
     * Posts a user's correct password to the login form, then starts a fresh request.
     *
     * @emailAddress The user's email address.
     * @password     The user's password.
     */
    private any function submitPassword( string emailAddress = "twofactor@domain.com", string password = "twoFactorPassword" ) {
        var event = post( route = "/login/", params = { username : arguments.emailAddress, password : arguments.password } );
        setup();
        return event;
    }

    /**
     * nextCode
     * The authenticator code for the next 30-second step.
     */
    private string function nextCode() {
        return codeAt( variables.enrolled.secret, variables.twoFactor.getEpochSeconds() + 30 );
    }

    function run() {

        describe( "Logging in through cblogin", function() {

            beforeEach( function() {
                auth      = getInstance( "authenticationService@cbauth" );
                login     = getInstance( "LoginService@cblogin" );
                twoFactor = getInstance( "TwoFactorService@loginTwoFactor" );
                user      = harnessUser();

                // Session state survives between specs, so clear it by hand. Purging, not
                // resetUser(), so no send count is carried from one spec to the next.
                auth.logout();
                login.clearPendingTwoFactor();
                purgeFromAppStorage( user );
                purgeFromAppStorage( harnessUser( "admin@domain.com" ) );
                setup();
            } );

            afterEach( function() {
                getInstance( "authenticationService@cbauth" ).logout();
                getInstance( "LoginService@cblogin" ).clearPendingTwoFactor();
                purgeFromAppStorage( harnessUser() );
            } );

            it( "lets a user without two-factor in with a password alone", function() {
                submitPassword( "admin@domain.com", "adminPassword" );

                expect( auth.isLoggedIn() ).toBeTrue();
                expect( login.getPendingTwoFactor() ).toBeEmpty();
            } );

            it( "lets a user whose set-up is unfinished in with a password alone", function() {
                twoFactor.beginEnrolment( user, "totp" );

                submitPassword();

                expect( auth.isLoggedIn() ).toBeTrue();
            } );

            describe( "for a user who has set up an authenticator", function() {

                beforeEach( function() {
                    var started = twoFactor.beginEnrolment( user, "totp" );
                    var result  = twoFactor.confirmEnrolment( user, "totp", codeAt( started.secret, twoFactor.getEpochSeconds() ) );
                    enrolled    = { secret : started.secret, recoveryCodes : result.recoveryCodes };
                    expect( result.confirmed ).toBeTrue();
                } );

                it( "does NOT log the user in on the password alone, and sends them to the code page", function() {
                    var event = submitPassword();

                    expect( auth.isLoggedIn() ).toBeFalse();
                    expect( event.getValue( "relocate_event", "" ) ).toInclude( "two-factor" );
                    expect( login.getPendingTwoFactor() ).notToBeEmpty();
                } );

                it( "shows the authenticator prompt and offers the recovery code method", function() {
                    submitPassword();

                    var html = get( route = "/login/two-factor/", renderResults = true ).getRenderedContent();

                    expect( html ).toInclude( "Enter the 6-digit code from your authenticator app." );
                    expect( html ).toInclude( "Recovery code" );
                    expect( html ).notToInclude( enrolled.secret );
                    expect( auth.isLoggedIn() ).toBeFalse();
                } );

                it( "logs the user in with the right code", function() {
                    submitPassword();

                    post( route = "/login/two-factor/", params = { code : nextCode() } );

                    expect( auth.isLoggedIn() ).toBeTrue();
                    expect( auth.getUserId() ).toBe( 3 );
                    expect( login.getPendingTwoFactor() ).toBeEmpty();
                } );

                it( "accepts the code typed with a space", function() {
                    submitPassword();
                    var code = nextCode();

                    post( route = "/login/two-factor/", params = { code : left( code, 3 ) & " " & right( code, 3 ) } );

                    expect( auth.isLoggedIn() ).toBeTrue();
                } );

                it( "refuses a wrong code and keeps the user on the code page", function() {
                    submitPassword();

                    var event = post( route = "/login/two-factor/", params = { code : wrongCodeAt( enrolled.secret, twoFactor.getEpochSeconds() ) } );

                    expect( auth.isLoggedIn() ).toBeFalse();
                    expect( login.getPendingTwoFactor() ).notToBeEmpty();
                    expect( event.getValue( "relocate_event", "" ) ).toBe( "" );
                } );

                it( "refuses a code that was already used for a login", function() {
                    var code = nextCode();

                    submitPassword();
                    post( route = "/login/two-factor/", params = { code : code } );
                    expect( auth.isLoggedIn() ).toBeTrue();

                    auth.logout();
                    setup();
                    submitPassword();
                    post( route = "/login/two-factor/", params = { code : code } );

                    expect( auth.isLoggedIn() ).toBeFalse();
                } );

                it( "locks the user out after five wrong codes, even for the right code", function() {
                    submitPassword();

                    for ( var i = 1; i <= 5; i++ ) {
                        post( route = "/login/two-factor/", params = { code : wrongCodeAt( enrolled.secret, twoFactor.getEpochSeconds() ) } );
                        setup();
                    }

                    post( route = "/login/two-factor/", params = { code : nextCode() } );

                    expect( auth.isLoggedIn() ).toBeFalse();
                    expect( twoFactor.getStatus( user ).locked ).toBeTrue();
                } );

                it( "logs the user in with a recovery code, once", function() {
                    submitPassword();
                    post( route = "/login/two-factor/send/", params = { methodId : "recovery" } );
                    setup();

                    var html = get( route = "/login/two-factor/", renderResults = true ).getRenderedContent();
                    expect( html ).toInclude( "Enter one of your recovery codes." );
                    setup();

                    post( route = "/login/two-factor/", params = { code : enrolled.recoveryCodes[ 1 ] } );

                    expect( auth.isLoggedIn() ).toBeTrue();
                    expect( twoFactor.getStatus( user ).recoveryCodesRemaining ).toBe( 9 );

                    auth.logout();
                    setup();
                    submitPassword();
                    post( route = "/login/two-factor/send/", params = { methodId : "recovery" } );
                    setup();
                    post( route = "/login/two-factor/", params = { code : enrolled.recoveryCodes[ 1 ] } );

                    expect( auth.isLoggedIn() ).toBeFalse();
                } );

                it( "refuses the login, and does not skip the code, when the encryption key is gone", function() {
                    var cipher = getInstance( "SecretCipher@loginTwoFactor" );
                    cipher.configure( KEY_B );

                    try {
                        var event = submitPassword();
                        expect( auth.isLoggedIn() ).toBeFalse( "a broken key must never turn two-factor off" );
                        expect( event.getValue( "relocate_event", "" ) ).toInclude( "two-factor" );

                        post( route = "/login/two-factor/", params = { code : nextCode() } );
                        expect( auth.isLoggedIn() ).toBeFalse();
                        expect( twoFactor.getStatus( user ).locked ).toBeFalse();
                    } finally {
                        cipher.configure( KEY_A );
                    }

                    // With the key back, the same user gets in.
                    setup();
                    submitPassword();
                    post( route = "/login/two-factor/", params = { code : nextCode() } );
                    expect( auth.isLoggedIn() ).toBeTrue();
                } );

            } );

            // Email goes through the shipped MailSender into cbmailservices' memory mailer.
            describe( "for a user who has set up emailed codes", function() {

                beforeEach( function() {
                    transit = getInstance( "MailService@cbmailservices" ).getDefaultMailer().transit.reset();

                    var started = twoFactor.beginEnrolment( user = user, methodId = "email", destination = "twofactor@domain.com" );
                    expect( started.sent ).toBeTrue();
                    var result = twoFactor.confirmEnrolment( user, "email", lastEmailedCode() );
                    expect( result.confirmed ).toBeTrue();
                    transit.reset();
                } );

                it( "emails a code when the password is right, and the code logs the user in", function() {
                    submitPassword();

                    expect( auth.isLoggedIn() ).toBeFalse();
                    var code = lastEmailedCode();
                    expect( code ).notToBe( "", "the password step should have emailed a code" );

                    var html = get( route = "/login/two-factor/", renderResults = true ).getRenderedContent();
                    expect( html ).toInclude( "Enter the 6-digit code we emailed to t" );
                    expect( html ).notToInclude( "twofactor@domain.com" );
                    setup();

                    post( route = "/login/two-factor/", params = { code : code } );

                    expect( auth.isLoggedIn() ).toBeTrue();
                    expect( auth.getUserId() ).toBe( 3 );
                } );

                it( "refuses the emailed code a second time", function() {
                    submitPassword();
                    var code = lastEmailedCode();
                    post( route = "/login/two-factor/", params = { code : code } );
                    expect( auth.isLoggedIn() ).toBeTrue();

                    auth.logout();
                    setup();
                    login.clearPendingTwoFactor();
                    // A second password submit emails a new code; the old one must not work.
                    submitPassword();
                    if ( lastEmailedCode() != code ) {
                        post( route = "/login/two-factor/", params = { code : code } );
                        expect( auth.isLoggedIn() ).toBeFalse();
                    }
                } );

                it( "stops sending once the send limit is reached, and the code page says so", function() {
                    // Set-up sent 1 and the password step sends 1, so 3 resends of the 5 are left.
                    submitPassword();
                    for ( var i = 1; i <= 3; i++ ) {
                        post( route = "/login/two-factor/send/", params = { methodId : "email" } );
                        setup();
                        expect( login.getPendingTwoFactor().sendFailed ).toBeFalse( "resend #i#" );
                    }

                    post( route = "/login/two-factor/send/", params = { methodId : "email" } );
                    setup();

                    expect( login.getPendingTwoFactor().sendFailed ).toBeTrue();
                    var html = get( route = "/login/two-factor/", renderResults = true ).getRenderedContent();
                    expect( html ).toInclude( "We could not send a code." );
                    expect( auth.isLoggedIn() ).toBeFalse();
                } );

            } );

        } );

    }

}
