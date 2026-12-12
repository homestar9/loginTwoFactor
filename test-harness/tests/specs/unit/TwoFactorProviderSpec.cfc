/**
 * TwoFactorProvider: what login sees.
 */
component extends="tests.resources.BaseSpec" {

    function run() {

        describe( "TwoFactorProvider", function() {

            beforeEach( function() {
                clock    = { now : T0 };
                storage  = new loginTwoFactor.models.storage.MemoryTwoFactorStorage();
                service  = buildService( storage, clock );
                provider = new loginTwoFactor.models.TwoFactorProvider();
                provider.setService( service );
                user     = harnessUser();
                context  = { "via" : "password" };
            } );

            it( "is the WireBox name hosts are told to use", function() {
                var shipped = getInstance( "TwoFactorProvider@loginTwoFactor" );

                expect( getMetadata( shipped ).name ).toInclude( "models.TwoFactorProvider" );
                expect( shipped.sendCode( harnessUser( "admin@domain.com" ), "totp" ) ).toBeFalse();
                expect( shipped.getMethods( harnessUser( "admin@domain.com" ), context ) ).toBeEmpty();
            } );

            it( "returns no methods, and stores nothing, for a user without two-factor", function() {
                expect( provider.getMethods( user, context ) ).toBeEmpty();
                expect( provider.verifyCode( user, "totp", "123456" ) ).toBeFalse();
                expect( storage.getUser( "3" ) ).toBeEmpty();
            } );

            it( "returns no methods while set-up is unfinished", function() {
                service.beginEnrolment( user, "totp" );

                expect( provider.getMethods( user, context ) ).toBeEmpty();
            } );

            it( "offers the authenticator first and recovery codes last", function() {
                enrol( service, user, clock );

                var methods = provider.getMethods( user, context );

                expect( methods.len() ).toBe( 2 );
                expect( methods[ 1 ].id ).toBe( "totp" );
                expect( methods[ 1 ].label ).toBe( "Authenticator app" );
                expect( methods[ 1 ].numeric ).toBeTrue();
                expect( methods[ 1 ].delivered ).toBeFalse();
                expect( methods[ 2 ].id ).toBe( "recovery" );
                expect( methods[ 2 ].numeric ).toBeFalse( "login would strip the hyphens and show a number pad" );
                expect( methods[ 2 ].delivered ).toBeFalse();
            } );

            it( "puts nothing personal in a label or prompt", function() {
                enrol( service, user, clock );

                var text = serializeJSON( provider.getMethods( user, context ) );

                expect( text ).notToInclude( "twofactor" );
                expect( text ).notToInclude( "domain.com" );
            } );

            it( "never sends a code for a method that is not delivered", function() {
                enrol( service, user, clock );

                expect( provider.sendCode( user, "totp" ) ).toBeFalse();
                expect( provider.sendCode( user, "recovery" ) ).toBeFalse();
            } );

            it( "offers a text message and an email as delivered methods, with the destination masked", function() {
                var sender = enableSentMethods( service );
                enrolSent( service, user, clock, "sms", "+14155550142" );
                service.beginEnrolment( user = user, methodId = "email", destination = "twofactor@domain.com" );
                service.confirmEnrolment( user, "email", sender.lastCode() );

                var methods = provider.getMethods( user, context );
                var bullet  = chr( 8226 );

                expect( methods.len() ).toBe( 3 );
                expect( methods[ 1 ].id ).toBe( "sms" );
                expect( methods[ 1 ].label ).toBe( "Text message to #repeatString( bullet, 4 )# 42" );
                expect( methods[ 1 ].prompt ).toInclude( "#repeatString( bullet, 4 )# 42" );
                expect( methods[ 1 ].delivered ).toBeTrue();
                expect( methods[ 1 ].numeric ).toBeTrue();
                expect( methods[ 2 ].id ).toBe( "email" );
                expect( methods[ 2 ].label ).toBe( "Email to t#repeatString( bullet, 3 )#@domain.com" );
                expect( methods[ 2 ].delivered ).toBeTrue();
                expect( methods[ 3 ].id ).toBe( "recovery" );

                var text = serializeJSON( methods );
                expect( text ).notToInclude( "4155550142" );
                expect( text ).notToInclude( "twofactor@" );
            } );

            it( "sends a code for a delivered method, and the code logs in", function() {
                var sender = enableSentMethods( service );
                enrolSent( service, user, clock );
                sender.reset();

                expect( provider.sendCode( user, "sms" ) ).toBeTrue();
                expect( provider.verifyCode( user, "sms", sender.lastCode() ) ).toBeTrue();
            } );

            it( "accepts a correct code and refuses a wrong one", function() {
                var enrolled = enrol( service, user, clock );

                expect( provider.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                expect( provider.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                expect( provider.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeTrue();
            } );

            it( "refuses a FRESH correct code while the user is locked, and accepts the same kind of code when not", function() {
                var enrolled = enrol( service, user, clock );

                // Not locked: a fresh code is accepted. This proves the code below is refused
                // because of the lock, not because it was wrong or already used.
                expect( provider.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();

                clock.now += 30;
                for ( var i = 1; i <= 5; i++ ) {
                    provider.verifyCode( user, "totp", "wrong-#i#" );
                }

                expect( provider.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
            } );

            it( "still lists the methods, and throws on the code, when the encryption key is gone", function() {
                var enrolled = enrol( service, user, clock );
                service.setCipher( new loginTwoFactor.models.SecretCipher().configure( KEY_B ) );

                // login refuses a login when the provider throws. Returning [] here would
                // let the user in with a password alone.
                expect( provider.getMethods( user, context ).len() ).toBe( 2 );
                expect( function() {
                    provider.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) );
                } ).toThrow( "loginTwoFactor.EncryptionKeyProblem" );
            } );

            it( "offers a user who must set up first only the emailed proof, masked, as a delivered method", function() {
                enableSentMethods( service );
                service.getSettings().enrolmentPolicy = "TestEnrolmentPolicy";
                getInstance( "TestEnrolmentPolicy" ).reset().mustEnrolUsernames = [ "enrol@domain.com" ];

                try {
                    var methods = provider.getMethods( harnessUser( "enrol@domain.com" ), context );

                    expect( methods.len() ).toBe( 1 );
                    expect( methods[ 1 ].id ).toBe( "email-proof" );
                    expect( methods[ 1 ].delivered ).toBeTrue();
                    expect( methods[ 1 ].numeric ).toBeTrue();
                    expect( serializeJSON( methods ) ).notToInclude( "enrol@" );
                    expect( provider.requiresEnrolment( harnessUser( "enrol@domain.com" ), { "via" : "sso" } ) ).toBeTrue();
                } finally {
                    getInstance( "TestEnrolmentPolicy" ).reset();
                }
            } );

        } );

    }

}
