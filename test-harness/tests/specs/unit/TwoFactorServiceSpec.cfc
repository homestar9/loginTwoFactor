/**
 * TwoFactorService, against memory storage. SqlTwoFactorServiceSpec runs the same specs
 * against the database.
 */
component extends="tests.resources.BaseSpec" {

    /**
     * buildStorage
     * Returns the storage the service under test keeps its data in.
     */
    private any function buildStorage() {
        return new loginTwoFactor.models.storage.MemoryTwoFactorStorage();
    }

    /**
     * forgetHarnessUsers
     * Removes anything stored for the harness users, so every spec starts and ends clean
     * whether or not the storage is rolled back.
     */
    private void function forgetHarnessUsers() {
        var ids = [ "1", "3", "4", "0b6d7c1e-52f4-4a57-9d0e-6f1d2c3b4a59" ];
        for ( var id in ids ) {
            storage.deleteUser( id );
        }
        // deleteUser() keeps the user row and its send count. Specs start without it.
        if ( usesDatabase() ) {
            queryExecute(
                "DELETE FROM twoFactorUser WHERE userId IN ( :ids )",
                { ids : { value : ids.toList(), cfsqltype : "varchar", list : true } }
            );
        }
    }

    function run() {

        describe( "TwoFactorService", function() {

            beforeEach( function() {
                clock   = { now : T0 };
                storage = buildStorage();
                service = buildService( storage, clock );
                user    = harnessUser();
                spy     = enrolmentSpy();
                forgetHarnessUsers();
            } );

            afterEach( function() {
                forgetHarnessUsers();
            } );

            describe( "setting up an authenticator", function() {

                it( "reports a user with nothing set up", function() {
                    var status = service.getStatus( user );

                    expect( status.enabled ).toBeFalse();
                    expect( status.methods.totp.confirmed ).toBeFalse();
                    expect( status.methods.totp.pending ).toBeFalse();
                    expect( status.recoveryCodesRemaining ).toBe( 0 );
                    expect( status.locked ).toBeFalse();
                    expect( service.getActiveMethodIds( user ) ).toBeEmpty();
                } );

                it( "returns a secret and an otpauth address, and changes nothing at login yet", function() {
                    var started = service.beginEnrolment( user, "totp" );

                    expect( reFind( "^[A-Z2-7]{32}$", started.secret ) ).toBe( 1 );
                    expect( started.otpAuthUri ).toInclude( "otpauth://totp/loginTwoFactor%20harness:twofactor%40domain.com?secret=#started.secret#" );
                    expect( service.getStatus( user ).methods.totp.pending ).toBeTrue();
                    expect( service.getStatus( user ).enabled ).toBeFalse();
                    expect( service.getActiveMethodIds( user ) ).toBeEmpty();
                } );

                it( "uses the account name it is given", function() {
                    var started = service.beginEnrolment( user, "totp", "Jo" );

                    expect( started.otpAuthUri ).toInclude( "otpauth://totp/loginTwoFactor%20harness:Jo?" );
                } );

                it( "stores the secret encrypted, with the key's label", function() {
                    var started = service.beginEnrolment( user, "totp" );
                    var stored  = storage.getUser( "3" ).methods.totp;

                    expect( stored.secret ).notToInclude( started.secret );
                    expect( stored.keyLabel ).toBe( service.getCipher().getCurrentLabel() );
                } );

                it( "does not turn the method on for a wrong code", function() {
                    var started = service.beginEnrolment( user, "totp" );
                    var result  = service.confirmEnrolment( user, "totp", wrongCodeAt( started.secret, clock.now ) );

                    expect( result.confirmed ).toBeFalse();
                    expect( result.recoveryCodes ).toBeEmpty();
                    expect( service.getStatus( user ).enabled ).toBeFalse();
                } );

                it( "turns the method on after one correct code and hands over ten recovery codes", function() {
                    var started = service.beginEnrolment( user, "totp" );
                    var result  = service.confirmEnrolment( user, "totp", codeAt( started.secret, clock.now ) );
                    var status  = service.getStatus( user );

                    expect( result.confirmed ).toBeTrue();
                    expect( result.recoveryCodes.len() ).toBe( 10 );
                    expect( status.enabled ).toBeTrue();
                    expect( status.methods.totp.confirmed ).toBeTrue();
                    expect( status.methods.totp.pending ).toBeFalse();
                    expect( status.recoveryCodesRemaining ).toBe( 10 );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "totp", "recovery" ] );
                } );

                it( "accepts a code typed with a space", function() {
                    var started = service.beginEnrolment( user, "totp" );
                    var code    = codeAt( started.secret, clock.now );

                    expect( service.confirmEnrolment( user, "totp", left( code, 3 ) & " " & right( code, 3 ) ).confirmed ).toBeTrue();
                } );

                it( "does not let the code that confirmed set-up log in as well", function() {
                    var started = service.beginEnrolment( user, "totp" );
                    var code    = codeAt( started.secret, clock.now );

                    service.confirmEnrolment( user, "totp", code );

                    expect( service.verifyCode( user, "totp", code ) ).toBeFalse();
                    clock.now += 30;
                    expect( service.verifyCode( user, "totp", codeAt( started.secret, clock.now ) ) ).toBeTrue();
                } );

                it( "replaces an unfinished attempt when set-up is started again", function() {
                    var first  = service.beginEnrolment( user, "totp" );
                    var second = service.beginEnrolment( user, "totp" );

                    expect( second.secret ).notToBe( first.secret );
                    expect( service.confirmEnrolment( user, "totp", codeAt( second.secret, clock.now ) ).confirmed ).toBeTrue();
                } );

                it( "refuses to start again while the method is on", function() {
                    enrol( service, user, clock );

                    expect( function() {
                        service.beginEnrolment( user, "totp" );
                    } ).toThrow( "loginTwoFactor.AlreadyEnrolled" );
                    expect( service.confirmEnrolment( user, "totp", "123456" ).confirmed ).toBeFalse();
                } );

                it( "refuses a method it does not know, and one switched off in settings", function() {
                    expect( function() {
                        service.beginEnrolment( user, "carrier-pigeon" );
                    } ).toThrow( "loginTwoFactor.UnknownMethod" );
                    expect( function() {
                        service.beginEnrolment( user, "recovery" );
                    } ).toThrow( "loginTwoFactor.UnknownMethod" );

                    service.getSettings().methods.totp = false;

                    expect( function() {
                        service.beginEnrolment( user, "totp" );
                    } ).toThrow( "loginTwoFactor.MethodDisabled" );
                } );

                it( "refuses to enrol anyone while there is no encryption key", function() {
                    var keyless = buildService( storage, clock, "" );

                    expect( function() {
                        keyless.beginEnrolment( user, "totp" );
                    } ).toThrow( "loginTwoFactor.EncryptionKeyProblem" );
                    expect( storage.getUser( "3" ) ).toBeEmpty();
                } );

                it( "says set-up is possible when the method is on and the key is usable", function() {
                    expect( service.canEnrol( "totp" ) ).toBeTrue();
                } );

                it( "says set-up is not possible without a usable key, for a method switched off, or one it does not know", function() {
                    expect( buildService( storage, clock, "" ).canEnrol( "totp" ) ).toBeFalse();
                    expect( buildService( storage, clock, "bm90IGEga2V5" ).canEnrol( "totp" ) ).toBeFalse();
                    expect( service.canEnrol( "recovery" ) ).toBeFalse();
                    expect( service.canEnrol( "carrier-pigeon" ) ).toBeFalse();

                    service.getSettings().methods.totp = false;

                    expect( service.canEnrol( "totp" ) ).toBeFalse();
                } );

                it( "hands over no recovery codes when they are switched off", function() {
                    service.getSettings().methods.recovery = false;

                    var enrolled = enrol( service, user, clock );

                    expect( enrolled.recoveryCodes ).toBeEmpty();
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "totp" ] );
                } );

            } );

            describe( "the onTwoFactorEnrolled announcement", function() {

                it( "is made once, when the user becomes enrolled", function() {
                    var started = service.beginEnrolment( user, "totp" );

                    expect( spy.calls ).toBeEmpty();

                    service.confirmEnrolment( user, "totp", wrongCodeAt( started.secret, clock.now ) );

                    expect( spy.calls ).toBeEmpty();

                    service.confirmEnrolment( user, "totp", codeAt( started.secret, clock.now ) );

                    expect( spy.calls.len() ).toBe( 1 );
                    expect( spy.calls[ 1 ].userId ).toBe( "3" );
                    expect( spy.calls[ 1 ].methodId ).toBe( "totp" );
                } );

                it( "is made again when a user enrols after a reset", function() {
                    enrol( service, user, clock );
                    service.resetUser( user );
                    enrol( service, user, clock );

                    expect( spy.calls.len() ).toBe( 2 );
                } );

                it( "does not undo the enrolment when a listener throws", function() {
                    spy.failing = true;

                    var started = service.beginEnrolment( user, "totp" );
                    var result  = service.confirmEnrolment( user, "totp", codeAt( started.secret, clock.now ) );

                    expect( result.confirmed ).toBeTrue();
                    expect( result.recoveryCodes.len() ).toBe( 10 );
                    expect( service.getStatus( user ).enabled ).toBeTrue();
                } );

            } );

            describe( "user ids", function() {

                it( "are stored as strings, and a whole number never gains a decimal part", function() {
                    var numbered = new root.models.User();

                    numbered.setId( 42 );
                    expect( service.idOf( numbered ) ).toBe( "42" );
                    numbered.setId( "42.0" );
                    expect( service.idOf( numbered ) ).toBe( "42" );
                    numbered.setId( javacast( "double", 42 ) );
                    expect( service.idOf( numbered ) ).toBe( "42" );
                    numbered.setId( javacast( "long", 42 ) );
                    expect( service.idOf( numbered ) ).toBe( "42" );
                    numbered.setId( " abc-1 " );
                    expect( service.idOf( numbered ) ).toBe( "abc-1" );
                } );

                it( "work when they are not numbers", function() {
                    var uuidUser = harnessUser( "uuid@domain.com" );
                    var enrolled = enrol( service, uuidUser, clock );

                    expect( service.verifyCode( uuidUser, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                    expect( storage.getUser( "0b6d7c1e-52f4-4a57-9d0e-6f1d2c3b4a59" ) ).notToBeEmpty();
                    expect( service.getActiveMethodIds( user ) ).toBeEmpty();
                } );

                it( "treat a user without an id as not enrolled, and refuse to enrol them", function() {
                    var nobody = new root.models.User();

                    expect( service.getActiveMethodIds( nobody ) ).toBeEmpty();
                    expect( service.verifyCode( nobody, "totp", "123456" ) ).toBeFalse();
                    expect( function() {
                        service.beginEnrolment( nobody, "totp" );
                    } ).toThrow( "loginTwoFactor.InvalidUser" );
                } );

            } );

            describe( "checking an authenticator code", function() {

                beforeEach( function() {
                    enrolled = enrol( service, user, clock );
                } );

                it( "accepts the current code", function() {
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                } );

                it( "accepts a code one step early or late, for a phone whose clock is off", function() {
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now + 30 ) ) ).toBeTrue();

                    clock.now += 90;

                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now - 30 ) ) ).toBeTrue();
                } );

                it( "refuses a code two steps away", function() {
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now + 60 ) ) ).toBeFalse();
                } );

                it( "refuses the same code a second time", function() {
                    var code = codeAt( enrolled.secret, clock.now );

                    expect( service.verifyCode( user, "totp", code ) ).toBeTrue();
                    expect( service.verifyCode( user, "totp", code ) ).toBeFalse();
                } );

                it( "refuses an older code once a newer one has been used", function() {
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now + 30 ) ) ).toBeTrue();
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                } );

                it( "refuses a wrong code, an empty code and a method the user does not have", function() {
                    expect( service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                    expect( service.verifyCode( user, "totp", "" ) ).toBeFalse();
                    expect( service.verifyCode( user, "totp", "not-the-code" ) ).toBeFalse();
                    expect( service.verifyCode( user, "sms", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                } );

                it( "refuses everything for a user who has not enrolled, and stores nothing", function() {
                    var admin = harnessUser( "admin@domain.com" );

                    expect( service.verifyCode( admin, "totp", "123456" ) ).toBeFalse();
                    expect( service.verifyCode( admin, "recovery", "aaaa-bbbb-cccc-dddd" ) ).toBeFalse();
                    expect( storage.getUser( "1" ) ).toBeEmpty();
                } );

                it( "refuses a user whose set-up was started but never finished", function() {
                    var admin   = harnessUser( "admin@domain.com" );
                    var started = service.beginEnrolment( admin, "totp" );

                    expect( service.verifyCode( admin, "totp", codeAt( started.secret, clock.now ) ) ).toBeFalse();
                    expect( service.getActiveMethodIds( admin ) ).toBeEmpty();
                } );

                it( "keeps asking an enrolled user for a code after the method is switched off in settings", function() {
                    service.getSettings().methods.totp = false;

                    expect( service.getActiveMethodIds( user ) ).toBe( [ "totp", "recovery" ] );
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                } );

            } );

            describe( "the lockout", function() {

                beforeEach( function() {
                    enrolled = enrol( service, user, clock );
                } );

                it( "refuses a correct code after five wrong ones", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        expect( service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                    }

                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                    expect( service.getStatus( user ).locked ).toBeTrue();
                    expect( service.getStatus( user ).lockedUntil ).toBe( clock.now + 900 );
                } );

                it( "still accepts a correct code as the fifth attempt", function() {
                    for ( var i = 1; i <= 4; i++ ) {
                        service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                    }

                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                    expect( service.getStatus( user ).locked ).toBeFalse();
                } );

                it( "starts counting again after a correct code", function() {
                    for ( var round = 1; round <= 3; round++ ) {
                        for ( var i = 1; i <= 4; i++ ) {
                            service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                        }
                        expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue( "round #round#" );
                        clock.now += 30;
                    }
                } );

                it( "counts wrong codes across every method", function() {
                    for ( var i = 1; i <= 3; i++ ) {
                        service.verifyCode( user, "recovery", "aaaa-bbbb-cccc-ddd#i#" );
                    }
                    for ( var i = 1; i <= 2; i++ ) {
                        service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                    }

                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeFalse();
                } );

                it( "lets the user back in with a correct code once the lock has run out", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                    }

                    clock.now += 899;
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse( "one second before the lock ends" );

                    clock.now += 31;
                    expect( service.getStatus( user ).locked ).toBeFalse();
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                    expect( storage.getUser( "3" ).failedCount ).toBe( 0 );
                } );

                it( "locks again after a single wrong code once a lock has run out", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                    }

                    clock.now += 900;
                    service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );

                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                    expect( service.getStatus( user ).locked ).toBeTrue();
                } );

                it( "does not extend the lock when more codes arrive while locked", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                    }
                    var lockedUntil = service.getStatus( user ).lockedUntil;

                    clock.now += 600;
                    service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );

                    expect( service.getStatus( user ).lockedUntil ).toBe( lockedUntil );
                    expect( storage.getUser( "3" ).failedCount ).toBe( 5 );
                } );

                it( "uses the limits from settings", function() {
                    service.getSettings().lockout = { maxFailures : 2, minutes : 1 };

                    service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                    service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );

                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                    expect( service.getStatus( user ).lockedUntil ).toBe( clock.now + 60 );
                } );

                // Threads use their own database connections, so this cannot run inside the
                // spec transaction. afterEach removes what it wrote.
                it( title = "holds when many wrong codes arrive at the same moment", labels = "NoTransaction", body = function() {
                    var names = [];
                    // The threads read these from the bundle's variables scope. Passing the
                    // service as a thread attribute would hand each thread a COPY on Adobe.
                    burstGuess = wrongCodeAt( enrolled.secret, clock.now );

                    for ( var i = 1; i <= 20; i++ ) {
                        var name = "burst-#createUUID()#";
                        names.append( name );
                        thread name="#name#" action="run" {
                            variables.service.verifyCode( variables.user, "totp", variables.burstGuess );
                        }
                    }
                    thread action="join" name="#names.toList()#" timeout="30000";

                    // An attempt is only counted when it was allowed to be checked.
                    expect( storage.getUser( "3" ).failedCount ).toBe( 5 );
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse();
                } );

                it( "is removed by an administrator reset", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        service.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );
                    }

                    service.resetUser( user );

                    expect( service.getStatus( user ).enabled ).toBeFalse();
                    expect( service.getStatus( user ).locked ).toBeFalse();
                    expect( service.getActiveMethodIds( user ) ).toBeEmpty();
                    expect( storage.getUser( "3" ).methods ).toBeEmpty();
                    expect( storage.getUser( "3" ).failedCount ).toBe( 0 );
                } );

            } );

            describe( "recovery codes", function() {

                beforeEach( function() {
                    enrolled = enrol( service, user, clock );
                } );

                it( "each work once", function() {
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeTrue();
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeFalse();
                    expect( service.getStatus( user ).recoveryCodesRemaining ).toBe( 9 );
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 2 ] ) ).toBeTrue();
                } );

                it( "are accepted however they are typed", function() {
                    var typed = uCase( replace( enrolled.recoveryCodes[ 3 ], "-", " ", "all" ) );

                    expect( service.verifyCode( user, "recovery", typed ) ).toBeTrue();
                } );

                it( "are not stored in readable form", function() {
                    var serialised = serializeJSON( storage.getUser( "3" ) ) & serializeJSON( storage.getSecretsByKey( service.getCipher().getCurrentLabel(), 10 ) );

                    expect( serialised ).notToInclude( enrolled.recoveryCodes[ 1 ] );
                    expect( serialised ).notToInclude( replace( enrolled.recoveryCodes[ 1 ], "-", "", "all" ) );
                    expect( serialised ).notToInclude( enrolled.secret );
                } );

                it( "stop being offered when none are left", function() {
                    for ( var code in enrolled.recoveryCodes ) {
                        expect( service.verifyCode( user, "recovery", code ) ).toBeTrue();
                    }

                    expect( service.getStatus( user ).recoveryCodesRemaining ).toBe( 0 );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "totp" ] );
                } );

                it( "are replaced as a set, and the old ones stop working", function() {
                    var fresh = service.regenerateRecoveryCodes( user );

                    expect( fresh.len() ).toBe( 10 );
                    expect( fresh.find( enrolled.recoveryCodes[ 1 ] ) ).toBe( 0 );
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeFalse();
                    expect( service.verifyCode( user, "recovery", fresh[ 1 ] ) ).toBeTrue();
                } );

                it( "cannot be created for a user who has not enrolled", function() {
                    expect( function() {
                        service.regenerateRecoveryCodes( harnessUser( "admin@domain.com" ) );
                    } ).toThrow( "loginTwoFactor.NotEnrolled" );
                } );

                it( "cannot be created while they are switched off, and the old ones keep working", function() {
                    service.getSettings().methods.recovery = false;

                    expect( function() {
                        service.regenerateRecoveryCodes( user );
                    } ).toThrow( "loginTwoFactor.MethodDisabled" );
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeTrue();
                } );

                it( "can be removed while the authenticator stays on", function() {
                    service.disableMethod( user, "recovery" );

                    expect( service.getActiveMethodIds( user ) ).toBe( [ "totp" ] );
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeFalse();
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                } );

                it( "are removed with everything else when the last real method is disabled", function() {
                    service.disableMethod( user, "totp" );

                    expect( service.getStatus( user ).enabled ).toBeFalse();
                    expect( service.getActiveMethodIds( user ) ).toBeEmpty();
                    expect( service.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeFalse();
                    expect( storage.getUser( "3" ).methods ).toBeEmpty();
                    expect( storage.getUser( "3" ).recoveryCodesRemaining ).toBe( 0 );
                } );

            } );

            describe( "setting up a text message or email method", function() {

                beforeEach( function() {
                    sender = enableSentMethods( service );
                } );

                it( "is possible only when the method is on and its sender is ready", function() {
                    expect( service.canEnrol( "sms" ) ).toBeTrue();
                    expect( service.canEnrol( "email" ) ).toBeTrue();

                    sender.ready = false;
                    expect( service.canEnrol( "sms" ) ).toBeFalse( "sender not ready" );
                    expect( function() {
                        service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    } ).toThrow( "loginTwoFactor.SenderNotReady" );

                    sender.ready = true;
                    service.getSettings().senders.sms = "NoSuchSender";
                    expect( service.canEnrol( "sms" ) ).toBeFalse( "sender missing" );

                    service.getSettings().methods.email = false;
                    expect( service.canEnrol( "email" ) ).toBeFalse( "switched off" );
                    expect( function() {
                        service.beginEnrolment( user = user, methodId = "email", destination = "someone@example.com" );
                    } ).toThrow( "loginTwoFactor.MethodDisabled" );
                } );

                it( "sends a code to the number, and changes nothing at login yet", function() {
                    var started = service.beginEnrolment( user = user, methodId = "sms", destination = "+1 415 555 0142" );

                    expect( started.sent ).toBeTrue();
                    expect( started.destination ).toBe( "#repeatString( chr( 8226 ), 4 )# 42" );
                    expect( sender.sends.len() ).toBe( 1 );
                    expect( sender.sends[ 1 ].destination ).toBe( "+14155550142" );
                    expect( service.getStatus( user ).methods.sms.pending ).toBeTrue();
                    expect( service.getStatus( user ).enabled ).toBeFalse();
                    expect( service.getActiveMethodIds( user ) ).toBeEmpty();
                } );

                it( "refuses a number or address it cannot use, and stores nothing", function() {
                    expect( function() {
                        service.beginEnrolment( user = user, methodId = "sms", destination = "555-0142" );
                    } ).toThrow( "loginTwoFactor.InvalidDestination" );
                    expect( function() {
                        service.beginEnrolment( user = user, methodId = "email", destination = "not an address" );
                    } ).toThrow( "loginTwoFactor.InvalidDestination" );

                    service.getSettings().smsCountryCodes = [ "44" ];
                    expect( function() {
                        service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    } ).toThrow( "loginTwoFactor.InvalidDestination" );

                    expect( storage.getUser( "3" ) ).toBeEmpty();
                    expect( sender.sends ).toBeEmpty();
                } );

                it( "turns the method on with the code that was sent, and hands over recovery codes", function() {
                    service.beginEnrolment( user = user, methodId = "email", destination = "Someone@Example.com" );

                    var result = service.confirmEnrolment( user, "email", sender.lastCode() );
                    var status = service.getStatus( user );

                    expect( result.confirmed ).toBeTrue();
                    expect( result.recoveryCodes.len() ).toBe( 10 );
                    expect( status.enabled ).toBeTrue();
                    expect( status.methods.email.confirmed ).toBeTrue();
                    expect( status.methods.email.destination ).toBe( "s#repeatString( chr( 8226 ), 3 )#@example.com" );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "email", "recovery" ] );
                    expect( spy.calls.len() ).toBe( 1 );
                    expect( spy.calls[ 1 ].methodId ).toBe( "email" );
                } );

                it( "does not turn the method on for a wrong code", function() {
                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    var wrong = sender.lastCode() == "000000" ? "111111" : "000000";

                    expect( service.confirmEnrolment( user, "sms", wrong ).confirmed ).toBeFalse();
                    expect( service.getStatus( user ).enabled ).toBeFalse();
                    expect( service.confirmEnrolment( user, "sms", sender.lastCode() ).confirmed ).toBeTrue();
                } );

                it( "counts wrong codes at set-up toward the lockout", function() {
                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    var right = sender.lastCode();
                    var wrong = right == "000000" ? "111111" : "000000";

                    for ( var i = 1; i <= 5; i++ ) {
                        service.confirmEnrolment( user, "sms", wrong );
                    }

                    expect( service.confirmEnrolment( user, "sms", right ).confirmed ).toBeFalse( "Without this, a 6-digit code could be guessed for as long as it lives." );

                    clock.now += 900;
                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    expect( service.confirmEnrolment( user, "sms", sender.lastCode() ).confirmed ).toBeTrue();
                    expect( storage.getUser( "3" ).failedCount ).toBe( 0 );
                } );

                it( "refuses a code once it has expired", function() {
                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );

                    clock.now += 600;

                    expect( service.confirmEnrolment( user, "sms", sender.lastCode() ).confirmed ).toBeFalse();
                } );

                it( "sends a new code when started again, and the old code stops working", function() {
                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    var first = sender.lastCode();
                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    var second = sender.lastCode();

                    if ( first != second ) {
                        expect( service.confirmEnrolment( user, "sms", first ).confirmed ).toBeFalse();
                    }
                    expect( service.confirmEnrolment( user, "sms", second ).confirmed ).toBeTrue();
                } );

                it( "never lets a code sent to an old number confirm a new one", function() {
                    // One send allowed, so the second set-up stores no new code: only the
                    // clearing done by starting again can stop the old code.
                    service.getSettings().sendLimit = { maxSends : 1, perMinutes : 60 };

                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );
                    var oldCode = sender.lastCode();
                    var started = service.beginEnrolment( user = user, methodId = "sms", destination = "+447700900123" );

                    expect( started.sent ).toBeFalse();
                    expect( sender.sends.len() ).toBe( 1 );
                    expect( service.confirmEnrolment( user, "sms", oldCode ).confirmed ).toBeFalse();
                    expect( service.getStatus( user ).enabled ).toBeFalse();
                } );

                it( "refuses to start again while the method is on", function() {
                    enrolSent( service, user, clock );

                    expect( function() {
                        service.beginEnrolment( user = user, methodId = "sms", destination = "+447700900123" );
                    } ).toThrow( "loginTwoFactor.AlreadyEnrolled" );
                } );

                it( "does not log in with a pending method's code", function() {
                    var enrolled = enrol( service, user, clock );
                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );

                    expect( service.verifyCode( user, "sms", sender.lastCode() ) ).toBeFalse();
                    expect( service.sendCode( user, "sms" ) ).toBeFalse();
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "totp", "recovery" ] );
                } );

            } );

            describe( "logging in with a sent code", function() {

                beforeEach( function() {
                    sender   = enableSentMethods( service );
                    enrolled = enrolSent( service, user, clock );
                    sender.reset();
                } );

                it( "sends a code that logs in once", function() {
                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                    var code = sender.lastCode();

                    expect( service.verifyCode( user, "sms", code ) ).toBeTrue();
                    expect( service.verifyCode( user, "sms", code ) ).toBeFalse();
                } );

                it( "accepts only the newest code", function() {
                    service.sendCode( user, "sms" );
                    var first = sender.lastCode();
                    service.sendCode( user, "sms" );
                    var second = sender.lastCode();

                    if ( first != second ) {
                        expect( service.verifyCode( user, "sms", first ) ).toBeFalse();
                    }
                    expect( service.verifyCode( user, "sms", second ) ).toBeTrue();
                } );

                it( "refuses a code once it has expired", function() {
                    service.sendCode( user, "sms" );

                    clock.now += 600;

                    expect( service.verifyCode( user, "sms", sender.lastCode() ) ).toBeFalse();
                } );

                it( "counts wrong codes toward the lockout, and sends nothing while locked", function() {
                    service.sendCode( user, "sms" );
                    var right = sender.lastCode();
                    var wrong = right == "000000" ? "111111" : "000000";

                    for ( var i = 1; i <= 5; i++ ) {
                        service.verifyCode( user, "sms", wrong );
                    }

                    expect( service.verifyCode( user, "sms", right ) ).toBeFalse();
                    expect( service.sendCode( user, "sms" ) ).toBeFalse();
                    expect( sender.sends.len() ).toBe( 1 );
                } );

                it( "is offered before email and recovery codes, and after an authenticator", function() {
                    service.beginEnrolment( user = user, methodId = "email", destination = "someone@example.com" );
                    service.confirmEnrolment( user, "email", sender.lastCode() );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "sms", "email", "recovery" ] );

                    service.beginEnrolment( user, "totp" );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "sms", "email", "recovery" ], "a pending authenticator is not offered" );
                } );

                it( "does not send for a method the user does not have, or one that sends nothing", function() {
                    expect( service.sendCode( user, "email" ) ).toBeFalse();
                    expect( service.sendCode( user, "totp" ) ).toBeFalse();
                    expect( service.sendCode( user, "recovery" ) ).toBeFalse();
                    expect( service.sendCode( harnessUser( "admin@domain.com" ), "sms" ) ).toBeFalse();
                    expect( sender.sends ).toBeEmpty();
                } );

                it( "keeps the method for an enrolled user after it is switched off in settings", function() {
                    service.getSettings().methods.sms = false;

                    expect( service.getActiveMethodIds( user ) ).toBe( [ "sms", "recovery" ] );
                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                } );

            } );

            describe( "the send limit", function() {

                beforeEach( function() {
                    sender = enableSentMethods( service );
                    enrolSent( service, user, clock );
                    sender.reset();
                } );

                it( "refuses a sixth code within the hour, and sends again after it", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        expect( service.sendCode( user, "sms" ) ).toBeTrue( "send #i#" );
                    }

                    expect( service.sendCode( user, "sms" ) ).toBeFalse( "Without a send cap, anyone with the password can send unlimited texts." );
                    expect( sender.sends.len() ).toBe( 5 );

                    clock.now += 3600;
                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                } );

                it( "counts set-up sends and login sends together, across methods", function() {
                    for ( var i = 1; i <= 3; i++ ) {
                        service.sendCode( user, "sms" );
                    }
                    for ( var i = 1; i <= 2; i++ ) {
                        expect( service.beginEnrolment( user = user, methodId = "email", destination = "someone@example.com" ).sent ).toBeTrue();
                    }

                    expect( service.beginEnrolment( user = user, methodId = "email", destination = "someone@example.com" ).sent ).toBeFalse();
                    expect( service.sendCode( user, "sms" ) ).toBeFalse();
                } );

                it( "survives turning the method off and on, and an administrator reset", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        service.sendCode( user, "sms" );
                    }

                    service.disableMethod( user, "sms" );
                    expect( service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" ).sent ).toBeFalse( "Without this, a user could text any number without limit." );

                    service.resetUser( user );
                    expect( service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" ).sent ).toBeFalse();
                    expect( sender.sends.len() ).toBe( 5 );
                } );

                it( "counts a failed send, and uses up nothing when the sender is not ready", function() {
                    sender.failing = true;
                    for ( var i = 1; i <= 4; i++ ) {
                        expect( service.sendCode( user, "sms" ) ).toBeFalse();
                    }

                    sender.failing = false;
                    sender.ready   = false;
                    for ( var i = 1; i <= 3; i++ ) {
                        expect( service.sendCode( user, "sms" ) ).toBeFalse();
                    }

                    sender.ready = true;
                    expect( service.sendCode( user, "sms" ) ).toBeTrue( "the fifth counted send" );
                    expect( service.sendCode( user, "sms" ) ).toBeFalse();
                } );

                it( "is not reset by a correct code", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        service.sendCode( user, "sms" );
                    }
                    expect( service.verifyCode( user, "sms", sender.lastCode() ) ).toBeTrue();

                    expect( service.sendCode( user, "sms" ) ).toBeFalse();
                } );

                it( "uses the limits from settings", function() {
                    service.getSettings().sendLimit = { maxSends : 2, perMinutes : 5 };

                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                    expect( service.sendCode( user, "sms" ) ).toBeFalse();

                    clock.now += 300;
                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                } );

            } );

            describe( "replacing a confirmed method", function() {

                beforeEach( function() {
                    sender = enableSentMethods( service );
                } );

                it( "moves a text method to a new number, and the old number works until then", function() {
                    enrolSent( service, user, clock );
                    sender.reset();

                    var started = service.beginReplacement( user = user, methodId = "sms", destination = "+44 7700 900123" );
                    var newCode = sender.lastCode();
                    var status  = service.getStatus( user );

                    expect( started.sent ).toBeTrue();
                    expect( started.destination ).toBe( "#repeatString( chr( 8226 ), 4 )# 23" );
                    expect( sender.sends[ 1 ].destination ).toBe( "+447700900123" );
                    expect( status.methods.sms.replacing ).toBeTrue();
                    expect( status.methods.sms.pendingDestination ).toBe( "#repeatString( chr( 8226 ), 4 )# 23" );
                    expect( status.methods.sms.destination ).toBe( "#repeatString( chr( 8226 ), 4 )# 42" );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "sms", "recovery" ] );

                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                    expect( sender.sends[ sender.sends.len() ].destination ).toBe( "+14155550142", "The old number gets login codes until the swap." );
                    expect( service.verifyCode( user, "sms", sender.lastCode() ) ).toBeTrue();

                    expect( service.confirmReplacement( user, "sms", newCode ) ).toBeTrue();

                    status = service.getStatus( user );
                    expect( status.methods.sms.replacing ).toBeFalse();
                    expect( status.methods.sms.pendingDestination ).toBe( "" );
                    expect( status.methods.sms.destination ).toBe( "#repeatString( chr( 8226 ), 4 )# 23" );
                    expect( status.recoveryCodesRemaining ).toBe( 10 );

                    expect( service.sendCode( user, "sms" ) ).toBeTrue();
                    expect( sender.sends[ sender.sends.len() ].destination ).toBe( "+447700900123" );
                    expect( service.verifyCode( user, "sms", sender.lastCode() ) ).toBeTrue();
                } );

                it( "moves an email method to a new address", function() {
                    enrolSent( service, user, clock, "email", "old@example.com" );
                    sender.reset();

                    service.beginReplacement( user = user, methodId = "email", destination = "New@Example.com" );

                    expect( sender.sends[ 1 ].destination ).toBe( "new@example.com" );
                    expect( service.confirmReplacement( user, "email", sender.lastCode() ) ).toBeTrue();
                    expect( service.getStatus( user ).methods.email.destination ).toBe( "n#repeatString( chr( 8226 ), 3 )#@example.com" );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "email", "recovery" ] );
                } );

                it( "never lets a replacement code log in, or a login code confirm a replacement", function() {
                    enrolSent( service, user, clock );
                    service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" );
                    var replacementCode = sender.lastCode();
                    service.sendCode( user, "sms" );
                    var loginCode = sender.lastCode();

                    if ( replacementCode != loginCode ) {
                        expect( service.verifyCode( user, "sms", replacementCode ) ).toBeFalse( "A code sent to the new number must not log in on the old one." );
                        expect( service.confirmReplacement( user, "sms", loginCode ) ).toBeFalse( "A code sent to the old number must not prove the new one." );
                    }
                    expect( service.confirmReplacement( user, "sms", replacementCode ) ).toBeTrue();
                    expect( service.verifyCode( user, "sms", loginCode ) ).toBeFalse( "The old number's code stops working at the swap." );
                } );

                it( "refuses an expired code, and a code sent for an earlier attempt", function() {
                    enrolSent( service, user, clock );
                    service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" );
                    var first = sender.lastCode();
                    service.beginReplacement( user = user, methodId = "sms", destination = "+447700900456" );
                    var second = sender.lastCode();

                    if ( first != second ) {
                        expect( service.confirmReplacement( user, "sms", first ) ).toBeFalse();
                    }

                    clock.now += 600;

                    expect( service.confirmReplacement( user, "sms", second ) ).toBeFalse();
                    expect( service.getStatus( user ).methods.sms.destination ).toBe( "#repeatString( chr( 8226 ), 4 )# 42" );
                } );

                it( "counts wrong codes toward the lockout", function() {
                    enrolSent( service, user, clock );
                    service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" );
                    var right = sender.lastCode();
                    var wrong = right == "000000" ? "111111" : "000000";

                    for ( var i = 1; i <= 5; i++ ) {
                        service.confirmReplacement( user, "sms", wrong );
                    }

                    expect( service.confirmReplacement( user, "sms", right ) ).toBeFalse( "Without this, a 6-digit code could be guessed for as long as it lives." );
                    expect( service.getStatus( user ).locked ).toBeTrue();
                    expect( service.getStatus( user ).methods.sms.destination ).toBe( "#repeatString( chr( 8226 ), 4 )# 42" );
                } );

                it( "counts its send toward the send limit", function() {
                    enrolSent( service, user, clock );
                    sender.reset();

                    expect( service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" ).sent ).toBeTrue();
                    for ( var i = 1; i <= 4; i++ ) {
                        expect( service.sendCode( user, "sms" ) ).toBeTrue( "send #i + 1#" );
                    }

                    expect( service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" ).sent ).toBeFalse();
                    expect( sender.sends.len() ).toBe( 5 );
                } );

                it( "moves an authenticator to a new app, and the old app works until then", function() {
                    var enrolled = enrol( service, user, clock );
                    var started  = service.beginReplacement( user, "totp" );

                    expect( started.secret ).notToBe( enrolled.secret );
                    expect( started.otpAuthUri ).toInclude( "secret=#started.secret#" );
                    expect( service.getStatus( user ).methods.totp.replacing ).toBeTrue();
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue( "The old app works until the swap." );

                    expect( service.confirmReplacement( user, "totp", wrongCodeAt( started.secret, clock.now ) ) ).toBeFalse();
                    expect( service.confirmReplacement( user, "totp", codeAt( started.secret, clock.now ) ) ).toBeTrue();
                    expect( service.verifyCode( user, "totp", codeAt( started.secret, clock.now ) ) ).toBeFalse( "The code that confirmed the new app must not also log in." );

                    clock.now += 30;

                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeFalse( "The old app stops working at the swap." );
                    expect( service.verifyCode( user, "totp", codeAt( started.secret, clock.now ) ) ).toBeTrue();
                    expect( service.getStatus( user ).methods.totp.replacing ).toBeFalse();
                    expect( service.getStatus( user ).recoveryCodesRemaining ).toBe( 10 );
                } );

                it( "refuses a method that is not on for the user", function() {
                    expect( function() {
                        service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" );
                    } ).toThrow( "loginTwoFactor.NotEnrolled" );

                    service.beginEnrolment( user = user, methodId = "sms", destination = "+14155550142" );

                    // A pending method is changed with beginEnrolment(), not replaced.
                    expect( function() {
                        service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" );
                    } ).toThrow( "loginTwoFactor.NotEnrolled" );
                    expect( function() {
                        service.beginReplacement( user, "recovery" );
                    } ).toThrow( "loginTwoFactor.UnknownMethod" );
                } );

                it( "refuses a method switched off in settings, or a number it cannot use, and changes nothing", function() {
                    enrolSent( service, user, clock );
                    sender.reset();

                    service.getSettings().methods.sms = false;
                    expect( function() {
                        service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" );
                    } ).toThrow( "loginTwoFactor.MethodDisabled" );

                    service.getSettings().methods.sms = true;
                    expect( function() {
                        service.beginReplacement( user = user, methodId = "sms", destination = "555-0142" );
                    } ).toThrow( "loginTwoFactor.InvalidDestination" );

                    expect( service.getStatus( user ).methods.sms.replacing ).toBeFalse();
                    expect( sender.sends ).toBeEmpty();
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "sms", "recovery" ] );
                } );

                it( "returns false, without counting an attempt, when nothing is waiting", function() {
                    enrolSent( service, user, clock );

                    expect( service.confirmReplacement( user, "sms", "123456" ) ).toBeFalse();
                    expect( service.confirmReplacement( user, "email", "123456" ) ).toBeFalse();
                    expect( service.confirmReplacement( user, "totp", "123456" ) ).toBeFalse();
                    expect( storage.getUser( "3" ).failedCount ).toBe( 0 );
                } );

                it( "cancelReplacement() abandons a new number, and the old number's code still logs in", function() {
                    enrolSent( service, user, clock );
                    service.beginReplacement( user = user, methodId = "sms", destination = "+447700900123" );
                    var replacementCode = sender.lastCode();
                    service.sendCode( user, "sms" );
                    var loginCode = sender.lastCode();

                    service.cancelReplacement( user, "sms" );

                    var status = service.getStatus( user );
                    expect( status.methods.sms.replacing ).toBeFalse();
                    expect( status.methods.sms.pendingDestination ).toBe( "" );
                    expect( status.methods.sms.destination ).toBe( "#repeatString( chr( 8226 ), 4 )# 42" );
                    expect( service.confirmReplacement( user, "sms", replacementCode ) ).toBeFalse( "A cancelled change must not be confirmed." );
                    expect( service.verifyCode( user, "sms", loginCode ) ).toBeTrue( "The old number's code must still log in." );
                    expect( service.getActiveMethodIds( user ) ).toBe( [ "sms", "recovery" ] );
                } );

                it( "cancelReplacement() abandons a new authenticator, and the old app still logs in", function() {
                    var enrolled = enrol( service, user, clock );
                    var started  = service.beginReplacement( user, "totp" );

                    service.cancelReplacement( user, "totp" );

                    expect( service.getStatus( user ).methods.totp.replacing ).toBeFalse();
                    expect( service.confirmReplacement( user, "totp", codeAt( started.secret, clock.now ) ) ).toBeFalse();
                    expect( service.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                } );

                it( "cancelReplacement() does nothing when nothing is waiting, and refuses an unknown method", function() {
                    service.cancelReplacement( user, "sms" );
                    expect( storage.getUser( "3" ) ).toBeEmpty();

                    enrolSent( service, user, clock );
                    service.cancelReplacement( user, "sms" );
                    service.cancelReplacement( user, "email" );

                    expect( service.getActiveMethodIds( user ) ).toBe( [ "sms", "recovery" ] );
                    expect( function() {
                        service.cancelReplacement( user, "recovery" );
                    } ).toThrow( "loginTwoFactor.UnknownMethod" );
                } );

            } );

            describe( "required set-up at login", function() {

                beforeEach( function() {
                    sender = enableSentMethods( service );
                    service.getSettings().enrolmentPolicy = "TestEnrolmentPolicy";
                    policy = getInstance( "TestEnrolmentPolicy" ).reset();
                    policy.mustEnrolUsernames = [ "enrol@domain.com", "twofactor@domain.com" ];
                    newcomer = harnessUser( "enrol@domain.com" );
                } );

                afterEach( function() {
                    getInstance( "TestEnrolmentPolicy" ).reset();
                } );

                it( "requires set-up only from a user the policy names who has no confirmed method", function() {
                    expect( service.requiresEnrolment( newcomer ) ).toBeTrue();
                    expect( service.requiresEnrolment( harnessUser( "admin@domain.com" ) ) ).toBeFalse();

                    enrolSent( service, newcomer, clock, "sms", "+14155550142" );
                    expect( service.requiresEnrolment( newcomer ) ).toBeFalse( "An enrolled user sent to set-up again can never log in." );
                } );

                it( "throws, never answers false, when the answer cannot be trusted", function() {
                    policy.failing = true;
                    expect( function() {
                        service.requiresEnrolment( newcomer );
                    } ).toThrow( "harness.StorageDown" );

                    policy.failing = false;
                    policy.answer  = "yes";
                    expect( function() {
                        service.requiresEnrolment( newcomer );
                    } ).toThrow( "loginTwoFactor.EnrolmentPolicyProblem" );

                    policy.answer = "";
                    service.getSettings().enrolmentPolicy = "";
                    expect( function() {
                        service.requiresEnrolment( newcomer );
                    } ).toThrow( "loginTwoFactor.NoEnrolmentPolicy" );

                    service.getSettings().enrolmentPolicy = "TestEnrolmentPolicy";
                    var broken = createStub();
                    broken.$( "getUser" ).$throws( type = "harness.StorageDown", message = "The storage is down." );
                    service.setStorage( broken );
                    expect( function() {
                        service.requiresEnrolment( newcomer );
                    } ).toThrow( "harness.StorageDown" );
                } );

                it( "offers the proof method, with the account's address masked", function() {
                    var proof = service.getProofMethod( newcomer );

                    expect( proof.id ).toBe( "email-proof" );
                    expect( proof.destination ).toBe( getInstance( "SentCodes@loginTwoFactor" ).mask( "email", "enrol@domain.com" ) );
                } );

                it( "offers no proof method without a policy, to an enrolled user, or on an email-only site", function() {
                    expect( service.getProofMethod( harnessUser( "admin@domain.com" ) ) ).toBeEmpty();

                    service.getSettings().enrolmentPolicy = "";
                    policy.failing = true;
                    expect( service.getProofMethod( newcomer ) ).toBeEmpty( "Without a policy nothing is asked, so a login without required set-up is unchanged." );
                    service.getSettings().enrolmentPolicy = "TestEnrolmentPolicy";
                    policy.failing = false;

                    service.getSettings().methods.totp = false;
                    service.getSettings().methods.sms  = false;
                    expect( service.getProofMethod( newcomer ) ).toBeEmpty( "Setting up emailed codes is the same proof." );
                    service.getSettings().methods.totp = true;

                    enrol( service, newcomer, clock );
                    expect( service.getProofMethod( newcomer ) ).toBeEmpty();
                } );

                it( "emails a proof code to the account's own address, which works once", function() {
                    expect( service.sendCode( newcomer, "email-proof" ) ).toBeTrue();
                    expect( sender.sends[ sender.sends.len() ].destination ).toBe( "enrol@domain.com" );
                    expect( sender.sends[ sender.sends.len() ].methodId ).toBe( "email-proof" );

                    var code = sender.lastCode();
                    expect( service.verifyCode( newcomer, "email-proof", code ) ).toBeTrue();
                    expect( service.verifyCode( newcomer, "email-proof", code ) ).toBeFalse( "A proof code works once." );
                } );

                it( "never counts a passed proof as a method", function() {
                    service.sendCode( newcomer, "email-proof" );
                    var code = sender.lastCode();

                    expect( service.verifyCode( newcomer, "email", code ) ).toBeFalse( "A proof code must not log in as an email method." );
                    expect( service.verifyCode( newcomer, "email-proof", code ) ).toBeTrue();

                    expect( service.requiresEnrolment( newcomer ) ).toBeTrue();
                    expect( service.getStatus( newcomer ).enabled ).toBeFalse();
                    expect( service.getActiveMethodIds( newcomer ) ).toBeEmpty();
                    expect( function() {
                        service.confirmEnrolment( newcomer, "email-proof", code );
                    } ).toThrow( "loginTwoFactor.UnknownMethod" );
                } );

                it( "keeps offering the proof while the user is at the send limit or locked out", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        expect( service.sendCode( newcomer, "email-proof" ) ).toBeTrue( "send #i#" );
                    }
                    expect( service.sendCode( newcomer, "email-proof" ) ).toBeFalse( "The proof shares the user's send limit." );
                    expect( service.getProofMethod( newcomer ) ).notToBeEmpty( "An empty list would skip the proof." );

                    var code  = sender.lastCode();
                    var wrong = code == "000000" ? "111111" : "000000";
                    for ( var i = 1; i <= 5; i++ ) {
                        expect( service.verifyCode( newcomer, "email-proof", wrong ) ).toBeFalse();
                    }
                    expect( service.verifyCode( newcomer, "email-proof", code ) ).toBeFalse( "Each try is counted before the check, so a locked user's right code is refused." );
                    expect( service.getProofMethod( newcomer ) ).notToBeEmpty();
                    expect( service.sendCode( newcomer, "email-proof" ) ).toBeFalse();
                } );

                it( "keeps the last proof code working when a send is refused at the limit", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        service.sendCode( newcomer, "email-proof" );
                    }
                    var code = sender.lastCode();

                    expect( service.sendCode( newcomer, "email-proof" ) ).toBeFalse();
                    expect( service.verifyCode( newcomer, "email-proof", code ) ).toBeTrue( "A refused send must not wipe the code the user already has." );
                } );

                it( "is never a way in for a user with a confirmed method", function() {
                    var enrolled = harnessUser();
                    enrolSent( service, enrolled, clock, "sms", "+14155550142" );
                    sender.reset();

                    expect( service.sendCode( enrolled, "email-proof" ) ).toBeFalse();
                    expect( sender.sends ).toBeEmpty();
                    expect( service.verifyCode( enrolled, "email-proof", "123456" ) ).toBeFalse();
                    expect( storage.getUser( "3" ).failedCount ).toBe( 0 );
                } );

                it( "sends nothing when the account has no usable address", function() {
                    policy.address = "not an address";

                    expect( service.sendCode( newcomer, "email-proof" ) ).toBeFalse();
                    expect( sender.sends ).toBeEmpty();
                    expect( service.getProofMethod( newcomer ).destination ).toBe( "" );
                } );

            } );

            describe( "changing the encryption key", function() {

                beforeEach( function() {
                    enrolled = enrol( service, user, clock );
                    labelA   = service.getCipher().getCurrentLabel();
                    rotated  = buildService( storage, clock, KEY_B, [ KEY_A ] );
                    labelB   = rotated.getCipher().getCurrentLabel();
                } );

                it( "still accepts a secret saved under the old key, and moves it to the new key at login", function() {
                    expect( storage.getUser( "3" ).methods.totp.keyLabel ).toBe( labelA );

                    expect( rotated.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();

                    expect( storage.getUser( "3" ).methods.totp.keyLabel ).toBe( labelB );

                    var counts = rotated.countSecretsByKey();
                    expect( counts.len() ).toBe( 1 );
                    expect( counts[ 1 ].keyLabel ).toBe( labelB );
                    expect( counts[ 1 ].count ).toBe( 1 );
                    expect( counts[ 1 ].status ).toBe( "current" );

                    // And it still works afterwards, with the old key gone altogether.
                    var onlyNew = buildService( storage, clock, KEY_B );
                    clock.now += 30;
                    expect( onlyNew.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                } );

                it( "does not move the secret for a wrong code", function() {
                    rotated.verifyCode( user, "totp", wrongCodeAt( enrolled.secret, clock.now ) );

                    expect( storage.getUser( "3" ).methods.totp.keyLabel ).toBe( labelA );
                } );

                it( "moves every secret at once with reencryptAll()", function() {
                    enrol( service, harnessUser( "uuid@domain.com" ), clock );

                    var before = rotated.countSecretsByKey();
                    expect( before.len() ).toBe( 1 );
                    expect( before[ 1 ].keyLabel ).toBe( labelA );
                    expect( before[ 1 ].count ).toBe( 2 );
                    expect( before[ 1 ].status ).toBe( "previous" );

                    var result = rotated.reencryptAll();
                    expect( result.moved ).toBe( 2 );
                    expect( result.failed ).toBe( 0 );

                    var after = rotated.countSecretsByKey();
                    expect( after.len() ).toBe( 1 );
                    expect( after[ 1 ].keyLabel ).toBe( labelB );
                    expect( after[ 1 ].count ).toBe( 2 );

                    expect( rotated.reencryptAll().moved ).toBe( 0 );
                    expect( rotated.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) ) ).toBeTrue();
                } );

                it( "reports a secret it cannot read, leaves it alone and still finishes", function() {
                    enrol( service, harnessUser( "uuid@domain.com" ), clock );
                    var damaged = storage.getUser( "3" ).methods.totp.secret;
                    storage.updateSecret( "3", "totp", damaged, "1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", labelA );

                    var result = rotated.reencryptAll();

                    expect( result.moved ).toBe( 1 );
                    expect( result.failed ).toBe( 1 );
                    expect( storage.getUser( "3" ).methods.totp.keyLabel ).toBe( labelA );
                } );

                it( "refuses the login, without counting it, when the key a secret needs is gone", function() {
                    var keyGone = buildService( storage, clock, KEY_B );

                    expect( function() {
                        keyGone.verifyCode( user, "totp", codeAt( enrolled.secret, clock.now ) );
                    } ).toThrow( "loginTwoFactor.EncryptionKeyProblem" );

                    // The user is still asked for a code: a missing key never turns two-factor off.
                    expect( keyGone.getActiveMethodIds( user ) ).toBe( [ "totp", "recovery" ] );
                    expect( storage.getUser( "3" ).failedCount ).toBe( 0 );
                    expect( keyGone.countSecretsByKey()[ 1 ].status ).toBe( "unknown" );
                    // Recovery codes do not depend on the key, so they still work.
                    expect( keyGone.verifyCode( user, "recovery", enrolled.recoveryCodes[ 1 ] ) ).toBeTrue();
                } );

                it( "refuses reencryptAll() while there is no current key", function() {
                    expect( function() {
                        buildService( storage, clock, "" ).reencryptAll();
                    } ).toThrow( "loginTwoFactor.EncryptionKeyProblem" );
                } );

            } );

        } );

    }

}
