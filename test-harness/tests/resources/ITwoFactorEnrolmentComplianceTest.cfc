/**
 * ITwoFactorEnrolment compliance
 *
 * COPIED from the `cblogin` module, version 4.2.0:
 * test-harness/tests/specs/unit/interfaces/ITwoFactorEnrolmentComplianceTest.cfc
 *
 * `cblogin` leaves its test harness out of its package, and says to copy this file
 * and override the helper methods. Everything from `function run()` down is the original,
 * unchanged. Only the base class and the helpers above it are ours. When `cblogin` changes
 * its copy, replace the part from `function run()` down.
 *
 * This file is not collected by the runner (it is not under specs/). The bundles in
 * specs/unit/ extend it, once for each shipped storage and once for an email-only site.
 */
component extends="tests.resources.BaseSpec" {

    /**
     * buildStorage
     * Returns the storage the provider under test keeps its data in.
     */
    private any function buildStorage() {
        return new loginTwoFactor.models.storage.MemoryTwoFactorStorage();
    }

    /**
     * getSubject
     * Returns the provider under test, in a clean state, with
     * `getMustEnrolUser()` required to set up 2FA and not yet set up.
     *
     * A new provider is built every time, on a service with a clock the spec controls and
     * the harness's TestEnrolmentPolicy. Codes go to the capturing sender. The enrolled user
     * has an authenticator app.
     */
    private any function getSubject() {
        variables.clock   = { now : T0 };
        variables.storage = buildStorage();

        var service = buildService( variables.storage, variables.clock );
        enableSentMethods( service );
        service.getSettings().enrolmentPolicy = "TestEnrolmentPolicy";
        if ( offersOnlyEmailSetUp() ) {
            service.getSettings().methods = { "totp" : false, "sms" : false, "email" : true, "recovery" : true };
        }

        getInstance( "TestEnrolmentPolicy" ).reset().mustEnrolUsernames = [ "enrol@domain.com", "twofactor@domain.com" ];

        service.resetUser( getMustEnrolUser() );
        service.resetUser( getEnrolledUser() );
        forgetSendCount( service, getMustEnrolUser() );
        enrolSent( service, getEnrolledUser(), variables.clock, "email", "twofactor@domain.com" );
        variables.service = service;

        var provider = new root.models.CompliantProvider();
        provider.setService( service );
        return provider;
    }

    /**
     * getMustEnrolUser
     * Returns a user who must use two-factor login and has NO confirmed method.
     */
    private any function getMustEnrolUser() {
        return harnessUser( "enrol@domain.com" );
    }

    /**
     * getEnrolledUser
     * Returns a user who must use two-factor login and HAS a confirmed method.
     */
    private any function getEnrolledUser() {
        return harnessUser( "twofactor@domain.com" );
    }

    /**
     * makeStatusUnreadable
     * Makes the subject unable to read users' set-up status, the way a storage
     * outage would: the storage's getUser() throws.
     *
     * @subject The provider under test.
     */
    private void function makeStatusUnreadable( required any subject ) {
        var broken = createStub();
        broken.$( "getUser" ).$throws( type = "harness.StorageDown", message = "The storage is down." );
        variables.service.setStorage( broken );
    }

    /**
     * getProofCode
     * Returns a code `verifyCode()` accepts right now for the proof method: it sends one and
     * reads it from the capturing sender.
     *
     * @subject  The provider under test.
     * @user     The must-enrol user.
     * @methodId The proof method's id.
     */
    private string function getProofCode( required any subject, required any user, required string methodId ) {
        if ( !arguments.subject.sendCode( arguments.user, arguments.methodId ) ) {
            fail( "The spec could not send a proof code." );
        }
        return getInstance( "CapturingSender" ).lastCode();
    }

    /**
     * getSendCap
     * Returns how many codes may be sent to one user before `sendCode()`
     * starts returning false: the default `sendLimit.maxSends`.
     */
    private numeric function getSendCap() {
        return 5;
    }

    /**
     * offersOnlyEmailSetUp
     * Return true only when emailed codes to the account's own address are the
     * ONLY set-up your site offers. EnrolmentComplianceEmailOnlySpec returns true.
     */
    private boolean function offersOnlyEmailSetUp() {
        return false;
    }

    /**
     * forgetSendCount
     * Removes the user's send count too, which resetUser() keeps on purpose, so every spec
     * starts with the full send limit. Memory storage is new for every subject already.
     *
     * @service The service under test.
     * @user    The harness user.
     */
    private void function forgetSendCount( required any service, required any user ) {
        if ( usesDatabase() ) {
            queryExecute( "DELETE FROM twoFactorUser WHERE userId = :userId", { userId : arguments.service.idOf( arguments.user ) } );
        }
    }

    /**
     * isStrictBoolean
     * True for a real true or false, the same test the module applies. CFML
     * also calls "yes", "no" and numbers boolean; the module refuses those.
     * On Adobe, `a && b` returns an operand, so `0 && x` is the number 0:
     * write `( a && b ) ? true : false` when the operands are not booleans.
     *
     * @value The value to check.
     */
    private boolean function isStrictBoolean( any value ) {
        if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) || !isBoolean( arguments.value ) ) {
            return false;
        }
        // compareNoCase(), not listFindNoCase(): BoxLang's list search matches "yes" against "true".
        return compareNoCase( toString( arguments.value ), "true" ) == 0
            || compareNoCase( toString( arguments.value ), "false" ) == 0
            || isInstanceOf( arguments.value, "java.lang.Boolean" );
    }

    function run() {

        describe( "ITwoFactorEnrolment compliance", function() {

            it( "implements cblogin.interfaces.ITwoFactorEnrolment and ITwoFactorProvider on one component", function() {
                var subject = getSubject();

                expect( isInstanceOf( subject, "cblogin.interfaces.ITwoFactorEnrolment" ) )
                    .toBeTrue( "Subject must implement cblogin.interfaces.ITwoFactorEnrolment" );
                expect( isInstanceOf( subject, "cblogin.interfaces.ITwoFactorProvider" ) )
                    .toBeTrue( "The module asks the two-factor provider itself, so both interfaces go on one component" );
            } );

            it( "requiresEnrolment() returns a strict true for a user who must set up 2FA", function() {
                var result = getSubject().requiresEnrolment( getMustEnrolUser(), { "via" : "password" } );

                expect( isStrictBoolean( result ) ).toBeTrue( "Return true or false, never ""yes"", 1 or a string" );
                expect( result ).toBeTrue();
            } );

            it( "requiresEnrolment() returns a strict false for a user with a confirmed method", function() {
                var result = getSubject().requiresEnrolment( getEnrolledUser(), { "via" : "password" } );

                expect( isStrictBoolean( result ) ).toBeTrue( "Return true or false, never ""no"", 0 or a string" );
                expect( result ).toBeFalse( "An enrolled user who is sent to set-up again can never log in" );
            } );

            it( "requiresEnrolment() answers the same for every way in", function() {
                var subject = getSubject();

                expect( subject.requiresEnrolment( getMustEnrolUser(), { "via" : "sso" } ) ).toBeTrue();
            } );

            it( "requiresEnrolment() THROWS, never answers false, when the status cannot be read", function() {
                var subject = getSubject();
                makeStatusUnreadable( subject );

                var answered = "";
                var threw    = false;
                try {
                    answered = subject.requiresEnrolment( getMustEnrolUser(), { "via" : "password" } );
                } catch ( any e ) {
                    threw = true;
                }

                expect( threw ).toBeTrue(
                    "Answering false when storage is down logs the user in on the first step alone (it answered '#isSimpleValue( answered ) ? answered : "a complex value"#')"
                );
            } );

            it( "getMethods() lists a proof method while the user must set up 2FA", function() {
                if ( offersOnlyEmailSetUp() ) {
                    return;
                }

                var methods = getSubject().getMethods( getMustEnrolUser(), { "via" : "password" } );

                expect( methods ).toBeArray();
                expect( methods ).notToBeEmpty(
                    "Without a proof step, a stolen password alone could set up the thief's own authenticator app"
                );
            } );

            it( "getMethods() keeps listing the proof method once its send cap is reached", function() {
                if ( offersOnlyEmailSetUp() ) {
                    return;
                }

                var subject = getSubject();
                var user    = getMustEnrolUser();
                var method  = subject.getMethods( user, { "via" : "password" } )[ 1 ];

                for ( var i = 1; i <= getSendCap() + 1; i++ ) {
                    subject.sendCode( user, method.id );
                }

                expect( subject.getMethods( user, { "via" : "password" } ) )
                    .notToBeEmpty( "An empty list sends the user straight to set-up, skipping the proof" );
            } );

            it( "a verified proof code does NOT count as a confirmed method", function() {
                if ( offersOnlyEmailSetUp() ) {
                    return;
                }

                var subject = getSubject();
                var user    = getMustEnrolUser();
                var method  = subject.getMethods( user, { "via" : "password" } )[ 1 ];

                expect( subject.verifyCode( user, method.id, getProofCode( subject, user, method.id ) ) ).toBeTrue();
                expect( subject.requiresEnrolment( user, { "via" : "password" } ) )
                    .toBeTrue( "The proof only shows the user owns the account; set-up is still owed" );
            } );

        } );

    }

}
