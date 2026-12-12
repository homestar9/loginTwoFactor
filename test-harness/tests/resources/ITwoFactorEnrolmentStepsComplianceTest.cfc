/**
 * ITwoFactorEnrolmentSteps compliance
 *
 * COPIED from the `cblogin` module, branch feature/LOGIN-11-setup-page (commit 3a03dfa,
 * to ship as 4.3.0):
 * test-harness/tests/specs/unit/interfaces/ITwoFactorEnrolmentStepsComplianceTest.cfc
 *
 * `cblogin` leaves its test harness out of its package, and says to copy this file
 * and override the helper methods. Everything from `function run()` down is the original,
 * unchanged. Only the base class and the helpers above it are ours. When `cblogin` changes
 * its copy, replace the part from `function run()` down.
 *
 * This file is not collected by the runner (it is not under specs/). The bundles in
 * specs/unit/ extend it, once for each shipped storage.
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
     * The shipped provider (TwoFactorProvider@loginTwoFactor's component), built new every
     * time on a service with a clock the spec controls and the harness's TestEnrolmentPolicy.
     * Codes go to the capturing sender. The harness's cblogin (4.2.0) has no
     * ITwoFactorEnrolmentSteps yet, so CompliantProvider cannot declare it.
     */
    private any function getSubject() {
        variables.clock   = { now : T0 };
        variables.storage = buildStorage();

        var service = buildService( variables.storage, variables.clock );
        enableSentMethods( service );
        service.getSettings().enrolmentPolicy = "TestEnrolmentPolicy";

        getInstance( "TestEnrolmentPolicy" ).reset().mustEnrolUsernames = [ "enrol@domain.com" ];

        service.resetUser( getMustEnrolUser() );
        forgetSendCount( service, getMustEnrolUser() );
        variables.service = service;

        var provider = new loginTwoFactor.models.TwoFactorProvider();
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
     * getConfirmCode
     * Returns a code `confirmEnrolment()` accepts right now for the step just started: the
     * authenticator code for a scan step, or the code the capturing sender received.
     *
     * @subject The provider under test.
     * @user    The must-enrol user.
     * @step    What `startEnrolment()` returned.
     */
    private string function getConfirmCode( required any subject, required any user, required struct step ) {
        if ( arguments.step.kind == "scan" ) {
            return codeAt( arguments.step.secret, variables.clock.now );
        }
        return getInstance( "CapturingSender" ).lastCode();
    }

    /**
     * getValidDestination
     * Returns a phone number the provider accepts for a "phone" method.
     */
    private string function getValidDestination() {
        return "+1 415 555 0142";
    }

    /**
     * getInvalidDestination
     * Returns a phone number the provider refuses.
     */
    private string function getInvalidDestination() {
        return "not a number";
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
     * destinationFor
     * The destination to start a method with: a valid phone number for a "phone" method.
     *
     * @method A method from `getEnrolmentMethods()`.
     */
    private string function destinationFor( required struct method ) {
        return ( arguments.method.keyExists( "destination" ) && arguments.method.destination == "phone" ) ? getValidDestination() : "";
    }

    /**
     * isStrictBoolean
     * True for a real true or false, the same test the module applies.
     *
     * @value The value to check.
     */
    private boolean function isStrictBoolean( any value ) {
        if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) || !isBoolean( arguments.value ) ) {
            return false;
        }
        return compareNoCase( toString( arguments.value ), "true" ) == 0
            || compareNoCase( toString( arguments.value ), "false" ) == 0
            || isInstanceOf( arguments.value, "java.lang.Boolean" );
    }

    function run() {

        describe( "ITwoFactorEnrolmentSteps compliance", function() {

            it( "has the three step methods (declaring implements is optional)", function() {
                var subject = getSubject();

                for ( var name in [ "getEnrolmentMethods", "startEnrolment", "confirmEnrolment" ] ) {
                    expect( structKeyExists( subject, name ) ).toBeTrue( "Missing #name#(): the module keeps set-up off without it" );
                }
            } );

            it( "getEnrolmentMethods() returns well-formed methods", function() {
                var methods = getSubject().getEnrolmentMethods( getMustEnrolUser(), { "via" : "password" } );

                expect( methods ).toBeArray();
                expect( methods ).notToBeEmpty( "A user who must set up 2FA needs at least one way to do it" );

                for ( var method in methods ) {
                    expect( method ).toBeStruct();
                    expect( method ).toHaveKey( "id" );
                    expect( reFind( "^[A-Za-z0-9_-]{1,50}$", method.id ) ).toBeGT( 0, "id '#method.id#': letters, digits, _ and - only" );
                    if ( method.keyExists( "destination" ) ) {
                        expect( method.destination == "" || listFind( "phone,email", method.destination ) > 0 ).toBeTrue( "destination must be """", ""phone"" or ""email""" );
                    }
                    if ( method.keyExists( "recommended" ) ) {
                        expect( isStrictBoolean( method.recommended ) ).toBeTrue( "recommended must be true or false" );
                    }
                }
            } );

            it( "startEnrolment() returns a step the page can show, for every method", function() {
                var subject = getSubject();
                var user    = getMustEnrolUser();

                for ( var method in subject.getEnrolmentMethods( user, { "via" : "password" } ) ) {
                    var step = subject.startEnrolment( user, method.id, destinationFor( method ) );

                    expect( step ).toBeStruct();
                    expect( listFind( "scan,code", step.kind ) ).toBeGT( 0, "#method.id#: kind must be ""scan"" or ""code""" );
                    if ( step.keyExists( "methodId" ) ) {
                        expect( step.methodId ).toBe( method.id );
                    }
                    if ( step.kind == "scan" ) {
                        expect( step.secret ).notToBeEmpty( "#method.id#: a scan step needs the manual key" );
                        expect( reFindNoCase( "^otpauth://[^\s]+$", step.otpAuthUri ) ).toBeGT( 0, "#method.id#: otpAuthUri must be an otpauth:// URI" );
                    }
                }
            } );

            it( "startEnrolment() throws a type ending in .InvalidDestination for a phone number it refuses", function() {
                var subject = getSubject();
                var user    = getMustEnrolUser();
                var phone   = subject.getEnrolmentMethods( user, { "via" : "password" } ).filter( function( item ) {
                    return item.keyExists( "destination" ) && item.destination == "phone";
                } );

                if ( !phone.len() ) {
                    return;
                }

                var type = "";
                try {
                    subject.startEnrolment( user, phone[ 1 ].id, getInvalidDestination() );
                } catch ( any e ) {
                    type = e.type;
                }

                expect( reFindNoCase( "\.InvalidDestination$", type ) ).toBeGT( 0, "Threw '#type#'. The module shows only an .InvalidDestination message to the user" );
            } );

            it( "a wrong code is not confirmed, and the user still must set up", function() {
                var subject = getSubject();
                var user    = getMustEnrolUser();
                var method  = subject.getEnrolmentMethods( user, { "via" : "password" } )[ 1 ];
                subject.startEnrolment( user, method.id, destinationFor( method ) );

                var result = subject.confirmEnrolment( user, method.id, "000000-wrong" );

                expect( result ).toHaveKey( "confirmed" );
                expect( isStrictBoolean( result.confirmed ) ).toBeTrue( "confirmed must be true or false" );
                expect( result.confirmed ).toBeFalse();
                expect( subject.requiresEnrolment( user, { "via" : "password" } ) )
                    .toBeTrue( "A wrong code must not turn the method on" );
            } );

            it( "the right code confirms the method, and the user no longer must set up", function() {
                var subject = getSubject();
                var user    = getMustEnrolUser();
                var method  = subject.getEnrolmentMethods( user, { "via" : "password" } )[ 1 ];
                var step    = subject.startEnrolment( user, method.id, destinationFor( method ) );

                expect( subject.requiresEnrolment( user, { "via" : "password" } ) )
                    .toBeTrue( "Starting set-up must not turn the method on before its code is confirmed" );

                var result = subject.confirmEnrolment( user, method.id, getConfirmCode( subject, user, step ) );

                expect( isStrictBoolean( result.confirmed ) ).toBeTrue( "confirmed must be true or false" );
                expect( result.confirmed ).toBeTrue();
                if ( result.keyExists( "recoveryCodes" ) ) {
                    expect( result.recoveryCodes ).toBeArray();
                    for ( var code in result.recoveryCodes ) {
                        expect( isSimpleValue( code ) && len( code ) ).toBeTrue( "Recovery codes are strings" );
                    }
                }
                expect( subject.requiresEnrolment( user, { "via" : "password" } ) )
                    .toBeFalse( "After a confirmed set-up the login must be able to end" );
            } );

        } );

    }

}
