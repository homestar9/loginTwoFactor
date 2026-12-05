/**
 * Proves the harness itself: the module loads beside `login`, `login`'s pages render, and
 * the provider satisfies `login`'s interface on this engine.
 */
component extends="tests.resources.BaseSpec" {

    function run() {

        describe( "The loginTwoFactor module", function() {

            beforeEach( function() {
                setup();
            } );

            it( "is loaded with its default settings backfilled", function() {
                var settings = getInstance( "coldbox:moduleSettings:loginTwoFactor" );

                expect( settings.lockout.maxFailures ).toBe( 5 );
                expect( settings.lockout.minutes ).toBe( 15 );
                expect( settings.methods.totp ).toBeTrue();
                expect( settings.tablePrefix ).toBe( "twoFactor" );
            } );

            it( "sits beside a working login module", function() {
                var event = execute( route = "/login/", renderResults = true );

                expect( event.getValue( "cbox_rendered_content", "" ) ).toInclude( "password" );
            } );

            it( "supplies a provider that satisfies login.interfaces.ITwoFactorProvider", function() {
                var provider = getInstance( "CompliantProvider" );

                expect( isInstanceOf( provider, "login.interfaces.ITwoFactorProvider" ) ).toBeTrue();
                expect( isInstanceOf( provider, "loginTwoFactor.models.TwoFactorProvider" ) ).toBeTrue();
            } );

            it( "is the provider login is configured to use", function() {
                var loginSettings = getInstance( "coldbox:moduleSettings:login" );

                expect( loginSettings.twoFactor.provider ).toBe( "CompliantProvider" );
            } );

        } );

    }

}
