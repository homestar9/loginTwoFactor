/**
 * Proves the harness itself: the module loads beside `cblogin`, `cblogin`'s pages render, and
 * the provider satisfies `cblogin`'s interface on this engine.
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

            it( "ships with email and text messages switched off", function() {
                var config = prepareMock( new loginTwoFactor.ModuleConfig() );
                makePublic( config, "settingDefaults" );
                var defaults = config.settingDefaults();

                expect( defaults.methods.email ).toBeFalse();
                expect( defaults.methods.sms ).toBeFalse();
                expect( defaults.methods.totp ).toBeTrue();
                expect( defaults.sendLimit.maxSends ).toBe( 5 );
                expect( defaults.codeMinutes ).toBe( 10 );
            } );

            it( "backfills the sender of a method the host did not name", function() {
                var settings = getInstance( "coldbox:moduleSettings:loginTwoFactor" );

                expect( settings.senders.sms ).toBe( "CapturingSender" );
                expect( settings.senders.email ).toBe( "MailSender@loginTwoFactor" );
            } );

            it( "sits beside a working login module", function() {
                var event = execute( route = "/login/", renderResults = true );

                expect( event.getValue( "cbox_rendered_content", "" ) ).toInclude( "password" );
            } );

            it( "supplies a provider that satisfies cblogin.interfaces.ITwoFactorProvider", function() {
                var provider = getInstance( "CompliantProvider" );

                expect( isInstanceOf( provider, "cblogin.interfaces.ITwoFactorProvider" ) ).toBeTrue();
                expect( isInstanceOf( provider, "loginTwoFactor.models.TwoFactorProvider" ) ).toBeTrue();
            } );

            it( "is the provider login is configured to use", function() {
                var loginSettings = getInstance( "coldbox:moduleSettings:cblogin" );

                expect( loginSettings.twoFactor.provider ).toBe( "CompliantProvider" );
            } );

        } );

    }

}
