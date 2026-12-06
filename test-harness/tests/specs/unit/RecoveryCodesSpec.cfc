/**
 * RecoveryCodes
 */
component extends="tests.resources.BaseSpec" {

    function run() {

        describe( "RecoveryCodes", function() {

            beforeEach( function() {
                recoveryCodes = getInstance( "RecoveryCodes@loginTwoFactor" );
            } );

            it( "creates ten different codes of 16 characters in groups of four", function() {
                var codes = recoveryCodes.generate();
                var seen  = {};

                expect( codes.len() ).toBe( 10 );
                for ( var code in codes ) {
                    expect( reFind( "^[a-hjkmnp-z02-9]{4}(-[a-hjkmnp-z02-9]{4}){3}$", code ) ).toBe( 1, code );
                    seen[ code ] = true;
                }
                expect( seen.count() ).toBe( 10 );
            } );

            it( "reads a code the same however the user types it", function() {
                var stored = recoveryCodes.toHash( "k7mp-2xqh-90bn-4tcd" );

                expect( recoveryCodes.toHash( "K7MP 2XQH 90BN 4TCD" ) ).toBe( stored );
                expect( recoveryCodes.toHash( " k7mp2xqh9obn4tcd " ) ).toBe( stored );
                expect( recoveryCodes.toHash( "k7mp-2xqh-90bn-4tce" ) ).notToBe( stored );
            } );

            it( "hashes with SHA-256 and never returns the code itself", function() {
                var stored = recoveryCodes.toHash( "k7mp-2xqh-90bn-4tcd" );

                expect( reFind( "^[0-9a-f]{64}$", stored ) ).toBe( 1 );
                expect( stored ).toBe( lCase( hash( "k7mp2xqh90bn4tcd", "SHA-256", "utf-8" ) ) );
            } );

        } );

    }

}
