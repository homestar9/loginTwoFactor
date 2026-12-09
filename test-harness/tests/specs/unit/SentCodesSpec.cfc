/**
 * SentCodes: the codes sent by email and text message, and the addresses and numbers they go to.
 */
component extends="tests.resources.BaseSpec" {

    function run() {

        describe( "SentCodes", function() {

            beforeEach( function() {
                sentCodes = getInstance( "SentCodes@loginTwoFactor" );
                bullet    = chr( 8226 );
            } );

            describe( "codes", function() {

                it( "are six digits, leading zeros kept, and differ", function() {
                    var seen = {};
                    for ( var i = 1; i <= 50; i++ ) {
                        var code = sentCodes.generate();
                        expect( reFind( "^[0-9]{6}$", code ) ).toBe( 1, code );
                        seen[ code ] = true;
                    }
                    expect( seen.count() ).toBeGT( 45, "50 random codes from a million should almost never repeat" );
                } );

                it( "hash with SHA-256 however they are typed", function() {
                    var stored = sentCodes.toHash( "012345" );

                    expect( stored ).toBe( lCase( hash( "012345", "SHA-256", "utf-8" ) ) );
                    expect( sentCodes.toHash( "012 345" ) ).toBe( stored );
                    expect( sentCodes.toHash( "012-345" ) ).toBe( stored );
                    expect( sentCodes.toHash( "012346" ) ).notToBe( stored );
                } );

            } );

            describe( "email addresses", function() {

                it( "are trimmed and lower-cased", function() {
                    expect( sentCodes.normaliseDestination( "email", "  Dave.Smith+2fa@Example.COM " ) ).toBe( "dave.smith+2fa@example.com" );
                } );

                it( "are refused when they are not addresses, or not plain ASCII", function() {
                    var bad = [ "", "dave", "dave@", "@example.com", "dave@example", "da ve@example.com", "d#chr( 233 )#@example.com", "dave@exa_mple.com" ];
                    for ( var value in bad ) {
                        expect( function() {
                            sentCodes.normaliseDestination( "email", value );
                        } ).toThrow( type = "loginTwoFactor.InvalidDestination", message = value );
                    }
                } );

                it( "are masked to the first letter and the domain", function() {
                    expect( sentCodes.mask( "email", "dave@example.com" ) ).toBe( "d#repeatString( bullet, 3 )#@example.com" );
                } );

            } );

            describe( "phone numbers", function() {

                it( "are reduced to the international form", function() {
                    expect( sentCodes.normaliseDestination( "sms", "+1 (415) 555-0142" ) ).toBe( "+14155550142" );
                    expect( sentCodes.normaliseDestination( "sms", "+44 7700.900.123" ) ).toBe( "+447700900123" );
                } );

                it( "are refused without a country code, or when they are not numbers", function() {
                    var bad = [ "", "4155550142", "+0415555014", "+1", "+1415555014212345", "+1 415 CALL ME", "00447700900123" ];
                    for ( var value in bad ) {
                        expect( function() {
                            sentCodes.normaliseDestination( "sms", value );
                        } ).toThrow( type = "loginTwoFactor.InvalidDestination", message = value );
                    }
                } );

                it( "are refused from a country that is not allowed", function() {
                    expect( sentCodes.normaliseDestination( "sms", "+447700900123", [ "1", "+44" ] ) ).toBe( "+447700900123" );
                    expect( sentCodes.normaliseDestination( "sms", "+14155550142", [ "1", "+44" ] ) ).toBe( "+14155550142" );
                    expect( function() {
                        sentCodes.normaliseDestination( "sms", "+8821234567", [ "1", "44" ] );
                    } ).toThrow( "loginTwoFactor.InvalidDestination" );
                } );

                it( "are masked to the last two digits", function() {
                    expect( sentCodes.mask( "sms", "+14155550142" ) ).toBe( "#repeatString( bullet, 4 )# 42" );
                } );

            } );

            it( "masks nothing to nothing", function() {
                expect( sentCodes.mask( "sms", "" ) ).toBe( "" );
                expect( sentCodes.mask( "totp", "" ) ).toBe( "" );
            } );

            it( "refuses a method that sends nothing", function() {
                expect( function() {
                    sentCodes.normaliseDestination( "totp", "x" );
                } ).toThrow( "loginTwoFactor.UnknownMethod" );
            } );

        } );

    }

}
