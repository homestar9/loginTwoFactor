/**
 * Totp: checked against the values published in RFC 4226 and RFC 6238.
 */
component extends="tests.resources.BaseSpec" {

    function run() {

        describe( "Totp", function() {

            beforeEach( function() {
                totp = getInstance( "Totp@loginTwoFactor" );
                // The RFCs' shared secret is the ASCII text "12345678901234567890".
                rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
            } );

            it( "produces the RFC 4226 Appendix D codes", function() {
                var expected = [ "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489" ];

                for ( var counter = 0; counter <= 9; counter++ ) {
                    expect( totp.generateCode( rfcSecret, counter ) ).toBe( expected[ counter + 1 ], "counter #counter#" );
                }
            } );

            it( "produces the RFC 6238 Appendix B codes (SHA-1, 8 digits)", function() {
                var cases = [
                    { time : 59, code : "94287082" },
                    { time : 1111111109, code : "07081804" },
                    { time : 1111111111, code : "14050471" },
                    { time : 1234567890, code : "89005924" },
                    { time : 2000000000, code : "69279037" },
                    { time : 20000000000, code : "65353130" }
                ];

                for ( var item in cases ) {
                    expect( totp.generateCode( rfcSecret, totp.getStep( item.time ), 8 ) ).toBe( item.code, "time #item.time#" );
                }
            } );

            it( "always returns a 6-character string, keeping leading zeros", function() {
                // RFC 6238 time 1111111109 gives 07081804, so its 6-digit form starts with 0.
                var code = totp.generateCode( rfcSecret, totp.getStep( 1111111109 ) );

                expect( code ).toBe( "081804" );
                expect( len( code ) ).toBe( 6 );
            } );

            it( "encodes and decodes Base32 (RFC 4648 test values)", function() {
                // "foobar" in hex is 666f6f626172.
                expect( totp.base32Encode( "666f6f626172" ) ).toBe( "MZXW6YTBOI" );
                expect( totp.base32Encode( "66" ) ).toBe( "MY" );
                expect( totp.base32Decode( "MZXW6YTBOI" ) ).toBe( "666f6f626172" );
                expect( totp.base32Decode( "mzxw 6ytb oi======" ) ).toBe( "666f6f626172" );
                expect( totp.base32Decode( rfcSecret ) ).toBe( lCase( binaryEncode( charsetDecode( "12345678901234567890", "utf-8" ), "hex" ) ) );
            } );

            it( "rejects text that is not Base32", function() {
                expect( function() {
                    totp.base32Decode( "not base32!" );
                } ).toThrow( "loginTwoFactor.InvalidBase32" );
            } );

            it( "creates 160-bit secrets that differ every time", function() {
                var first  = totp.generateSecret();
                var second = totp.generateSecret();

                expect( len( first ) ).toBe( 32 );
                expect( reFind( "^[A-Z2-7]{32}$", first ) ).toBe( 1 );
                expect( first ).notToBe( second );
                expect( len( totp.base32Decode( first ) ) ).toBe( 40 );
            } );

            it( "accepts the current code and one step either side, and nothing further", function() {
                var now  = 1700000000;
                var step = totp.getStep( now );

                expect( totp.matchStep( rfcSecret, totp.generateCode( rfcSecret, step ), now ) ).toBe( step );
                expect( totp.matchStep( rfcSecret, totp.generateCode( rfcSecret, step - 1 ), now ) ).toBe( step - 1 );
                expect( totp.matchStep( rfcSecret, totp.generateCode( rfcSecret, step + 1 ), now ) ).toBe( step + 1 );
                expect( totp.matchStep( rfcSecret, totp.generateCode( rfcSecret, step - 2 ), now ) ).toBe( 0 );
                expect( totp.matchStep( rfcSecret, totp.generateCode( rfcSecret, step + 2 ), now ) ).toBe( 0 );
            } );

            it( "matches nothing for a code that is not 6 digits", function() {
                var now = 1700000000;

                expect( totp.matchStep( rfcSecret, "", now ) ).toBe( 0 );
                expect( totp.matchStep( rfcSecret, "12345", now ) ).toBe( 0 );
                expect( totp.matchStep( rfcSecret, "1234567", now ) ).toBe( 0 );
                expect( totp.matchStep( rfcSecret, "abcdef", now ) ).toBe( 0 );
            } );

            it( "compares strings in constant time and gets the answer right", function() {
                expect( totp.constantTimeEquals( "123456", "123456" ) ).toBeTrue();
                expect( totp.constantTimeEquals( "123456", "123457" ) ).toBeFalse();
                expect( totp.constantTimeEquals( "123456", "12345" ) ).toBeFalse();
            } );

            it( "builds an otpauth address an authenticator app can read", function() {
                var uri = totp.buildOtpAuthUri( rfcSecret, "jo smith@example.com", "My Site: Staging" );

                expect( uri ).toBe( "otpauth://totp/My%20Site%20Staging:jo%20smith%40example.com?secret=#rfcSecret#&issuer=My%20Site%3A%20Staging&algorithm=SHA1&digits=6&period=30" );
                expect( totp.buildOtpAuthUri( rfcSecret, "jo@example.com" ) ).toBe( "otpauth://totp/jo%40example.com?secret=#rfcSecret#&algorithm=SHA1&digits=6&period=30" );
            } );

        } );

    }

}
