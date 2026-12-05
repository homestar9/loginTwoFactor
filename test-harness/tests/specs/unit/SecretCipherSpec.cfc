/**
 * SecretCipher
 */
component extends="tests.resources.BaseSpec" {

    function run() {

        describe( "SecretCipher", function() {

            beforeEach( function() {
                keyA   = "q0V1Nn0cQmJ8m2c4mXkq1mE0Jc0l8B7b0cT5V8n9y3U=";
                keyB   = "3q2+796tvu/erb7v3q2+796tvu/erb7v3q2+796tvu8=";
                cipher = new loginTwoFactor.models.SecretCipher().configure( keyA );
            } );

            it( "encrypts and decrypts a secret", function() {
                var stored = cipher.encrypt( "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" );

                expect( stored.secret ).notToInclude( "GEZDGNBV" );
                expect( left( stored.secret, 2 ) ).toBe( "1." );
                expect( stored.keyLabel ).toBe( cipher.getCurrentLabel() );
                expect( cipher.decrypt( stored.secret, stored.keyLabel ) ).toBe( "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" );
            } );

            it( "gives a different stored value every time", function() {
                expect( cipher.encrypt( "same" ).secret ).notToBe( cipher.encrypt( "same" ).secret );
            } );

            it( "labels a key with 8 hex characters that do not depend on stray whitespace", function() {
                var label = cipher.getCurrentLabel();

                expect( reFind( "^[0-9a-f]{8}$", label ) ).toBe( 1 );
                expect( new loginTwoFactor.models.SecretCipher().configure( "  #keyA#  " ).getCurrentLabel() ).toBe( label );
                expect( new loginTwoFactor.models.SecretCipher().configure( keyB ).getCurrentLabel() ).notToBe( label );
            } );

            it( "still reads a secret after its key has moved to previousEncryptionKeys", function() {
                var stored  = cipher.encrypt( "old secret" );
                var rotated = new loginTwoFactor.models.SecretCipher().configure( keyB, [ keyA ] );

                expect( rotated.getCurrentLabel() ).notToBe( stored.keyLabel );
                expect( rotated.getPreviousLabels() ).toBe( [ stored.keyLabel ] );
                expect( rotated.hasKey( stored.keyLabel ) ).toBeTrue();
                expect( rotated.decrypt( stored.secret, stored.keyLabel ) ).toBe( "old secret" );
                expect( rotated.encrypt( "new secret" ).keyLabel ).toBe( rotated.getCurrentLabel() );
            } );

            it( "refuses a secret whose key is no longer configured", function() {
                var stored  = cipher.encrypt( "old secret" );
                var rotated = new loginTwoFactor.models.SecretCipher().configure( keyB );

                expect( rotated.hasKey( stored.keyLabel ) ).toBeFalse();
                expect( function() {
                    rotated.decrypt( stored.secret, stored.keyLabel );
                } ).toThrow( "loginTwoFactor.EncryptionKeyProblem" );
            } );

            it( "refuses a stored value that was altered", function() {
                var stored  = cipher.encrypt( "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" );
                var flipped = left( stored.secret, 10 ) & ( mid( stored.secret, 11, 1 ) == "A" ? "B" : "A" ) & mid( stored.secret, 12, len( stored.secret ) );

                expect( function() {
                    cipher.decrypt( flipped, stored.keyLabel );
                } ).toThrow( "loginTwoFactor.UnreadableSecret" );
                expect( function() {
                    cipher.decrypt( "not a stored value", stored.keyLabel );
                } ).toThrow( "loginTwoFactor.UnreadableSecret" );
            } );

            it( "refuses to encrypt without a key", function() {
                var empty = new loginTwoFactor.models.SecretCipher().configure( "" );

                expect( empty.isReady() ).toBeFalse();
                expect( function() {
                    empty.encrypt( "secret" );
                } ).toThrow( "loginTwoFactor.EncryptionKeyProblem" );
            } );

            it( "refuses a key that is not 32 bytes, and a key listed twice", function() {
                var short     = new loginTwoFactor.models.SecretCipher().configure( toBase64( "too short" ) );
                var duplicate = new loginTwoFactor.models.SecretCipher().configure( keyA, [ keyA ] );

                expect( short.isReady() ).toBeFalse();
                expect( duplicate.isReady() ).toBeFalse();
                expect( duplicate.hasKey( cipher.getCurrentLabel() ) ).toBeFalse();
                expect( function() {
                    duplicate.decrypt( cipher.encrypt( "x" ).secret, cipher.getCurrentLabel() );
                } ).toThrow( "loginTwoFactor.EncryptionKeyProblem" );
            } );

        } );

    }

}
