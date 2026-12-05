/**
 * Totp
 *
 * The maths behind authenticator app codes: RFC 4226 (HOTP), RFC 6238 (TOTP) and Base32.
 * Pure functions with no state and no storage. Codes are 6 digits, change every 30 seconds
 * and use HMAC-SHA1, which is what every authenticator app supports.
 *
 * Bytes are handled as hex strings wherever possible. CFML engines disagree about signed
 * bytes and Java array handling, and hex text behaves the same on all of them.
 */
component singleton {

    variables.BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    variables.PERIOD_SECONDS  = 30;
    variables.DIGITS          = 6;

    /**
     * generateSecret
     *
     * Creates a new random secret: 160 bits, as RFC 4226 recommends, returned as the
     * 32-character Base32 text authenticator apps expect.
     */
    string function generateSecret() {
        return base32Encode( randomHex( 20 ) );
    }

    /**
     * randomHex
     *
     * Returns cryptographically secure random bytes as a hex string.
     *
     * The bytes come from a Java KeyGenerator because it RETURNS a new array. The usual
     * SecureRandom.nextBytes() fills an array in place, which depends on how each engine
     * passes arrays to Java.
     *
     * @byteCount How many random bytes to return.
     */
    string function randomHex( required numeric byteCount ) {
        var generator = createObject( "java", "javax.crypto.KeyGenerator" ).getInstance( "HmacSHA256" );
        generator.init( javacast( "int", arguments.byteCount * 8 ) );
        return lCase( binaryEncode( generator.generateKey().getEncoded(), "hex" ) );
    }

    /**
     * getStep
     *
     * Returns the number of the 30-second step that contains the given time.
     *
     * @epochSeconds Seconds since 1970-01-01 UTC.
     */
    numeric function getStep( required numeric epochSeconds ) {
        return int( arguments.epochSeconds / variables.PERIOD_SECONDS );
    }

    /**
     * generateCode
     *
     * Returns the code for one step (RFC 4226 section 5.3).
     *
     * @secret The Base32 secret.
     * @step   The step number (the HOTP counter).
     * @digits How many digits the code has. Apps use 6; the RFC 6238 test values use 8.
     */
    string function generateCode( required string secret, required numeric step, numeric digits = variables.DIGITS ) {
        var keySpec = createObject( "java", "javax.crypto.spec.SecretKeySpec" ).init(
            binaryDecode( base32Decode( arguments.secret ), "hex" ),
            "HmacSHA1"
        );
        var mac = createObject( "java", "javax.crypto.Mac" ).getInstance( "HmacSHA1" );
        mac.init( keySpec );

        // The counter is the step as 8 bytes, most significant byte first.
        var counterHex = right( "0000000000000000" & formatBaseN( arguments.step, 16 ), 16 );
        var hashHex    = lCase( binaryEncode( mac.doFinal( binaryDecode( counterHex, "hex" ) ), "hex" ) );

        // Dynamic truncation: the last 4 bits pick where to read 4 bytes from.
        var offset = inputBaseN( right( hashHex, 1 ), 16 );
        var chunk  = mid( hashHex, ( offset * 2 ) + 1, 8 );

        // Drop the top bit, then read the remaining 31 bits. The first hex digit is handled
        // by itself so no engine ever sees a number above the 32-bit signed range.
        var value = ( bitAnd( inputBaseN( left( chunk, 1 ), 16 ), 7 ) * 268435456 ) + inputBaseN( right( chunk, 7 ), 16 );

        return numberFormat( value mod ( 10 ^ arguments.digits ), repeatString( "0", arguments.digits ) );
    }

    /**
     * matchStep
     *
     * Checks a submitted code against the current step and one step either side (phone
     * clocks drift). Returns the step the code belongs to, or 0 when it matches none.
     *
     * Every candidate is compared, in constant time, even after a match, so the time taken
     * says nothing about which step matched or how close a wrong code was.
     *
     * @secret       The Base32 secret.
     * @code         The submitted code.
     * @epochSeconds The current time in seconds since 1970-01-01 UTC.
     */
    numeric function matchStep( required string secret, required string code, required numeric epochSeconds ) {
        var current   = getStep( arguments.epochSeconds );
        var matched   = 0;
        // A code that is not 6 digits can never match. Compare against a value of the right
        // shape anyway so the work done is the same.
        var submitted = reFind( "^[0-9]{#variables.DIGITS#}$", arguments.code ) ? arguments.code : "x";

        for ( var step = current - 1; step <= current + 1; step++ ) {
            if ( constantTimeEquals( generateCode( arguments.secret, step ), submitted ) ) {
                matched = step;
            }
        }

        return matched;
    }

    /**
     * constantTimeEquals
     *
     * Compares two strings without stopping at the first difference.
     *
     * @a The first string.
     * @b The second string.
     */
    boolean function constantTimeEquals( required string a, required string b ) {
        return createObject( "java", "java.security.MessageDigest" ).isEqual(
            charsetDecode( arguments.a, "utf-8" ),
            charsetDecode( arguments.b, "utf-8" )
        );
    }

    /**
     * buildOtpAuthUri
     *
     * Returns the `otpauth://` address a host turns into a QR code. Scanning it sets up the
     * account in an authenticator app.
     *
     * @secret      The Base32 secret.
     * @accountName What identifies the account, usually the username or email address.
     * @issuer      The site name the app shows beside the account. May be empty.
     */
    string function buildOtpAuthUri( required string secret, required string accountName, string issuer = "" ) {
        var label = percentEncode( arguments.accountName );
        var query = "secret=#arguments.secret#";

        if ( len( arguments.issuer ) ) {
            // A colon separates the issuer from the account, so it cannot appear inside either.
            label = percentEncode( replace( arguments.issuer, ":", "", "all" ) ) & ":" & percentEncode( replace( arguments.accountName, ":", "", "all" ) );
            query &= "&issuer=#percentEncode( arguments.issuer )#";
        }

        return "otpauth://totp/#label#?#query#&algorithm=SHA1&digits=#variables.DIGITS#&period=#variables.PERIOD_SECONDS#";
    }

    /**
     * base32Encode
     *
     * Encodes bytes (given as hex) as Base32 text without padding (RFC 4648).
     *
     * @hex      The bytes, as a hex string.
     * @alphabet The 32 characters to use. Defaults to the standard alphabet.
     */
    string function base32Encode( required string hex, string alphabet = variables.BASE32_ALPHABET ) {
        var bits = "";
        for ( var i = 1; i <= len( arguments.hex ); i++ ) {
            bits &= right( "0000" & formatBaseN( inputBaseN( mid( arguments.hex, i, 1 ), 16 ), 2 ), 4 );
        }

        // Pad the last group with zero bits, as the RFC says.
        if ( len( bits ) mod 5 ) {
            bits &= repeatString( "0", 5 - ( len( bits ) mod 5 ) );
        }

        var result = "";
        for ( var i = 1; i <= len( bits ); i += 5 ) {
            result &= mid( arguments.alphabet, inputBaseN( mid( bits, i, 5 ), 2 ) + 1, 1 );
        }

        return result;
    }

    /**
     * base32Decode
     *
     * Decodes Base32 text to bytes, returned as a hex string. Spaces, padding and letter
     * case are ignored. Throws `loginTwoFactor.InvalidBase32` for any other character.
     *
     * @text The Base32 text.
     */
    string function base32Decode( required string text ) {
        var clean = uCase( reReplace( arguments.text, "[\s=]", "", "all" ) );
        var bits  = "";

        for ( var i = 1; i <= len( clean ); i++ ) {
            var index = find( mid( clean, i, 1 ), variables.BASE32_ALPHABET );
            if ( !index ) {
                throw( type = "loginTwoFactor.InvalidBase32", message = "The value is not valid Base32." );
            }
            bits &= right( "00000" & formatBaseN( index - 1, 2 ), 5 );
        }

        // Whole bytes only: the leftover bits are the padding added when encoding.
        var hex = "";
        for ( var i = 1; i + 7 <= len( bits ); i += 8 ) {
            hex &= right( "00" & formatBaseN( inputBaseN( mid( bits, i, 8 ), 2 ), 16 ), 2 );
        }

        return lCase( hex );
    }

    /**
     * percentEncode
     *
     * Percent-encodes a value for use in a URL. Spaces become %20, which every
     * authenticator app accepts (some do not accept "+").
     *
     * @value The text to encode.
     */
    private string function percentEncode( required string value ) {
        return replace(
            createObject( "java", "java.net.URLEncoder" ).encode( arguments.value, "UTF-8" ),
            "+",
            "%20",
            "all"
        );
    }

}
