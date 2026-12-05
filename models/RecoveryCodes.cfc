/**
 * RecoveryCodes
 *
 * Creates, tidies and hashes recovery codes. A recovery code is a one-time way in for a
 * user who has lost their phone.
 *
 * Each code is 80 random bits written as 16 characters, shown in groups of four:
 * `k7mp-2xqh-9vbn-4tcd`. The alphabet leaves out 1, i, l and o, which people mix up. It
 * keeps zero, and a typed letter O is read as zero.
 * Only the SHA-256 hash of a code is ever stored. A plain hash is enough here (no salt or
 * slow hash needed) because the code is random and far too long to guess, unlike a password.
 */
component singleton {

    property name="totp" inject="Totp@loginTwoFactor";

    // Exactly 32 characters, so every character is equally likely: 23 letters (no i, l, o)
    // and the digits 0 and 2 to 9.
    variables.ALPHABET   = "abcdefghjkmnpqrstuvwxyz023456789";
    variables.CODE_COUNT = 10;

    /**
     * generate
     *
     * Returns a fresh set of recovery codes in the form shown to the user.
     *
     * @count How many codes to create.
     */
    array function generate( numeric count = variables.CODE_COUNT ) {
        var codes = [];
        for ( var i = 1; i <= arguments.count; i++ ) {
            // 10 random bytes are exactly 16 Base32 characters.
            var raw = variables.totp.base32Encode( variables.totp.randomHex( 10 ), variables.ALPHABET );
            codes.append( format( raw ) );
        }
        return codes;
    }

    /**
     * format
     *
     * Groups a 16-character code in fours for display.
     *
     * @raw The code without separators.
     */
    string function format( required string raw ) {
        return mid( arguments.raw, 1, 4 ) & "-" & mid( arguments.raw, 5, 4 ) & "-" & mid( arguments.raw, 9, 4 ) & "-" & mid( arguments.raw, 13, 4 );
    }

    /**
     * normalise
     *
     * Reduces whatever the user typed to the stored form: lower case, no spaces or hyphens.
     * The letter O is read as zero, because zero is the only one of the two in the alphabet.
     *
     * @code The code as typed.
     */
    string function normalise( required string code ) {
        return replace( lCase( reReplace( arguments.code, "[\s-]", "", "all" ) ), "o", "0", "all" );
    }

    /**
     * toHash
     *
     * Returns the value stored for a code: the SHA-256 of its normalised form, in hex.
     *
     * @code The code, as shown or as typed.
     */
    string function toHash( required string code ) {
        return lCase( hash( normalise( arguments.code ), "SHA-256", "utf-8" ) );
    }

}
