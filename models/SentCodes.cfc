/**
 * SentCodes
 *
 * Creates and hashes the codes sent by email or text message, checks the addresses and
 * numbers they go to, and masks those for display.
 *
 * A sent code is 6 random digits. Only its SHA-256 hash is stored, for `codeMinutes`. The
 * hash does not stop someone who can read the database: there are only a million codes, so
 * the hash is quickly reversed. That is accepted. They would also need the user's password,
 * and the code stops working within minutes or once it is used.
 */
component singleton {

    variables.BULLET = chr( 8226 );

    /**
     * generate
     *
     * Returns a new 6-digit code, every value equally likely. `nextInt()` returns its value,
     * so it avoids the engine differences of filling a Java array in place.
     */
    string function generate() {
        var random = createObject( "java", "java.security.SecureRandom" ).init();
        return numberFormat( random.nextInt( javacast( "int", 1000000 ) ), "000000" );
    }

    /**
     * normaliseCode
     *
     * Removes the spaces and hyphens people type in a code ("123 456").
     *
     * @code The code as typed.
     */
    string function normaliseCode( required string code ) {
        return reReplace( arguments.code, "[\s-]", "", "all" );
    }

    /**
     * toHash
     *
     * Returns the value stored for a code: the SHA-256 of its normalised form, in hex.
     *
     * @code The code, as sent or as typed.
     */
    string function toHash( required string code ) {
        return lCase( hash( normaliseCode( arguments.code ), "SHA-256", "utf-8" ) );
    }

    /**
     * normaliseDestination
     *
     * Returns an email address or phone number in the form that is stored, or throws
     * `loginTwoFactor.InvalidDestination`.
     *
     *  - "email": trimmed and lower case. Only plain ASCII addresses are accepted.
     *  - "sms": spaces, hyphens, dots and brackets removed, then the international (E.164)
     *    form: a plus sign, the country code and the number, such as "+14155550123".
     *
     * @methodId     "email" or "sms".
     * @value        The address or number as typed.
     * @countryCodes For "sms": the country calling codes allowed, such as [ "1", "44" ]. Empty allows all.
     */
    string function normaliseDestination( required string methodId, required string value, array countryCodes = [] ) {
        if ( arguments.methodId == "email" ) {
            var email = lCase( trim( arguments.value ) );
            if ( len( email ) > 254 || !reFind( "^[a-z0-9.!##$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$", email ) ) {
                throw( type = "loginTwoFactor.InvalidDestination", message = "That is not a usable email address." );
            }
            return email;
        }

        if ( arguments.methodId == "sms" ) {
            var phone = reReplace( trim( arguments.value ), "[\s().-]", "", "all" );
            if ( !reFind( "^\+[1-9][0-9]{6,14}$", phone ) ) {
                throw(
                    type    = "loginTwoFactor.InvalidDestination",
                    message = "That is not a usable phone number. Use the international form, such as +14155550123."
                );
            }
            if ( arguments.countryCodes.len() && !hasCountryCode( phone, arguments.countryCodes ) ) {
                throw( type = "loginTwoFactor.InvalidDestination", message = "Text messages cannot be sent to numbers in that country." );
            }
            return phone;
        }

        throw( type = "loginTwoFactor.UnknownMethod", message = "[#arguments.methodId#] does not send codes." );
    }

    /**
     * mask
     *
     * Hides most of an address or number, for labels a person with only the password can see:
     * "d***@example.com" and "**** 42", with bullets in place of the stars.
     *
     * @methodId    "email" or "sms".
     * @destination The stored address or number.
     */
    string function mask( required string methodId, required string destination ) {
        if ( !len( arguments.destination ) ) {
            return "";
        }
        if ( arguments.methodId == "email" ) {
            return left( arguments.destination, 1 ) & repeatString( variables.BULLET, 3 ) & "@" & listRest( arguments.destination, "@" );
        }
        return repeatString( variables.BULLET, 4 ) & " " & right( arguments.destination, 2 );
    }

    /**
     * hasCountryCode
     *
     * True when an E.164 number starts with one of the allowed country codes.
     *
     * @phone        The number, such as "+14155550123".
     * @countryCodes The allowed codes, with or without a plus sign.
     */
    private boolean function hasCountryCode( required string phone, required array countryCodes ) {
        for ( var code in arguments.countryCodes ) {
            var digits = reReplace( toString( code ), "[^0-9]", "", "all" );
            if ( len( digits ) && left( arguments.phone, len( digits ) + 1 ) == "+" & digits ) {
                return true;
            }
        }
        return false;
    }

}
