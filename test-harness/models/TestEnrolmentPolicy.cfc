/**
 * TestEnrolmentPolicy
 *
 * The harness's enrolmentPolicy (interfaces/ITwoFactorEnrolmentPolicy.cfc). Specs say which
 * users must set up two-factor, make it fail like a database outage, or make it answer
 * something that is not a real boolean.
 */
component singleton {

    /**
     * reset
     * Back to a clean state: nobody must enrol, nothing fails. Returns the policy.
     */
    TestEnrolmentPolicy function reset() {
        this.mustEnrolUsernames = [];
        this.failing            = false;
        // When not "", mustEnrol() returns this instead of a real answer.
        this.answer             = "";
        // When not "", emailOf() returns this instead of the account's address.
        this.address            = "";
        return this;
    }

    /**
     * mustEnrol
     *
     * @user The host's user object.
     */
    any function mustEnrol( required any user ) {
        if ( this.failing ) {
            throw( type = "harness.StorageDown", message = "The harness policy's database is down." );
        }
        if ( len( this.answer ) ) {
            return this.answer;
        }
        return this.mustEnrolUsernames.findNoCase( arguments.user.getUsername() ) > 0;
    }

    /**
     * emailOf
     *
     * @user The host's user object.
     */
    string function emailOf( required any user ) {
        return len( this.address ) ? this.address : arguments.user.getEmailAddress();
    }

    reset();

}
