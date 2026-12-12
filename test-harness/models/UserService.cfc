/**
 * A dummy user service for the harness (the cbauth user service).
 *
 * admin@domain.com never enrols in two-factor. twofactor@domain.com is the user the specs
 * enrol. uuid@domain.com has a string id, to prove ids are not assumed to be numbers.
 * enrol@domain.com is the user specs require to set up two-factor at login.
 */
component singleton {

    /**
     * init
     */
    UserService function init() {
        var rows = [
            { id : 1, emailAddress : "admin@domain.com", password : "adminPassword" },
            { id : 3, emailAddress : "twofactor@domain.com", password : "twoFactorPassword" },
            { id : "0b6d7c1e-52f4-4a57-9d0e-6f1d2c3b4a59", emailAddress : "uuid@domain.com", password : "uuidPassword" },
            { id : 4, emailAddress : "enrol@domain.com", password : "enrolPassword" }
        ];
        variables.users = [];
        for ( var row in rows ) {
            var user = new User();
            user.setId( row.id );
            user.setEmailAddress( row.emailAddress );
            user.setPassword( row.password );
            variables.users.append( user );
        }
        return this;
    }

    /**
     * isValidCredentials
     *
     * @username The username.
     * @password The password.
     */
    boolean function isValidCredentials( required username, required password ) {
        for ( var user in variables.users ) {
            if ( user.getEmailAddress() == arguments.username && compare( user.getPassword(), arguments.password ) == 0 ) {
                return true;
            }
        }
        return false;
    }

    /**
     * retrieveUserByUsername
     *
     * @username The username.
     */
    function retrieveUserByUsername( required username ) {
        for ( var user in variables.users ) {
            if ( user.getEmailAddress() == arguments.username ) {
                return user;
            }
        }
        return new User();
    }

    /**
     * retrieveUserById
     *
     * @id The user's id.
     */
    function retrieveUserById( required id ) {
        for ( var user in variables.users ) {
            if ( user.getId() == arguments.id ) {
                return user;
            }
        }
        return new User();
    }

}
